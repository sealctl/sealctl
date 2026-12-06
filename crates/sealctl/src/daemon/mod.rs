//! The session daemon (SPEC 6): one per user, holding the session keys, the timers, the relay
//! connections and the SSH agent socket. Every command that needs a key talks to it over
//! `daemon.sock` (JSON lines). With `SEALCTL_NO_DAEMON=1` the same code runs inside the
//! command, and keys live as long as that process.

pub mod channel;
pub mod client;
pub(crate) mod files;
pub mod session;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod timing_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use sealctl_core::wire::{AgentUse, LogEntry, ReplyBody, RequestContext, RequestItem, Subject};
use sealctl_core::ObjectKey;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use crate::approve::{self, Asked};
use crate::backup::Backup;
use crate::desktop::{self, Desktop};
use crate::exit::{self, fail};
use crate::machine::{self, Paired};
use crate::relay::{self, Relay};
use crate::store::Store;
use crate::volume::Volume;
use crate::{paths, util};

use session::Saved;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// How long a lock or the daemon's exit waits for one volume's mount.
const MOUNT_LIMIT: Duration = Duration::from_secs(120);

/// How far the phone's clock may be behind the machine's for a `lock` message.
const LOCK_SKEW_MS: u64 = 60_000;

/// Whether to apply the machine message `msg`, moving the high-water `seq` in `machine.json`
/// (protocol.md, Message body). Each install of the app numbers its messages by its own clock,
/// so a `seq` at or below the mark can come from another install whose clock is behind. A
/// `lock` applies whatever its `seq`: it is idempotent, and one made before this session is
/// ignored by its time. Any other message applies only when its `seq` is above the mark. The
/// mark never goes down.
pub(crate) fn take_message(
    file: &mut machine::MachineFile,
    msg: &sealctl_core::wire::MachineMessage,
) -> bool {
    let new = msg.seq > file.msg_seq;
    if new {
        file.msg_seq = msg.seq;
        let _ = file.save();
    }
    new || matches!(msg.kind, sealctl_core::wire::MessageKind::Lock { .. })
}

/// How long after its `releaseAt` a delayed action can still be pending: the relay deletes a
/// machine's record 15 minutes after it (protocol.md, Delayed approvals). One for an action on
/// the phone stays an hour, but `sealctl cancel` stops only what still waits.
const DELAYED_EXPIRES_MS: u64 = 15 * 60_000;

/// The longest delay of a delayed action (protocol.md, Delayed approvals): one announced
/// without its `releaseAt` takes effect by then.
const DELAYED_MAX_MS: u64 = 2 * 3_600_000;

/// The longest name shown from the phone (a machine, a place).
const NAME_MAX: usize = 60;

/// What a `notice` shows (protocol.md, Message body; SPEC 6.6): its desktop notification, if
/// any, and the action as `sealctl status` names it. `None` for a state this CLI does not know.
struct NoticeText {
    text: Option<String>,
    what: String,
}

/// The text of a `notice`. Names come from the phone: control and direction-changing
/// characters are dropped and they are cut to [`NAME_MAX`] characters. A kind this CLI does
/// not know is named "a sensitive action", as the relay's own note names it, never by its
/// code.
fn notice_text(n: &sealctl_core::wire::Notice, now: u64) -> Option<NoticeText> {
    let name = |s: Option<&str>| s.map(|s| desktop::clean(s, NAME_MAX)).filter(|s| !s.is_empty());
    let on = name(n.machine.as_deref())
        .map(|m| format!(" on {m}"))
        .unwrap_or_default();
    if n.what == "place" {
        let place = name(n.place.as_deref()).unwrap_or_else(|| "a new place".into());
        let what = format!("trusting the place {place}");
        let text = match n.state.as_str() {
            "pending" => {
                let at = delayed_at(n.at, now).0;
                Some(format!(
                    "Your phone trusted the place {place}. It skips the two-hour wait from {}. Not you? Run: sealctl cancel",
                    session::hhmm(at)
                ))
            }
            "cancelled" => Some(format!("Cancelled from your phone: {what}")),
            "done" => None,
            _ => return None,
        };
        return Some(NoticeText { text, what });
    }
    let what = match n.what.as_str() {
        "unseal_all" | "leave" => "leaving sealctl",
        "words" => "showing the words",
        "delete" => "deleting the relay data",
        _ => "a sensitive action",
    };
    let text = match n.state.as_str() {
        "pending" => {
            let when = delayed_at(n.at, now).1;
            Some(format!(
                "Your phone approved {what}{on} away from a trusted place. It takes effect {when}. Not you? Run: sealctl cancel"
            ))
        }
        "cancelled" => Some(format!("Cancelled from your phone: {what}{on}")),
        "done" => n.report.as_ref().map(|r| {
            format!(
                "{} handed back {} objects ({}). {} failed.",
                name(n.machine.as_deref()).unwrap_or_default(),
                r.done,
                r.to.iter()
                    .map(|t| desktop::clean(t, NAME_MAX))
                    .collect::<Vec<_>>()
                    .join(", "),
                r.failed
            )
        }),
        _ => return None,
    };
    Some(NoticeText {
        text,
        what: what.into(),
    })
}

/// When a delayed action announced at `now` takes effect, and how to say so.
fn delayed_at(at: Option<u64>, now: u64) -> (u64, String) {
    match at {
        Some(at) => (at, format!("at {}", session::hhmm(at))),
        None => (now + DELAYED_MAX_MS, "within 2 hours".into()),
    }
}

tokio::task_local! {
    /// Set while a socket request is handled: becomes `true` when its client closed the
    /// connection (Ctrl-C), which withdraws what it waits for on the phone.
    static GONE: tokio::sync::watch::Receiver<bool>;
}

/// Runs `work` for a client whose connection `gone` watches (an SSH agent connection): once
/// it says the client has gone, a wait for the phone in `work` ends and its request is
/// withdrawn, as for a daemon socket request.
pub async fn for_client<F: std::future::Future>(
    gone: tokio::sync::watch::Receiver<bool>,
    work: F,
) -> F::Output {
    GONE.scope(gone, work).await
}

/// Resolves once the client of the request being handled has gone; never outside a client's
/// request (`SEALCTL_NO_DAEMON`, unit tests).
async fn caller_gone() {
    match GONE.try_with(Clone::clone) {
        Ok(mut g) => {
            let _ = g.wait_for(|gone| *gone).await;
        }
        Err(_) => std::future::pending().await,
    }
}

fn caller_is_gone() -> bool {
    GONE.try_with(|g| *g.borrow()).unwrap_or(false)
}

fn caller_left() -> anyhow::Error {
    fail(exit::ERROR, "The command stopped waiting for your phone.")
}

/// A command that waited (for the phone, the pairing, its turn) and finds the session it
/// counted on Locked.
fn locked_meanwhile() -> anyhow::Error {
    fail(
        exit::ERROR,
        "The session locked while this command waited. Run it again.",
    )
}

/// Tests only (`test-hooks`): with a file `test-hold-<point>` in the state folder the daemon
/// stops at that point: it writes `test-held-<point>` there and goes on once the test removes
/// the first file, removing `test-held-<point>` as it goes (so each hold is seen afresh). A
/// race between two events at a known point, for the integration tests. Points: `reply` (an
/// answer from the phone in hand, before the caller checks it against locks), `open-turn`
/// (`open` has its turn and has not looked at the session yet) and `mount` (an auto volume of
/// an `open` is about to mount, the session checked Open).
#[allow(unused_variables)]
async fn test_hold(point: &str) {
    #[cfg(feature = "test-hooks")]
    if let Ok(dir) = paths::state_dir() {
        let hold = dir.join(format!("test-hold-{point}"));
        if hold.exists() {
            let held = dir.join(format!("test-held-{point}"));
            let _ = std::fs::write(&held, b"");
            while hold.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = std::fs::remove_file(&held);
        }
    }
}

/// Set in the daemon process (the rewrap after a phone key change starts from there).
pub static IN_DAEMON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The CLI version every socket request carries.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where events about a request go (`waiting`).
pub type Events = Arc<dyn Fn(Value) + Send + Sync>;

/// A remembered agent answer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Allowed {
    /// Agent name.
    pub agent: String,
    /// Repository id (or folder).
    pub repo: String,
    /// Secret name.
    pub name: String,
}

/// A delayed level 3 action this machine heard of.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Pending {
    /// Delayed id.
    pub id: String,
    /// What, as shown.
    pub what: String,
    /// The machine it concerns.
    pub machine: Option<String>,
    /// When it takes effect, Unix ms.
    pub at: u64,
}

/// The usage log (protocol.md, Machine status): uses wait here until a status that carried
/// them is acknowledged. Each status carries the oldest 50 waiting, and an `ack` removes only
/// what the acknowledged status carried.
#[derive(Default, Clone)]
struct UsageLog {
    /// Entries with their number, oldest first.
    entries: Vec<(u64, LogEntry)>,
    next: u64,
    /// `(status seq, number of the newest entry it carried)`, oldest first.
    carried: Vec<(u64, u64)>,
}

impl UsageLog {
    const KEEP: usize = 200;
    const PER_STATUS: usize = 50;

    fn push(&mut self, e: LogEntry) {
        self.next += 1;
        self.entries.push((self.next, e));
        if self.entries.len() > Self::KEEP {
            let drop = self.entries.len() - Self::KEEP;
            self.entries.drain(..drop);
        }
    }

    /// The entries the status `seq` carries, remembered for its `ack`: oldest first, at most
    /// [`Self::PER_STATUS`] and at most `budget` bytes of JSON, so that the sealed status or
    /// report fits. A status over its size fails every time, and the uses it carries are never
    /// acknowledged, so it would fail until a restart (seen 2026-12-03 to 12-06: fifty uses with
    /// long command lines). An entry too long by itself has its command cut; one that still does
    /// not fit is left out of the phone's log.
    fn carry(&mut self, seq: u64, budget: usize) -> Vec<LogEntry> {
        let mut out = Vec::new();
        let mut used = 2; // the brackets
        let mut last = None;
        let mut i = 0;
        while i < self.entries.len() && out.len() < Self::PER_STATUS {
            let mut len = entry_len(&self.entries[i].1);
            if out.is_empty() && used + len > budget {
                let e = &mut self.entries[i].1;
                for _ in 0..3 {
                    if used + len <= budget {
                        break;
                    }
                    cut_command(&mut e.command, used + len - budget);
                    len = entry_len(e);
                }
                if used + len > budget {
                    log::warn!("a use too long for a status was left out of the phone's log");
                    self.entries.remove(i);
                    continue;
                }
            }
            if used + len > budget {
                break;
            }
            used += len;
            last = Some(self.entries[i].0);
            out.push(self.entries[i].1.clone());
            i += 1;
        }
        if let Some(last) = last {
            self.carried.push((seq, last));
            if self.carried.len() > 100 {
                self.carried.remove(0);
            }
        }
        out
    }

    /// The phone stored status `seq`: its entries are done. Returns whether any are left.
    fn ack(&mut self, seq: u64) -> bool {
        let upto = self
            .carried
            .iter()
            .filter(|(s, _)| *s <= seq)
            .map(|(_, n)| *n)
            .max();
        self.carried.retain(|(s, _)| *s > seq);
        if let Some(upto) = upto {
            self.entries.retain(|(n, _)| *n > upto);
        }
        !self.entries.is_empty()
    }
}

/// The bytes `e` takes in a status's `log` array, with its comma.
fn entry_len(e: &LogEntry) -> usize {
    serde_json::to_vec(e).map_or(usize::MAX / 4, |v| v.len()) + 1
}

/// Cuts at least `over` bytes off `command` (at a character boundary) and marks the cut.
fn cut_command(command: &mut String, over: usize) {
    let mut keep = command.len().saturating_sub(over + '…'.len_utf8());
    while keep > 0 && !command.is_char_boundary(keep) {
        keep -= 1;
    }
    command.truncate(keep);
    command.push('…');
}

/// The longest status body that seals within [`sealctl_core::channel::MAX_STATUS`]
/// characters: base64url of `enc`, signature, body and tag, as for a request.
const STATUS_BODY_MAX: usize = sealctl_core::channel::MAX_STATUS / 4 * 3
    - (sealctl_core::request::MAX_SEALED / 4 * 3 - sealctl_core::request::MAX_BODY);

/// Bytes left free in a status or report besides its fields, for JSON escapes the length of
/// the fields did not count.
const BODY_SLACK: usize = 64;

/// How long statuses may fail before `status` and `doctor` say the phone has not heard from
/// this machine.
const STATUS_PROBLEM_AFTER_MS: u64 = 20 * 60 * 1000;

/// While statuses keep failing, the log says so again at most this often.
const STATUS_WARN_EVERY_MS: u64 = 60 * 60 * 1000;

/// A status not sent because the relay asked to wait (its `Retry-After`): not a failure.
#[derive(Debug)]
struct RelayWait(u64);

impl std::fmt::Display for RelayWait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the relay asked to wait {} s more", self.0)
    }
}

impl std::error::Error for RelayWait {}

impl State {
    /// A status or report reached the phone at `n`. Returns whether it ends a run of failures.
    fn status_delivered(&mut self, n: u64) -> bool {
        self.heard_at = n;
        self.failing_why = None;
        self.failing_since.take().is_some()
    }

    /// A status or report failed at `n` with `why` (names and relay errors, never values).
    /// Returns whether the log should say so now: the first failure after a success, then at
    /// most once an hour while they go on.
    fn status_failed(&mut self, n: u64, why: String) -> bool {
        self.failing_why = Some(why);
        match self.failing_since {
            None => {
                self.failing_since = Some(n);
                self.failing_warned = n;
                true
            }
            Some(_) if n.saturating_sub(self.failing_warned) >= STATUS_WARN_EVERY_MS => {
                self.failing_warned = n;
                true
            }
            Some(_) => false,
        }
    }

    /// The line `status` and `doctor` show while Open when statuses have failed for more than
    /// [`STATUS_PROBLEM_AFTER_MS`].
    fn status_problem(&self, n: u64) -> Option<String> {
        let since = self.failing_since?;
        let gone = n.saturating_sub(since);
        if !self.open || gone <= STATUS_PROBLEM_AFTER_MS {
            return None;
        }
        let why: String = self
            .failing_why
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(120)
            .collect();
        let mins = gone / 60_000;
        let age = if mins < 120 {
            format!("{mins} min")
        } else if mins < 48 * 60 {
            format!("{} h", mins / 60)
        } else {
            format!("{} days", mins / 1440)
        };
        Some(format!(
            "your phone has not heard from this machine for {age} (statuses failing: {why})"
        ))
    }

    /// When statuses may go out again at `n` (Unix ms; 0: now). The relay's `Retry-After` is
    /// at most an hour (plus 10% jitter here), so a time further ahead than that means the
    /// clock was set back since the refusal: it is dropped, and statuses go out again.
    fn status_retry_at(&mut self, n: u64) -> u64 {
        let most = (crate::relay::RETRY_AFTER_CAP + crate::relay::RETRY_AFTER_CAP / 10) * 1000;
        if self.status_retry_at > n.saturating_add(most) {
            self.status_retry_at = 0;
        }
        self.status_retry_at
    }

    /// The state of a daemon starting at `n` with `saved` from `session.json`.
    fn restored(saved: Saved, n: u64) -> State {
        State {
            sent_state: saved.told.clone().unwrap_or_default(),
            saved,
            last_client: n,
            ..State::default()
        }
    }

    /// The phone heard `state`, the lock deadline `deadline` and the work `work` (`None` when
    /// Locked).
    fn told(
        &mut self,
        state: String,
        busy: Vec<sealctl_core::wire::BusyVolume>,
        deadline: Option<u64>,
        work: Option<session::ToldWork>,
    ) {
        self.status_dirty = false;
        self.told_deadline = deadline;
        self.told_work = work;
        if self.saved.told.as_deref() != Some(state.as_str()) {
            self.saved.told = Some(state.clone());
            save_saved(&self.saved);
        }
        self.sent_state = state;
        self.sent_busy = busy;
    }

    /// The session state as a status tells it.
    fn state_word(&self) -> &'static str {
        if self.waiting_since.is_some() {
            "waiting"
        } else if self.open {
            "open"
        } else {
            "locked"
        }
    }
}

#[derive(Default)]
struct State {
    open: bool,
    /// When the session's `open` was sent, Unix ms: a `lock` message made more than a minute
    /// before it is old.
    opened_at: u64,
    saved: Saved,
    store_key: Option<ObjectKey>,
    keys: BTreeMap<String, ObjectKey>,
    allowed: BTreeSet<Allowed>,
    /// Own-approval keys the phone granted for the session ("Allow for this session" on an
    /// `own` card), by object id and the agent that asked (`None`: no agent). Wiped at the lock
    /// with the other keys (SPEC 6.5 step 1).
    own_kept: BTreeMap<(String, Option<String>), ObjectKey>,
    /// Parts of an `answers` list whose last part has not arrived yet.
    answers_parts: Vec<Allowed>,
    words: Option<String>,
    waiting_since: Option<u64>,
    log: UsageLog,
    pending: Vec<Pending>,
    clients: usize,
    last_client: u64,
    mounted: Vec<String>,
    channel: Option<tokio::task::JoinHandle<()>>,
    /// Machine channels of locks still running: each is closed at its lock's step 5, or at
    /// once when a new session starts its own (two sockets on one machine key evict each other).
    closing: Vec<tokio::task::JoinHandle<()>>,
    /// Counts the sessions opened; work started for one session never lands in a later one.
    generation: u64,
    /// Locks begun; each runs its slow steps after the one before it has finished.
    locks_begun: u64,
    /// Locks asked for: every lock begun, and a lock message that found no session Open. An
    /// `open` approved after one serves only the command that asked.
    lock_asks: u64,
    /// Opens the phone answered (or let time out) so far, and the last of them when the phone
    /// refused it: `(number, exit code, message)`. Callers that joined that open end the same
    /// way instead of asking again at once.
    open_tries: u64,
    open_refused: Option<(u64, i32, String)>,
    /// Busy-volume retries started (only the newest goes on).
    busy_retries: u64,
    status_dirty: bool,
    last_status: u64,
    /// When a status or report last reached the phone, Unix ms; 0 before the first.
    heard_at: u64,
    /// Since when statuses and reports fail (none reached the phone since), with the last
    /// error, and when the log last said so.
    failing_since: Option<u64>,
    failing_why: Option<String>,
    failing_warned: u64,
    /// When the relay said to send statuses again (a `Retry-After` on a failed one, as in its
    /// maintenance window), Unix ms; 0 when it did not. None goes out before then, and a
    /// failed one is sent again from then on instead of a minute later.
    status_retry_at: u64,
    /// The session state the last status told the phone (`open`, `waiting`, `locked`).
    sent_state: String,
    /// Volumes a lock could not close, while the session stays Locked (SPEC 6.5 step 3).
    busy: Vec<sealctl_core::wire::BusyVolume>,
    /// The busy volumes the last status told the phone.
    sent_busy: Vec<sealctl_core::wire::BusyVolume>,
    /// The lock deadline the last status told the phone (its time plus its `left`, capped by
    /// its `stop`), Unix ms; `None` when it said Locked.
    told_deadline: Option<u64>,
    /// When a status for a moved deadline was last tried (SPEC 6.6), Unix ms.
    deadline_status_at: u64,
    /// What the last status told the phone of the work (`None` when it said Locked).
    told_work: Option<session::ToldWork>,
    /// When a status for each reason of the activity rule was last tried (SPEC 6.4).
    activity_tried: session::ActivityTried,
    keys_used_month: u64,
}

/// The daemon.
pub struct Daemon {
    st: Mutex<State>,
    asking: tokio::sync::Mutex<()>,
    /// Held from the check that the session is Locked through the `open` it asks for, so that
    /// callers arriving meanwhile join that open instead of sending their own (SPEC 6.3).
    opening: tokio::sync::Mutex<()>,
    paired: tokio::sync::Mutex<Paired>,
    relay: Relay,
    inproc: bool,
    shutdown: tokio::sync::Notify,
    /// The number of locks whose slow steps have finished (see `State::locks_begun`).
    locks_done: tokio::sync::watch::Sender<u64>,
    /// Held while volumes are mounted or a lock runs its backups and unmounts.
    volumes: tokio::sync::Mutex<()>,
    /// Set when the daemon begins to exit: no session opens any more, and on-lock backups
    /// still running stop, so the exit's unmount and last status come within the service
    /// manager's stop timeout.
    exiting: tokio::sync::watch::Sender<bool>,
    /// The same for restic, which runs on a blocking thread.
    stop_backups: Arc<std::sync::atomic::AtomicBool>,
    /// The secret files it serves (SPEC 28.2).
    files: files::Served,
    #[cfg(test)]
    t: testing::Hooks,
}

/// What a lock took from the session at once (SPEC 6.5 step 1), for the slow steps.
struct Closing {
    /// Its place among the locks.
    turn: u64,
    was_open: bool,
    /// On-lock backups run (step 2); `jobs` are the ones configured.
    #[cfg_attr(not(test), allow(dead_code))]
    backups: bool,
    jobs: Vec<(Backup, ObjectKey, BTreeMap<String, Zeroizing<String>>)>,
    /// The machine channel it closes at step 5.
    channel: Option<tokio::task::Id>,
}

fn key_name(p: &str, i: &str) -> String {
    format!("{p}:{i}")
}

fn copy_key(k: &ObjectKey) -> ObjectKey {
    ObjectKey::from_bytes(k.as_bytes()).expect("16 bytes")
}

/// Keys handed to one command (`grant: once`) or held by the session.
pub struct KeySet(pub BTreeMap<String, ObjectKey>);

impl KeySet {
    fn get(&self, p: &str, i: &str) -> Option<ObjectKey> {
        self.0.get(&key_name(p, i)).map(copy_key)
    }
}

fn load_saved() -> Saved {
    paths::session_file()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_saved(s: &Saved) {
    if let (Ok(p), Ok(b)) = (paths::session_file(), serde_json::to_vec(s)) {
        let _ = paths::ensure_private_dir(p.parent().expect("state dir"));
        let _ = paths::write_private(&p, &b);
    }
}

/// Has the time of the session in `saved` run out at `n`? `Some(true)` past the hard stop, or
/// when the wall clock went back more than a minute behind the last work (neither idle time nor
/// the hard stop can be trusted then, so the credit goes too); `Some(false)` when the idle
/// allowance is used up.
fn expired(saved: &Saved, n: u64) -> Option<bool> {
    if saved.past_hard_stop(n) || saved.last_work > n + 60_000 {
        Some(true)
    } else if saved.left(n) == 0 {
        Some(false)
    } else {
        None
    }
}

/// Remembered answers from the phone (`answers.json`).
pub fn load_answers() -> Vec<Allowed> {
    paths::answers_file()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_answers(a: &[Allowed]) {
    if let (Ok(p), Ok(b)) = (paths::answers_file(), serde_json::to_vec_pretty(a)) {
        let _ = paths::write_private(&p, &b);
    }
}

fn now() -> u64 {
    machine::now_ms()
}

/// What a `values` call needs.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct ValuesReq {
    /// Secret names.
    pub names: Vec<String>,
    /// Agent name, if an agent asks.
    #[serde(default)]
    pub agent: Option<String>,
    /// Command (masked by the daemon before it goes anywhere).
    #[serde(default)]
    pub cmd: String,
    /// Working folder.
    #[serde(default)]
    pub cwd: String,
    /// Subject of the request.
    #[serde(default)]
    pub subject: Option<(String, String)>,
    /// Nobody watches a terminal: show a desktop notification while waiting.
    #[serde(default)]
    pub notify: bool,
    /// What the notification says, when the asker knows better than the request (the SSH
    /// agent: the program that asked for the signature). Never from the socket.
    #[serde(skip)]
    pub about: Option<crate::desktop::About>,
    /// Seal this value as the one name asked for, in place of the value there, once the use is
    /// approved; nothing is read then (a tool's new secret file, SPEC 28.2). Never from the
    /// socket.
    #[serde(skip)]
    pub replace: Option<NewValue>,
}

/// A value to seal in place of a secret's; its bytes never show in `Debug`.
#[derive(Clone, Default)]
pub struct NewValue(pub Zeroizing<Vec<u8>>);

impl std::fmt::Debug for NewValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NewValue({} bytes)", self.0.len())
    }
}

impl Daemon {
    /// A daemon for this machine's pairing.
    pub fn new(inproc: bool) -> Result<Arc<Daemon>> {
        let paired = machine::load()?;
        let relay = Relay::new(&paired.file.relay)?;
        Ok(Self::with(
            paired,
            relay,
            inproc,
            State::restored(load_saved(), now()),
        ))
    }

    fn with(paired: Paired, relay: Relay, inproc: bool, st: State) -> Arc<Daemon> {
        Arc::new(Daemon {
            st: Mutex::new(st),
            asking: tokio::sync::Mutex::new(()),
            opening: tokio::sync::Mutex::new(()),
            paired: tokio::sync::Mutex::new(paired),
            relay,
            inproc,
            shutdown: tokio::sync::Notify::new(),
            locks_done: tokio::sync::watch::channel(0).0,
            volumes: tokio::sync::Mutex::new(()),
            exiting: tokio::sync::watch::channel(false).0,
            stop_backups: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            files: files::Served::default(),
            #[cfg(test)]
            t: testing::Hooks::default(),
        })
    }

    /// Wall clock, Unix ms (a test may set it).
    fn now(&self) -> u64 {
        #[cfg(test)]
        {
            let t = self.t.now.load(std::sync::atomic::Ordering::SeqCst);
            if t != 0 {
                return t;
            }
        }
        now()
    }

    /// Input idle time in seconds (a test may set it).
    fn idle_input(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(v) = *self.t.idle.lock().unwrap() {
            return v;
        }
        idle_input_secs()
    }

    /// The secret store (a test may give its own).
    fn store(&self) -> Result<Store> {
        #[cfg(test)]
        if let Some(dir) = self.t.store.lock().unwrap().clone() {
            return Store::at(&dir);
        }
        Store::configured()
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The turn to open the session (SPEC 6.3): a caller that finds an open pending waits for it
    /// and is told it is waiting for the phone, like the caller that asked. On an Open session the
    /// other holder usually needs the turn only for a moment, so the caller is told only when the
    /// phone is being asked or the turn has not come within half a second.
    ///
    /// A caller that joined a pending open (the session was Locked) ends with it when the phone
    /// refused it (declined, no answer) instead of asking again at once; after a `once` grant,
    /// a withdrawn request or a relay error it goes on and asks for itself. A caller that found
    /// the session Open waited for no request: it goes on whatever happened meanwhile. A caller
    /// whose client leaves (Ctrl-C) while it waits stops waiting.
    async fn join_open(&self, ev: &Events) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        if let Ok(g) = self.opening.try_lock() {
            return Ok(g);
        }
        let (pending, phone, tries) = {
            let st = self.st();
            (!st.open, !st.open || st.waiting_since.is_some(), st.open_tries)
        };
        let g = 'turn: {
            if !phone {
                let soon = tokio::time::timeout(Duration::from_millis(500), self.opening.lock());
                if let Ok(g) = soon.await {
                    break 'turn g;
                }
            }
            ev(json!({"event": "waiting"}));
            tokio::select! {
                g = self.opening.lock() => g,
                () = caller_gone() => return Err(caller_left()),
            }
        };
        if pending {
            let st = self.st();
            if let Some((n, code, msg)) = &st.open_refused {
                if *n == st.open_tries && *n > tries {
                    return Err(fail(*code, msg.clone()));
                }
            }
        }
        Ok(g)
    }

    /// Asks the phone; one request at a time.
    async fn ask(
        self: &Arc<Self>,
        body: sealctl_core::wire::RequestBody,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<ReplyBody> {
        let turn = self.turn(ev).await?;
        self.ask_in_turn(&turn, body, ev, desktop).await
    }

    /// The turn to ask the phone. A caller that finds another request on the phone waits for
    /// the phone too, and is told so; its client leaving (Ctrl-C) ends the wait.
    async fn turn(&self, ev: &Events) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        match self.asking.try_lock() {
            Ok(t) => Ok(t),
            Err(_) => {
                ev(json!({"event": "waiting"}));
                tokio::select! {
                    t = self.asking.lock() => Ok(t),
                    () = caller_gone() => Err(caller_left()),
                }
            }
        }
    }

    /// [`Daemon::ask`] with the turn already taken. The client closing its connection (Ctrl-C)
    /// withdraws the request: dropping the wait closes its socket, and the relay takes the
    /// request off the phone, so an answer that still comes grants nothing.
    async fn ask_in_turn(
        self: &Arc<Self>,
        _turn: &tokio::sync::MutexGuard<'_, ()>,
        body: sealctl_core::wire::RequestBody,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<ReplyBody> {
        if caller_is_gone() {
            return Err(caller_left());
        }
        self.st().waiting_since = Some(self.now());
        self.st().status_dirty = true;
        ev(json!({"event": "waiting"}));
        // Nobody watches a terminal (the SSH agent, git signing, credential helpers, scheduled
        // backups): a desktop notification says what waits, also when an agent made the request
        // and also when this daemon was started from an agent's shell (SPEC 5.2).
        let shown = if desktop.show {
            let about = desktop.about.clone().unwrap_or_else(|| desktop::about(&body));
            #[cfg(test)]
            self.t.event(format!("desktop {}", about.line()));
            desktop::waiting(&about)
        } else {
            None
        };
        let r = tokio::select! {
            r = self.send_ask(body) => r,
            () = caller_gone() => Err(caller_left()),
        };
        if r.is_ok() {
            test_hold("reply").await;
        }
        if let Some(shown) = shown {
            shown.answered(match &r {
                Ok(Some(reply)) if reply.ok => Some(desktop::Outcome::Approved),
                Ok(Some(_)) => Some(desktop::Outcome::Declined),
                Err(e) if exit::code_of(e) == exit::NO_ANSWER => Some(desktop::Outcome::Expired),
                // withdrawn (the asker left), delayed, or the relay failed: nothing to show
                _ => None,
            });
        }
        let told_waiting = {
            let mut st = self.st();
            st.waiting_since = None;
            st.open && st.sent_state == "waiting"
        };
        // A status went out during the wait and said `waiting`: the phone hears the session is
        // Open again before this caller's next request (or the next caller's) reaches it.
        if told_waiting && !self.inproc {
            if let Err(e) = self.send_status().await {
                log::info!("status: {e:#}");
            }
        }
        match r {
            Ok(Some(reply)) if reply.ok => {
                if let Some(w) = &reply.w {
                    self.st().words = Some(w.clone());
                }
                ev(json!({"event": "answered"}));
                Ok(reply)
            }
            Ok(Some(reply)) => {
                if reply.err.as_deref() == Some("declined") {
                    self.count_declined();
                }
                Err(approve::refusal(&reply, None, None))
            }
            Ok(None) => Err(fail(exit::ERROR, "The phone delayed a routine request.")),
            Err(e) => {
                // the lock's slow steps run in the background: other requests do not wait
                // behind a running lock's backups with this one
                if exit::code_of(&e) == exit::NOT_PAIRED {
                    self.lock_soon("unpaired", true, |_| Some(false));
                }
                Err(e)
            }
        }
    }

    /// Sends one request and waits for the phone: its reply, or `None` when delayed.
    async fn send_ask(&self, body: sealctl_core::wire::RequestBody) -> Result<Option<ReplyBody>> {
        #[cfg(test)]
        if let Some(c) = self.t.canned() {
            self.t.event(format!("ask {}", body.why));
            if let Some(g) = c.gate {
                if let Ok(p) = g.acquire().await {
                    p.forget();
                }
            }
            if c.reply.err.as_deref() == Some(testing::UNPAIRED) {
                return Err(exit::unpaired());
            }
            return Ok(Some(c.reply));
        }
        match approve::send_shared(&self.relay, &self.paired, body, &mut |_| {}, approve::WAIT).await? {
            Asked::Reply { reply, .. } => Ok(Some(reply)),
            Asked::Delayed { .. } => Ok(None),
        }
    }

    fn count_declined(&self) {
        let p = paths::month_file();
        if let Ok(p) = p {
            let mut v: Value = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(json!({}));
            let month = crate::clock::now_local("%Y-%m");
            if v["month"] != month {
                v = json!({"month": month, "keysUsed": 0, "declined": 0});
            }
            v["declined"] = json!(v["declined"].as_u64().unwrap_or(0) + 1);
            let _ = paths::write_private(&p, v.to_string().as_bytes());
        }
    }

    fn count_used(&self, n: u64) {
        if let Ok(p) = paths::month_file() {
            let mut v: Value = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(json!({}));
            let month = crate::clock::now_local("%Y-%m");
            if v["month"] != month {
                v = json!({"month": month, "keysUsed": 0, "declined": 0});
            }
            v["keysUsed"] = json!(v["keysUsed"].as_u64().unwrap_or(0) + n);
            let _ = paths::write_private(&p, v.to_string().as_bytes());
        }
        self.st().keys_used_month += n;
    }

    async fn context(
        &self,
        agent: Option<&str>,
        cmd: &str,
        cwd: &str,
        subject: Option<(String, String)>,
    ) -> RequestContext {
        let paired = self.paired.lock().await;
        let cwd_path = if cwd.is_empty() {
            std::env::current_dir().unwrap_or_default()
        } else {
            std::path::PathBuf::from(cwd)
        };
        let mut ctx = approve::context(&paired, agent, cmd, &cwd_path);
        ctx.subject = subject.map(|(k, n)| Subject { kind: k, name: n });
        ctx
    }

    /// The items an `open` asks for: the store key, auto volumes, backups.
    fn open_items(store: &Store) -> Result<Vec<RequestItem>> {
        let mut items = vec![store.request_item()?];
        for v in Volume::list()? {
            if v.auto() {
                items.push(v.request_item());
            }
        }
        for b in Backup::list()? {
            items.push(b.request_item());
        }
        Ok(items)
    }

    /// Opens the session (or gets keys once). `extra` items are asked for too.
    async fn open_session(
        self: &Arc<Self>,
        extra: Vec<RequestItem>,
        uses: Vec<AgentUse>,
        ctx: RequestContext,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<(bool, KeySet)> {
        // unit tests have no store; they open with `open_with`
        #[cfg(test)]
        if self.t.offline() {
            return Err(fail(exit::NOT_FOUND, "no store in unit tests"));
        }
        let store = Store::configured()?;
        let new_store = store.id_file()?.is_none();
        let mut items = Self::open_items(&store)?;
        for e in extra {
            if !items.iter().any(|i| i.purpose == e.purpose && i.id == e.id) {
                items.push(e);
            }
        }
        let store_id = store.id.clone();
        self.open_with(items, &store_id, uses, ctx, ev, desktop, |set, words| {
            if new_store {
                let k = set
                    .get(&key_name("secrets", &store.id))
                    .context("no store key in the reply")?;
                store.write_id(&store.new_id_file(words, k))?;
            }
            Ok(())
        })
        .await
    }

    /// The `open` request for `items` and what follows the answer; `first` runs before the
    /// session takes the keys (a new store writes its `.id` file).
    #[allow(clippy::too_many_arguments)]
    async fn open_with(
        self: &Arc<Self>,
        items: Vec<RequestItem>,
        store_id: &str,
        uses: Vec<AgentUse>,
        ctx: RequestContext,
        ev: &Events,
        desktop: &Desktop,
        first: impl FnOnce(&BTreeMap<String, ObjectKey>, &str) -> Result<()>,
    ) -> Result<(bool, KeySet)> {
        let mut body = approve::body("open");
        body.keys = items.clone();
        body.uses = uses;
        body.ctx = Some(ctx);
        let (work, lock_asks) = {
            let st = self.st();
            (st.saved.worked, st.lock_asks)
        };
        body.work = Some(work);
        if self.is_exiting() {
            return Err(fail(
                exit::ERROR,
                "The sealctl daemon is stopping. Run the command again.",
            ));
        }
        let asked_at = self.now();
        let reply = self.ask(body, ev, desktop).await;
        {
            // the end of this open, for the callers that joined it
            let mut st = self.st();
            let answered = match &reply {
                Ok(_) => true,
                Err(e) => matches!(exit::code_of(e), exit::DECLINED | exit::NO_ANSWER),
            };
            if answered {
                st.open_tries += 1;
                st.open_refused = match &reply {
                    Ok(_) => None,
                    Err(e) => Some((st.open_tries, exit::code_of(e), exit::message_of(e))),
                };
            }
        }
        let reply = reply?;
        let keys = approve::keys_from(&reply, &items)?;
        let words = reply.w.clone().unwrap_or_default();
        let mut set = BTreeMap::new();
        for (item, key) in items.iter().zip(keys) {
            set.insert(key_name(&item.purpose, &item.id), key);
        }
        first(&set, &words)?;
        let session = reply.grant.as_deref() == Some("session");
        if session {
            let n = self.now();
            let generation = {
                let mut st = self.st();
                // Checked under the same lock that opens the session: a lock asked for while
                // the phone was asked (`sealctl lock`, a lock message), or an exit, leaves the
                // keys with this command only (as `once`).
                if self.is_exiting() || st.lock_asks != lock_asks {
                    return Ok((false, KeySet(set)));
                }
                st.open = true;
                st.opened_at = asked_at;
                // past the hard stop, or saved while the clock was ahead: a new day of credit
                if expired(&st.saved, n) == Some(true) || st.saved.first_open.is_some_and(|f| f > n) {
                    st.saved.reset_credit();
                }
                if st.saved.first_open.is_none() {
                    st.saved.first_open = Some(n);
                }
                st.saved.cap = u64::from(reply.cap.unwrap_or(600));
                st.saved.base = u64::from(reply.base.unwrap_or(600));
                st.saved.rate = u64::from(reply.rate.unwrap_or(0));
                st.saved.place = reply.place.clone();
                st.saved.lock_reason = None;
                st.busy.clear();
                st.saved.work(n);
                st.store_key = set.get(&key_name("secrets", store_id)).map(copy_key);
                for (k, v) in &set {
                    st.keys.insert(k.clone(), copy_key(v));
                }
                st.status_dirty = true;
                st.generation += 1;
                save_saved(&st.saved);
                st.generation
            };
            // The phone hears the session is Open before this caller (or one that joined the
            // open) sends its next request, not when the machine channel gets to it.
            if !self.inproc {
                if let Err(e) = self.send_status().await {
                    log::info!("status: {e:#}");
                    // tried again at the next tick
                    self.st().last_status = 0;
                }
            }
            self.mount_auto(generation).await;
            if !self.inproc {
                self.start_channel(generation);
            }
        }
        Ok((session, KeySet(set)))
    }

    /// Mounts the auto volumes of session `generation`, while it stays Open. A lock meanwhile
    /// unmounts after the mount in progress (both hold `volumes`), or after [`MOUNT_LIMIT`].
    async fn mount_auto(self: &Arc<Self>, generation: u64) {
        let _volumes = self.volumes.lock().await;
        // unit tests mount one simulated volume, `safe`, never the developer's
        #[cfg(test)]
        if self.t.offline() {
            let me = self.clone();
            let job = async move {
                me.t.mount.pass("mount", &me.t).await;
                Ok(true)
            };
            self.mount_one("safe".into(), job).await;
            return;
        }
        let vols: Vec<Volume> = Volume::list()
            .unwrap_or_default()
            .into_iter()
            .filter(|v| v.auto())
            .collect();
        for v in vols {
            let key = {
                let st = self.st();
                if !st.open || st.generation != generation || self.is_exiting() {
                    return;
                }
                st.keys.get(&key_name("volume", &v.id)).map(copy_key)
            };
            let Some(key) = key else { continue };
            let name = v.name.clone();
            let job = async move {
                test_hold("mount").await;
                tokio::task::spawn_blocking(move || {
                    let was = v.is_open();
                    crate::volume::open_with(&v, &key, None).map(|_| !was)
                })
                .await
                .map_err(|_| anyhow::anyhow!("the mount stopped"))?
            };
            self.mount_one(name, job).await;
        }
    }

    /// Mounts one volume (`job` gives whether it mounted it). A mount that hangs (a password
    /// prompt nobody sees, a stuck disk image) holds up the locks' unmounts for [`MOUNT_LIMIT`]
    /// at most, and the daemon's exit not at all; if it finishes later, after the session
    /// locked, the volume is closed again.
    async fn mount_one(
        self: &Arc<Self>,
        name: String,
        job: impl std::future::Future<Output = Result<bool>> + Send + 'static,
    ) {
        let mut job = tokio::spawn(job);
        let mut exiting = self.exiting.subscribe();
        // the daemon's exit does not wait for it either: the service manager gives it a minute
        let done = tokio::select! {
            r = tokio::time::timeout(MOUNT_LIMIT, &mut job) => r.ok(),
            _ = exiting.wait_for(|e| *e) => None,
        };
        match done {
            Some(Ok(Ok(true))) => self.st().mounted.push(name),
            Some(Ok(Ok(false))) | Some(Err(_)) => {}
            Some(Ok(Err(e))) => log::warn!("mounting {name}: {e:#}"),
            None => {
                log::warn!("mounting {name} did not finish in {} s", MOUNT_LIMIT.as_secs());
                let me = self.clone();
                tokio::spawn(async move {
                    if !matches!(job.await, Ok(Ok(true))) {
                        return;
                    }
                    // a session Open by now (this one, or one approved since) keeps it
                    let _volumes = me.volumes.lock().await;
                    let open = me.st().open;
                    if open {
                        me.st().mounted.push(name);
                    } else {
                        me.close_volumes(Some(std::slice::from_ref(&name)), false).await;
                    }
                });
            }
        }
    }

    /// The Open session's store key, after the timers are checked again: the request may have
    /// waited (for the phone, the pairing, its turn) since its first check.
    fn session_store_key(self: &Arc<Self>) -> Result<ObjectKey> {
        self.expire();
        let key = if self.is_exiting() {
            None
        } else {
            self.st().store_key.as_ref().map(copy_key)
        };
        key.ok_or_else(locked_meanwhile)
    }

    /// `open`.
    pub async fn op_open(
        self: &Arc<Self>,
        ctx: RequestContext,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<Value> {
        self.expire();
        let _opening = self.join_open(ev).await?;
        test_hold("open-turn").await;
        if !self.st().open {
            let (session, _) = self.open_session(vec![], vec![], ctx, ev, desktop).await?;
            if !session {
                return Ok(json!({"left": 0, "once": true}));
            }
        }
        let left = self.st().saved.left(self.now());
        Ok(json!({"left": left}))
    }

    /// `values`: secret values for names, with the caller's context.
    pub async fn op_values(
        self: &Arc<Self>,
        req: ValuesReq,
        ev: &Events,
    ) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
        self.expire();
        let store = self.store()?;
        let mut headers = Vec::new();
        for n in &req.names {
            headers.push((n.clone(), store.header(n)?));
        }
        let repo = {
            let cwd = if req.cwd.is_empty() {
                std::env::current_dir().unwrap_or_default()
            } else {
                req.cwd.clone().into()
            };
            approve::repo_of(&cwd)
                .map(|r| r.id)
                .unwrap_or_else(|| cwd.display().to_string())
        };
        let ctx = self
            .context(req.agent.as_deref(), &req.cmd, &req.cwd, req.subject.clone())
            .await;
        let mut ctx_n = ctx.clone();
        ctx_n.names = req.names.iter().take(10).cloned().collect();
        let desktop = Desktop {
            show: req.notify,
            about: req.about.clone(),
        };
        // what is not covered yet is judged after any pending open: a caller that joined it may
        // find its uses granted for the session already
        let opening = self.join_open(ev).await?;
        // the waits before (the context, the turn) may have taken the session past its time
        self.expire();
        // the uses this agent has neither for the session (`st`, read under the state lock with
        // whatever goes with it) nor remembered
        let needed = |st: &State, remembered: &[Allowed]| -> Vec<AgentUse> {
            let Some(a) = &req.agent else { return vec![] };
            let names: Vec<String> = req
                .names
                .iter()
                .filter(|n| {
                    let al = Allowed {
                        agent: a.clone(),
                        repo: repo.clone(),
                        name: (*n).clone(),
                    };
                    !st.allowed.contains(&al) && !remembered.contains(&al)
                })
                .cloned()
                .collect();
            if names.is_empty() {
                return vec![];
            }
            vec![AgentUse {
                agent: a.clone(),
                repository: repo.clone(),
                names,
            }]
        };
        // what the session covers and whether it is Open, read together: a lock in between
        // would leave uses counted as covered for the `open` that follows
        let remembered = load_answers();
        let (was_open, mut generation, uses) = {
            let st = self.st();
            (st.open, st.generation, needed(&st, &remembered))
        };
        let mut once_store_key: Option<ObjectKey> = None;
        // Agent uses are kept for the session only when the phone granted `session`, and only
        // by the session that was asked: one that locked meanwhile does not hand them to the
        // next. A `once` answer covers this call and nothing after it.
        let keep_uses = |uses: &[AgentUse], generation: u64| {
            let mut st = self.st();
            if !st.open || st.generation != generation {
                return;
            }
            for u in uses {
                for n in &u.names {
                    st.allowed.insert(Allowed {
                        agent: u.agent.clone(),
                        repo: u.repository.clone(),
                        name: n.clone(),
                    });
                }
            }
        };
        if !was_open {
            let (session, set) = self
                .open_session(vec![], uses.clone(), ctx_n.clone(), ev, &desktop)
                .await?;
            generation = self.st().generation;
            if session {
                // kept before the turn passes on, so a caller that joined this open finds these
                // uses covered
                keep_uses(&uses, generation);
            } else {
                once_store_key = set.get("secrets", &store.id);
            }
        }
        drop(opening);
        // judged again once it is this caller's turn: an answer to another request of the same
        // agent meanwhile may cover these uses for the session
        let turn = if was_open && !uses.is_empty() {
            Some(self.turn(ev).await?)
        } else {
            None
        };
        let uses = match &turn {
            Some(_) => {
                // the wait for the turn may have taken the session past its time, or a lock
                // came meanwhile: the phone is not asked for uses of a session that is gone
                self.expire();
                let remembered = load_answers();
                let st = self.st();
                if !st.open || self.is_exiting() {
                    return Err(locked_meanwhile());
                }
                generation = st.generation;
                needed(&st, &remembered)
            }
            None => uses,
        };
        if let (Some(turn), false) = (&turn, uses.is_empty()) {
            let mut body = approve::body("agent");
            body.uses = uses.clone();
            body.ctx = Some(ctx_n.clone());
            let reply = self.ask_in_turn(turn, body, ev, &desktop).await?;
            if reply.grant.as_deref() == Some("session") {
                keep_uses(&uses, generation);
            }
            if reply.remember == Some(true) {
                let mut a = load_answers();
                for u in &uses {
                    for n in &u.names {
                        a.push(Allowed {
                            agent: u.agent.clone(),
                            repo: u.repository.clone(),
                            name: n.clone(),
                        });
                    }
                }
                a.sort();
                a.dedup();
                save_answers(&a);
            }
        }
        drop(turn);
        let store_key = match once_store_key {
            Some(k) => k,
            None => self.session_store_key()?,
        };
        // own-approval secrets: an `own` request every time, unless the phone allowed that
        // object for this session to the same agent (or to no agent: an SSH signature's agent is
        // the one its program runs under)
        let own_agent = req
            .agent
            .clone()
            .or_else(|| req.about.as_ref().and_then(|a| a.agent.clone()));
        let mut own_keys = BTreeMap::new();
        {
            let st = self.st();
            if st.open {
                for (_, h) in &headers {
                    if let Some(k) = st.own_kept.get(&(h.file_id.clone(), own_agent.clone())) {
                        own_keys.insert(h.file_id.clone(), copy_key(k));
                    }
                }
            }
        }
        let own: Vec<RequestItem> = headers
            .iter()
            .filter(|(_, h)| {
                h.mode == sealctl_core::sealed::Mode::OwnApproval && !own_keys.contains_key(&h.file_id)
            })
            .map(|(_, h)| crate::store::own_item(&store, h))
            .collect::<Result<_>>()?;
        if !own.is_empty() {
            let mut body = approve::body("own");
            body.keys = own.clone();
            body.ctx = Some(ctx_n.clone());
            let asked_in = self.st().generation;
            let reply = self.ask(body, ev, &desktop).await?;
            let keys = approve::keys_from(&reply, &own)?;
            // "Allow for this session": kept until the lock, only by the session that was asked
            // and while it is Open (a once-open session keeps nothing)
            if reply.grant.as_deref() == Some("session") {
                let mut st = self.st();
                if st.open && st.generation == asked_in {
                    for (item, key) in own.iter().zip(&keys) {
                        st.own_kept
                            .insert((item.id.clone(), own_agent.clone()), copy_key(key));
                    }
                }
            }
            for (item, key) in own.iter().zip(keys) {
                own_keys.insert(item.id.clone(), key);
            }
        }
        let mut out = Vec::new();
        if let Some(new) = &req.replace {
            let [(name, _)] = headers.as_slice() else {
                return Err(fail(exit::USAGE, "one secret is replaced at a time"));
            };
            // under the store's write lock, with the header read under it (a rewrap may have
            // moved it meanwhile), as `store set --force` and `store mv` write
            let _writing = store.lock_writes()?;
            let h = store.header(name)?;
            if h.mode == sealctl_core::sealed::Mode::OwnApproval {
                // the key this use was approved with: the same object, a new value
                let k = own_keys.get(&h.file_id).context("own key")?;
                store.write(name, h.mode, k, &h.words, &new.0, Some(&h.file_id))?;
            } else {
                let words = store.id_file()?.map(|f| f.words).unwrap_or_default();
                store.write(
                    name,
                    sealctl_core::sealed::Mode::StoreKey,
                    &store_key,
                    &words,
                    &new.0,
                    None,
                )?;
            }
        }
        for (name, h) in headers.iter().filter(|_| req.replace.is_none()) {
            let v = if h.mode == sealctl_core::sealed::Mode::OwnApproval {
                let k = own_keys.get(&h.file_id).context("own key")?;
                store.read(name, k)?
            } else {
                store.read(name, &store_key)?
            };
            out.push((name.clone(), v));
        }
        let n = self.now();
        {
            let mut st = self.st();
            if st.open {
                st.saved.work(n);
                save_saved(&st.saved);
            }
            st.log.push(LogEntry {
                time: n,
                agent: req.agent.clone(),
                repository: Some(repo),
                command: ctx.command.clone(),
                names: req.names.clone(),
                own: !own.is_empty(),
            });
            st.status_dirty = true;
        }
        self.count_used(req.names.len() as u64);
        Ok(out)
    }

    /// `keys`: object keys for volume and backup commands. Returns the keys and the words.
    pub async fn op_keys(
        self: &Arc<Self>,
        items: Vec<RequestItem>,
        subject: Option<(String, String)>,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<(Vec<ObjectKey>, String)> {
        self.expire();
        let held = || -> Option<(Vec<ObjectKey>, String)> {
            let st = self.st();
            if !st.open || self.is_exiting() || items.iter().any(|i| i.words.is_none()) {
                return None;
            }
            let keys = items
                .iter()
                .map(|i| st.keys.get(&key_name(&i.purpose, &i.id)).map(copy_key))
                .collect::<Option<Vec<_>>>()?;
            Some((keys, st.words.clone().unwrap_or_default()))
        };
        if let Some(h) = held() {
            return Ok(h);
        }
        let ctx = self.context(None, "", "", subject).await;
        let opening = self.join_open(ev).await?;
        if !self.st().open {
            let (_, set) = self.open_session(items.clone(), vec![], ctx, ev, desktop).await?;
            let keys = items
                .iter()
                .map(|i| set.get(&i.purpose, &i.id).context("missing key"))
                .collect::<Result<Vec<_>>>()?;
            let w = self.st().words.clone().unwrap_or_default();
            return Ok((keys, w));
        }
        drop(opening);
        // the session was opened while this request waited for that open (and its time has
        // not run out since)
        self.expire();
        if let Some(h) = held() {
            return Ok(h);
        }
        let generation = self.st().generation;
        let mut body = approve::body("keys");
        body.keys = items.clone();
        body.ctx = Some(ctx);
        let reply = self.ask(body, ev, desktop).await?;
        let keys = approve::keys_from(&reply, &items)?;
        // kept only by the session that asked: one that locked meanwhile does not hand them
        // to the next
        if reply.grant.as_deref() == Some("session") {
            let mut st = self.st();
            if !st.open || st.generation != generation {
                return Ok((keys, reply.w.unwrap_or_default()));
            }
            for (i, k) in items.iter().zip(keys.iter()) {
                st.keys.insert(key_name(&i.purpose, &i.id), copy_key(k));
            }
        }
        Ok((keys, reply.w.unwrap_or_default()))
    }

    /// `keys` for a boot volume at boot (SPEC 13.1), in `boot-open`'s own process: always a
    /// `keys` request for these items, whatever the session's state; the keys go to the command
    /// that asked and are never kept.
    pub async fn op_keys_only(
        self: &Arc<Self>,
        items: Vec<RequestItem>,
        subject: Option<(String, String)>,
        cmd: &str,
        ev: &Events,
        desktop: &Desktop,
    ) -> Result<(Vec<ObjectKey>, String)> {
        let ctx = self.context(None, cmd, "", subject).await;
        let mut body = approve::body("keys");
        body.keys = items.clone();
        body.ctx = Some(ctx);
        let reply = self.ask(body, ev, desktop).await?;
        let keys = approve::keys_from(&reply, &items)?;
        Ok((keys, reply.w.unwrap_or_default()))
    }

    /// `store`: write or rename a secret with the store key.
    pub async fn op_store(self: &Arc<Self>, req: &Value, ev: &Events) -> Result<Value> {
        self.expire();
        let store = self.store()?;
        let action = req["action"].as_str().unwrap_or("");
        let name = req["name"].as_str().unwrap_or("").to_string();
        crate::store::check_name(&name)?;
        // a `once` key serves this write only; it never goes into the session's state
        let mut once_key: Option<ObjectKey> = None;
        let opening = self.join_open(ev).await?;
        if !self.st().open {
            let ctx = self
                .context(None, "", "", Some(("secret".into(), name.clone())))
                .await;
            let (session, set) = self
                .open_session(
                    vec![],
                    vec![],
                    ctx,
                    ev,
                    &Desktop {
                        show: req["notify"].as_bool().unwrap_or(false),
                        about: None,
                    },
                )
                .await?;
            if !session {
                once_key = set.get("secrets", &store.id);
            }
        }
        drop(opening);
        let key = match once_key {
            Some(k) => k,
            None => self.session_store_key()?,
        };
        // Each write holds the store's write lock (never while `migrate` moves the store to new
        // words: the key may be the old one), taken after any phone answer so a rewrap never
        // waits on the phone; the words are read under it.
        let words = || -> Result<String> { Ok(store.id_file()?.map(|f| f.words).unwrap_or_default()) };
        match action {
            "set" => {
                let value = Zeroizing::new(
                    B64.decode(req["value"].as_str().unwrap_or(""))
                        .map_err(|_| fail(exit::USAGE, "bad value"))?,
                );
                let force = req["force"].as_bool().unwrap_or(false);
                if store.exists(&name) && !force {
                    return Err(fail(
                        exit::USAGE,
                        format!("{name} exists. Use --force to replace it."),
                    ));
                }
                if req["own"].as_bool().unwrap_or(false) {
                    let file_id = util::new_uuid()?;
                    let item = RequestItem {
                        purpose: "secret".into(),
                        id: file_id.clone(),
                        words: None,
                        check: None,
                        object: Some(sealctl_core::wire::ObjectFacts {
                            kind: "secret".into(),
                            path: paths::tilde(&store.dir),
                            size: value.len() as u64,
                        }),
                    };
                    let ctx = self
                        .context(None, "", "", Some(("secret".into(), name.clone())))
                        .await;
                    let mut body = approve::body("keys");
                    body.keys = vec![item.clone()];
                    body.ctx = Some(ctx);
                    let reply = self.ask(body, ev, &Desktop::OFF).await?;
                    let k = approve::keys_from(&reply, &[item])?.remove(0);
                    let _writing = store.lock_writes()?;
                    let w = match reply.w {
                        Some(w) => w,
                        None => words()?,
                    };
                    store.write(
                        &name,
                        sealctl_core::sealed::Mode::OwnApproval,
                        &k,
                        &w,
                        &value,
                        Some(&file_id),
                    )?;
                    store.add_own_check(&file_id, &k.check())?;
                } else {
                    let _writing = store.lock_writes()?;
                    store.write(
                        &name,
                        sealctl_core::sealed::Mode::StoreKey,
                        &key,
                        &words()?,
                        &value,
                        None,
                    )?;
                }
                Ok(json!({}))
            }
            "mv" => {
                let new = req["new"].as_str().unwrap_or("").to_string();
                crate::store::check_name(&new)?;
                if store.exists(&new) {
                    return Err(fail(exit::USAGE, format!("{new} exists already.")));
                }
                let h = store.header(&name)?;
                if h.mode == sealctl_core::sealed::Mode::OwnApproval {
                    let item = crate::store::own_item(&store, &h)?;
                    let mut body = approve::body("own");
                    body.keys = vec![item.clone()];
                    let reply = self.ask(body, ev, &Desktop::OFF).await?;
                    let k = approve::keys_from(&reply, &[item])?.remove(0);
                    let _writing = store.lock_writes()?;
                    let v = store.read(&name, &k)?;
                    store.write(&new, h.mode, &k, &h.words, &v, Some(&h.file_id))?;
                    store.remove(&name)?;
                } else {
                    let _writing = store.lock_writes()?;
                    // the header under the lock: a rewrap may have moved it meanwhile
                    let h = store.header(&name)?;
                    let v = store.read(&name, &key)?;
                    store.write(&new, h.mode, &key, &h.words, &v, None)?;
                    store.remove(&name)?;
                }
                Ok(json!({}))
            }
            _ => Err(fail(exit::USAGE, "unknown store action")),
        }
    }

    /// Locks: wipes keys, runs on-lock backups, unmounts volumes, tells the phone (SPEC 6.5).
    /// Waits for the slow steps, and for those of any lock still running before them.
    pub async fn lock(self: &Arc<Self>, reason: &str, no_backup: bool, force: bool) -> Value {
        let c = self.close(reason, no_backup, |_| Some(false));
        match c {
            Some(c) => tokio::spawn(self.clone().finish(c, force))
                .await
                .unwrap_or_else(|_| json!({"lines": [], "busy": 0})),
            None => json!({"lines": [], "busy": 0}),
        }
    }

    /// Locks at once if `when` gives `Some` for the state (checked under the same lock), and
    /// runs the slow steps in the background. `Some(true)` also resets the credit (hard stop).
    /// Returns whether it locked.
    fn lock_soon(
        self: &Arc<Self>,
        reason: &str,
        no_backup: bool,
        when: impl FnOnce(&State) -> Option<bool>,
    ) -> bool {
        match self.close(reason, no_backup, when) {
            Some(c) => {
                tokio::spawn(self.clone().finish(c, false));
                true
            }
            None => false,
        }
    }

    /// SPEC 6.5 step 1: the session closes and its keys leave the shared state before anything
    /// slow runs, so nothing is handed out while backups and unmounts go on, and a second lock
    /// meanwhile finds the session Locked. The backups get their keys and credentials here;
    /// everything else taken is wiped when it drops. `when` gives `None` to leave the session
    /// as it is, or whether to reset the credit.
    fn close(
        &self,
        reason: &str,
        no_backup: bool,
        when: impl FnOnce(&State) -> Option<bool>,
    ) -> Option<Closing> {
        let (turn, was_open, store_key, keys, channel) = {
            let mut st = self.st();
            let reset_credit = when(&st)?;
            st.allowed.clear();
            st.own_kept.clear();
            st.answers_parts.clear();
            let was_open = std::mem::replace(&mut st.open, false);
            st.saved.lock_reason = match reason {
                "phone" => Some("Locked from your phone".into()),
                "place" => Some("Locked: your phone left the place".into()),
                _ => None,
            };
            // at the hard stop the credit goes with the session it ends, not with whatever
            // session the phone approves while this lock's backups run
            if reset_credit {
                st.saved.reset_credit();
            }
            save_saved(&st.saved);
            st.status_dirty = true;
            st.locks_begun += 1;
            st.lock_asks += 1;
            let channel = st.channel.take().map(|h| {
                let id = h.id();
                st.closing.push(h);
                id
            });
            (
                st.locks_begun,
                was_open,
                st.store_key.take(),
                std::mem::take(&mut st.keys),
                channel,
            )
        };
        // step 1 also wipes the values secret files keep for a second read (SPEC 28.2)
        self.files.wipe_values(turn);
        let backups = was_open && !no_backup && reason != "words" && reason != "unpaired";
        let mut jobs = Vec::new();
        if backups {
            for b in Backup::list().unwrap_or_default() {
                if !b.policy.on_lock {
                    continue;
                }
                let Some(key) = keys.get(&key_name("backup", &b.repo_id)).map(copy_key) else {
                    continue;
                };
                let env = Self::backup_env(&b, store_key.as_ref());
                jobs.push((b, key, env));
            }
        }
        Some(Closing {
            turn,
            was_open,
            backups,
            jobs,
            channel,
        })
    }

    /// SPEC 6.5 steps 2 to 5, after the locks before this one finished theirs: a second lock
    /// never unmounts under the first one's backups, and an exit waits for both.
    async fn finish(self: Arc<Self>, c: Closing, force: bool) -> Value {
        /// Marks this lock finished however its task ends.
        struct Done<'a>(&'a tokio::sync::watch::Sender<u64>, u64);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                let turn = self.1;
                self.0.send_modify(|d| *d = (*d).max(turn));
            }
        }
        let _done = Done(&self.locks_done, c.turn);
        let mut rx = self.locks_done.subscribe();
        let _ = rx.wait_for(|d| *d + 1 >= c.turn).await;
        // a mount in progress ends first: the backups read the volumes, step 3 closes them
        drop(self.volumes.lock().await);
        let mut lines = Vec::new();
        let mut busy = Vec::new();
        // step 2: on-lock backups, at most 15 minutes in total, and stopped when the daemon
        // exits
        #[cfg(test)]
        if c.backups {
            let mut exiting = self.exiting.subscribe();
            tokio::select! {
                _ = self.t.backup.pass("backup", &self.t) => {}
                _ = exiting.wait_for(|e| *e) => self.t.event("backup stopped"),
            }
        }
        // restic is stopped at the limit: it holds the backup key and the storage credentials,
        // and would otherwise run on (and keep volumes busy) after the lock gave up on it
        let limit = crate::backup::Limit {
            deadline: std::time::Instant::now() + Duration::from_secs(15 * 60),
            stop: self.stop_backups.clone(),
        };
        for (b, key, env) in c.jobs {
            let name = b.name.clone();
            if self.is_exiting() {
                lines.push(format!(
                    "Backup {name} skipped; run sealctl backup run {name} later."
                ));
                continue;
            }
            let limit = limit.clone();
            let r = tokio::task::spawn_blocking(move || {
                crate::backup::run_one_until(&b, &key, env, true, Some(&limit))
            })
            .await;
            match r {
                Ok(Ok(None)) => lines.push(format!("Backed up {name}.")),
                Ok(Ok(Some(warning))) => lines.push(format!("Backed up {name} ({warning}).")),
                _ => lines.push(format!(
                    "Backup {name} failed; run sealctl backup run {name} later."
                )),
            }
        }
        // step 3: unmount, unless the phone approved a new session meanwhile: the volumes are
        // that session's now
        let volumes = self.volumes.lock().await;
        let reopened = self.st().open;
        #[cfg(test)]
        if !reopened {
            self.t
                .event(format!("unmount{}", if force { " force" } else { "" }));
        }
        if !reopened {
            let (l, b) = self.close_volumes(None, force).await;
            lines.extend(l);
            busy = b;
        }
        drop(volumes);
        // step 4
        let channel = {
            let mut st = self.st();
            // Unless the phone approved a new session meanwhile, wipe what came in during the
            // lock: a key or agent use approved by a request that started before it.
            if !st.open {
                st.store_key = None;
                st.keys.clear();
                st.allowed.clear();
                st.own_kept.clear();
                st.mounted.clear();
                // what step 3 found busy, for every status while Locked
                if !reopened {
                    st.busy = busy.clone();
                }
            }
            st.status_dirty = true;
            let i = c
                .channel
                .and_then(|id| st.closing.iter().position(|h| h.id() == id));
            i.map(|i| st.closing.remove(i))
        };
        // step 5
        if c.was_open && !self.inproc {
            let _ = self.send_status().await;
        }
        if let Some(h) = channel {
            h.abort();
        }
        if !busy.is_empty() && !self.inproc {
            let me = {
                let mut st = self.st();
                st.busy_retries += 1;
                st.busy_retries
            };
            tokio::spawn(self.clone().retry_busy(me, busy.clone()));
        }
        json!({"lines": lines, "busy": busy.len()})
    }

    /// Closes the auto volumes and those the session mounted (or only the volumes named
    /// `only`). Returns the lines to show and the volumes still busy.
    async fn close_volumes(
        &self,
        only: Option<&[String]>,
        force: bool,
    ) -> (Vec<String>, Vec<sealctl_core::wire::BusyVolume>) {
        let mut lines = Vec::new();
        let mut busy = Vec::new();
        #[cfg(test)]
        if let Some(b) = self.t.vol_busy.lock().unwrap().pop_front() {
            // one simulated volume, `safe`
            if b {
                self.t.event("close safe busy");
                busy.push(sealctl_core::wire::BusyVolume {
                    name: "safe".into(),
                    process: "test".into(),
                    pid: None,
                });
            } else {
                self.t.event("close safe");
            }
            return (lines, busy);
        }
        // unit tests never close the developer's volumes
        #[cfg(test)]
        if self.t.offline() {
            if let Some(names) = only {
                self.t.event(format!("close {}", names.join(",")));
            }
            return (lines, busy);
        }
        let mounted: Vec<Volume> = Volume::list()
            .unwrap_or_default()
            .into_iter()
            .filter(|v| match only {
                Some(names) => names.contains(&v.name),
                // never a boot volume (SPEC 13.1): only `volume close` and shutdown close it
                None => v.auto() || (!v.boot && self.st().mounted.contains(&v.name)),
            })
            .collect();
        for v in mounted {
            let name = v.name.clone();
            let mp = v.mountpoint.clone();
            // a volume whose state cannot be read may be mounted: it is closed all the same (or
            // reported busy and tried again), never passed over as closed
            let r = tokio::task::spawn_blocking(move || {
                if matches!(v.check_open(), Ok(false)) {
                    return Ok(false);
                }
                crate::volume::close(&v, force).map(|_| true)
            })
            .await;
            match r {
                Ok(Ok(true)) => lines.push(format!("Volume {name} closed.")),
                Ok(Ok(false)) => {}
                Ok(Err(e)) => {
                    let holder = crate::volume::holder(&mp);
                    busy.push(sealctl_core::wire::BusyVolume {
                        name: name.clone(),
                        process: holder.as_ref().map(|h| h.0.clone()).unwrap_or_default(),
                        pid: holder.map(|h| h.1),
                    });
                    lines.push(exit::message_of(&e));
                }
                Err(_) => {}
            }
        }
        (lines, busy)
    }

    /// SPEC 6.5 step 3: a busy volume is tried again every 60 seconds while the session stays
    /// Locked, until it closes; the phone hears each change. Ends when a session opens (the
    /// volumes are its own then) or a later lock starts its own retries.
    async fn retry_busy(self: Arc<Self>, me: u64, mut busy: Vec<sealctl_core::wire::BusyVolume>) {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let volumes = self.volumes.lock().await;
            {
                let st = self.st();
                if st.open || st.busy_retries != me {
                    return;
                }
            }
            let names: Vec<String> = busy.iter().map(|b| b.name.clone()).collect();
            let (_, now_busy) = self.close_volumes(Some(&names), false).await;
            drop(volumes);
            if now_busy != busy {
                busy = now_busy;
                {
                    let mut st = self.st();
                    if st.open || st.busy_retries != me {
                        return;
                    }
                    st.busy = busy.clone();
                }
                // when it fails, the next sample sends it
                if !self.inproc {
                    let _ = self.send_status().await;
                }
            }
            if busy.is_empty() {
                return;
            }
        }
    }

    /// Storage credentials of a backup, read with the session's store key.
    fn backup_env(b: &Backup, key: Option<&ObjectKey>) -> BTreeMap<String, Zeroizing<String>> {
        let mut env = BTreeMap::new();
        let Ok(store) = Store::configured() else {
            return env;
        };
        let Some(key) = key else { return env };
        for var in &b.credentials {
            if let Ok(v) = store.read(&format!("backup/{}/{var}", b.name), key) {
                env.insert(
                    var.clone(),
                    Zeroizing::new(String::from_utf8_lossy(&v).into_owned()),
                );
            }
        }
        env
    }

    /// `status`.
    pub fn status(&self) -> Value {
        // read before the state lock: the serving threads take it too
        let files = files::status(self);
        let mut st = self.st();
        let n = self.now();
        // past its relay record's expiry, a delayed action is done or gone
        st.pending.retain(|p| p.at.saturating_add(DELAYED_EXPIRES_MS) > n);
        let state = if st.waiting_since.is_some() {
            "waiting"
        } else if st.open {
            "open"
        } else {
            "locked"
        };
        let open = st.open;
        json!({
            "state": state,
            "open": open,
            "left": open.then(|| st.saved.left(n)),
            "active": open.then(|| session::is_active(n, st.saved.last_work)),
            "idleSecs": open.then(|| st.saved.idle(n)),
            "allowanceSecs": open.then(|| st.saved.allowance()),
            "locksAt": open.then(|| st.saved.deadline()),
            "hardStop": st.saved.first_open.filter(|_| open).map(session::hard_stop),
            "lockReason": st.saved.lock_reason,
            "waitingSince": st.waiting_since,
            "place": st.saved.place,
            "words": st.words,
            "pending": st.pending,
            "keysHeld": st.keys.len() + usize::from(st.store_key.is_some()),
            "files": files,
            "phoneHeard": (st.heard_at > 0).then_some(st.heard_at),
            "statusFailingSince": st.failing_since,
            "statusProblem": st.status_problem(n),
        })
    }

    /// The machine status for the phone (protocol.md, Machine status).
    /// The session state and the unacknowledged usage log, as the status or report `seq`
    /// carries them. Called under the `paired` lock that numbered `seq`, so the newest entry a
    /// status carries never goes back as `seq` grows.
    fn status_parts(
        &self,
        seq: u64,
        base: impl FnOnce(&sealctl_core::wire::SessionState) -> usize,
        limit: usize,
    ) -> (sealctl_core::wire::SessionState, Vec<LogEntry>) {
        {
            let mut st = self.st();
            let n = self.now();
            let s = sealctl_core::wire::SessionState {
                session: st.state_word().into(),
                left: st.open.then(|| st.saved.left(n)),
                idle: st.open.then(|| st.saved.idle(n)),
                allow: st.open.then(|| st.saved.allowance()),
                stop: st.saved.first_open.filter(|_| st.open).map(session::hard_stop),
                place: st.saved.place.clone(),
                busy: if st.open { Vec::new() } else { st.busy.clone() },
            };
            let budget = limit.saturating_sub(base(&s).saturating_add(BODY_SLACK));
            let log = st.log.carry(seq, budget);
            (s, log)
        }
    }

    /// A `report` request body with the status fields (the fallback without a machine channel).
    async fn report_body(&self) -> sealctl_core::wire::RequestBody {
        let mut paired = self.paired.lock().await;
        // counted on from the highest on disk, so a status never repeats a seq the phone saw
        paired.file.take_disk_counters();
        paired.file.status_seq += 1;
        let seq = paired.file.status_seq;
        let _ = paired.file.save();
        let mut b = approve::body("report");
        b.seq = Some(seq);
        let (state, log) = self.status_parts(
            seq,
            |s| {
                let mut c = b.clone();
                c.state = Some(s.clone());
                serde_json::to_vec(&c).map_or(usize::MAX / 4, |v| v.len())
            },
            sealctl_core::request::MAX_BODY,
        );
        drop(paired);
        b.state = Some(state);
        b.log = log;
        b
    }

    /// The phone stored the status or report `seq`: drop the uses it carried, and send the
    /// rest with the next status.
    pub fn ack(&self, seq: u64) {
        let mut st = self.st();
        if st.log.ack(seq) {
            st.status_dirty = true;
        }
    }

    /// Sends a status and records whether the phone got it (`status` and `doctor` show a run
    /// of failures; the log says so at warn level).
    async fn send_status(&self) -> Result<()> {
        let r = self.send_status_once().await;
        match &r {
            Ok(()) => self.status_ok(),
            Err(e) if e.downcast_ref::<RelayWait>().is_some() => {}
            Err(e) => self.status_err(format!("{e:#}")),
        }
        r
    }

    /// A status or report reached the phone.
    pub(crate) fn status_ok(&self) {
        let n = self.now();
        let since = self.st().failing_since;
        if self.st().status_delivered(n) {
            let mins = n.saturating_sub(since.unwrap_or(n)) / 60_000;
            log::info!("status: the phone hears this machine again (statuses failed for {mins} min)");
        }
    }

    /// A status or report failed with `why`.
    pub(crate) fn status_err(&self, why: String) {
        let n = self.now();
        let (warn, since) = {
            let mut st = self.st();
            let warn = st.status_failed(n, why.clone());
            (warn, st.failing_since.unwrap_or(n))
        };
        if warn {
            let mins = n.saturating_sub(since) / 60_000;
            log::warn!("status: {why} (the phone has not heard this machine's state for {mins} min)");
        } else {
            log::info!("status: {why}");
        }
    }

    async fn send_status_once(&self) -> Result<()> {
        let n = self.now();
        let retry_at = self.st().status_retry_at(n);
        if n < retry_at {
            // the relay asked to wait; the tick sends it then
            self.st().status_dirty = true;
            return Err(anyhow::Error::new(RelayWait((retry_at - n).div_ceil(1000))));
        }
        let mut paired = self.paired.lock().await;
        // counted on from the highest on disk, so a status never repeats a seq the phone saw
        paired.file.take_disk_counters();
        paired.file.status_seq += 1;
        let seq = paired.file.status_seq;
        let _ = paired.file.save();
        let time = self.now();
        let (state, log) = self.status_parts(
            seq,
            |s| {
                let bare = sealctl_core::wire::MachineStatus {
                    version: 1,
                    time,
                    seq,
                    state: Some(s.clone()),
                    log: Vec::new(),
                    inventory: Vec::new(),
                    migrate: None,
                };
                serde_json::to_vec(&bare).map_or(usize::MAX / 4, |v| v.len())
            },
            STATUS_BODY_MAX,
        );
        let busy = state.busy.clone();
        // the deadline the phone counts down to
        let deadline = state
            .left
            .map(|l| time.saturating_add(l.saturating_mul(1000)))
            .map(|d| state.stop.map_or(d, |stop| d.min(stop)));
        // and whether it shows the machine as active
        let work = state.idle.map(|i| session::ToldWork::of(time, i));
        let status = sealctl_core::wire::MachineStatus {
            version: 1,
            time,
            seq,
            state: Some(state),
            log,
            inventory: Vec::new(),
            migrate: None,
        };
        #[cfg(test)]
        if self.t.offline() {
            let s = status
                .state
                .as_ref()
                .map(|s| s.session.clone())
                .unwrap_or_default();
            if self.t.fail_status() {
                self.t.event(format!("status {s} failed"));
                return Err(anyhow::anyhow!("test: relay down"));
            }
            if busy.is_empty() {
                self.t.event(format!("status {s}"));
            } else {
                self.t.event(format!("status {s} busy {}", busy.len()));
            }
            drop(paired);
            let mut st = self.st();
            st.last_status = self.now();
            st.told(s, busy, deadline, work);
            return Ok(());
        }
        let sealed = sealctl_core::channel::seal_status(&paired.keys, &paired.phone, &status)
            .map_err(|e| anyhow::anyhow!("sealing status: {e}"))?;
        let path = format!(
            "/v1/phones/{}/machines/{}/status",
            paired.phone_id(),
            paired.file.machine
        );
        let a = self
            .relay
            .request(Some(&paired.keys), "PUT", &path, Some(&json!({"sealed": sealed})))
            .await?;
        drop(paired);
        if !a.ok() {
            if let Some(secs) = a.retry_after() {
                // ±10%: daemons waiting out one maintenance window do not all come back at once
                let ms = (secs.max(1) * 1000) as f64 * (0.9 + 0.2 * crate::poll::jitter());
                self.st().status_retry_at = self.now() + ms as u64;
            }
            return Err(relay::error_for(&a));
        }
        let mut st = self.st();
        st.status_retry_at = 0;
        st.last_status = self.now();
        st.told(
            status.state.map(|s| s.session).unwrap_or_default(),
            busy,
            deadline,
            work,
        );
        Ok(())
    }

    /// Starts the machine channel of session `generation`, if it is still Open. A channel left
    /// by a lock still running stops now: two sockets on one machine key evict each other.
    fn start_channel(self: &Arc<Self>, generation: u64) {
        let me = self.clone();
        let mut st = self.st();
        if !st.open || st.generation != generation {
            return;
        }
        #[cfg(test)]
        let h = if self.t.offline() {
            // the real channel sends a status first, then waits for messages
            tokio::spawn(async move {
                let _stopped = testing::Stopped(me.clone());
                let _ = me.send_status().await;
                std::future::pending::<()>().await;
            })
        } else {
            tokio::spawn(async move { channel::run(me).await })
        };
        #[cfg(not(test))]
        let h = tokio::spawn(async move { channel::run(me).await });
        for old in st.closing.drain(..) {
            old.abort();
        }
        if let Some(old) = st.channel.replace(h) {
            old.abort();
        }
    }

    /// Applies a machine message from the phone.
    pub async fn on_message(self: &Arc<Self>, sealed: &str) {
        let msg = {
            let mut paired = self.paired.lock().await;
            let m = sealctl_core::channel::open_message(&paired.keys, &paired.phone.identity, sealed);
            let Ok(m) = m else {
                log::warn!("dropped a machine message that did not check out");
                return;
            };
            if !take_message(&mut paired.file, &m) {
                return;
            }
            m
        };
        self.apply_message(msg).await;
    }

    /// Applies a machine message that [`take_message`] took (from the socket, or a report
    /// reply).
    pub async fn apply_message(self: &Arc<Self>, msg: sealctl_core::wire::MachineMessage) {
        use sealctl_core::wire::MessageKind;
        match msg.kind {
            MessageKind::Lock { reason } => {
                // A lock made before this session started is old (protocol.md); the phone's clock
                // may be behind the machine's, so "before" leaves a minute. The channel goes on
                // taking messages while the lock runs its slow steps.
                let locked = self.lock_soon(&reason, reason == "words", |st| {
                    (st.open && msg.time.saturating_add(LOCK_SKEW_MS) >= st.opened_at).then_some(false)
                });
                // none Open: an `open` the phone was asked before this lock was made stays
                // with its command
                if !locked {
                    let mut st = self.st();
                    let made_during = st
                        .waiting_since
                        .is_some_and(|w| msg.time.saturating_add(LOCK_SKEW_MS) >= w);
                    if !st.open && made_during {
                        st.lock_asks += 1;
                    }
                }
            }
            MessageKind::Answers { answers, more } => {
                // a long list comes in parts; the list is replaced when the last part arrives
                let mut st = self.st();
                st.answers_parts.extend(answers.iter().flat_map(|x| {
                    x.names.iter().map(|n| Allowed {
                        agent: x.agent.clone(),
                        repo: x.repository.clone(),
                        name: n.clone(),
                    })
                }));
                if !more {
                    let a = std::mem::take(&mut st.answers_parts);
                    drop(st);
                    save_answers(&a);
                }
            }
            MessageKind::Ack { ack } => self.ack(ack),
            MessageKind::Notice { notice } => self.on_notice(&notice),
        }
    }

    /// Drops `answers` parts of a list that never finished (its last part lost or expired);
    /// called when a new machine socket or report session starts.
    pub fn reset_answer_parts(&self) {
        self.st().answers_parts.clear();
    }

    fn on_notice(&self, n: &sealctl_core::wire::Notice) {
        let now = self.now();
        let Some(shown) = notice_text(n, now) else {
            return;
        };
        if let Some(text) = &shown.text {
            util::notify(text);
        }
        let Some(id) = &n.delay else { return };
        let mut st = self.st();
        st.pending.retain(|p| &p.id != id);
        if n.state == "pending" {
            st.pending.push(Pending {
                id: id.clone(),
                what: shown.what,
                machine: n.machine.as_deref().map(|m| desktop::clean(m, NAME_MAX)),
                at: delayed_at(n.at, now).0,
            });
        }
    }

    /// A relay `delayed` note.
    pub fn on_delayed_note(&self, id: &str, machine: Option<&str>, at: Option<u64>) {
        let (at, when) = delayed_at(at, self.now());
        util::notify(&format!(
            "A sensitive action was approved on your phone. It takes effect {when}. Not you? Run: sealctl cancel"
        ));
        let mut st = self.st();
        if !st.pending.iter().any(|p| p.id == id) {
            st.pending.push(Pending {
                id: id.into(),
                what: "a sensitive action".into(),
                machine: machine.map(str::to_owned),
                at,
            });
        }
    }

    /// A relay `cancelled` note.
    pub fn on_cancelled_note(&self, id: &str) {
        self.st().pending.retain(|p| p.id != id);
    }

    /// One tick (every 15 s): idle input counts as work; idle allowance and hard stop lock.
    pub async fn tick(self: &Arc<Self>) {
        // The allowance is checked against the last work before this sample counts: after a
        // sleep, the key press that woke the machine must not turn the time asleep into work.
        // The tick goes on (status, the next session's timers) while the lock's backups run.
        if self.expire() {
            return;
        }
        // `ioreg` runs outside the state lock
        let idle = if self.st().open { self.idle_input() } else { None };
        let n = self.now();
        let status_due = {
            let mut st = self.st();
            if st.open && idle.is_some_and(|s| s < 60) {
                st.saved.work(n);
                save_saved(&st.saved);
            }
            // The phone takes the session as Open by its last status (keys and remembered
            // agent uses go without a tap): a status that went out while it was asked says
            // `waiting`, so the end of the wait is told at the next sample.
            let word = st.state_word();
            let changed = word != "waiting" && st.sent_state != word;
            // Work moves the lock deadline on, and the phone counts down from the last `left`
            // it heard. A status that failed (or unsent uses) goes out within the minute anyway
            // and carries the deadline, so this waits for it: a failure never adds a call.
            let moved = word == "open"
                && !st.status_dirty
                && session::deadline_moved(
                    n,
                    Some(st.saved.deadline()),
                    st.told_deadline,
                    st.deadline_status_at,
                );
            if moved {
                st.deadline_status_at = n;
            }
            // The phone shows "active" instead of a countdown while the machine works (SPEC
            // 6.4): it hears when the machine goes idle, when it is active again, and that it is
            // still active before its "active" runs out. Like the deadline rule, this waits for
            // a failed status's retry, which carries the idle time.
            let activity = if word == "open" && !st.status_dirty {
                session::activity_status(n, Some(st.saved.last_work), st.told_work, st.activity_tried)
            } else {
                None
            };
            match activity {
                Some(session::Activity::Idle) => st.activity_tried.idle = n,
                Some(session::Activity::StillActive) => st.activity_tried.still_active = n,
                Some(session::Activity::Resumed) => st.activity_tried.resumed = n,
                None => {}
            }
            // A status the relay refused with a Retry-After waits for that time, then goes out
            // at the next tick, instead of a minute after the failure.
            let retry_at = st.status_retry_at(n);
            let retry_due = retry_at != 0 && n >= retry_at;
            let due = st.open
                && n >= retry_at
                && (n.saturating_sub(st.last_status) > 15 * 60 * 1000
                    || (st.status_dirty && (retry_due || n.saturating_sub(st.last_status) > 60 * 1000))
                    || (changed && n.saturating_sub(st.last_status) >= 10 * 1000)
                    || moved
                    || activity.is_some());
            // A Locked session whose last status still said Open, or told other busy volumes
            // (a lock's or a retry's status failed), tells the phone again every minute, once
            // no lock is running.
            let idle_locks = *self.locks_done.borrow() >= st.locks_begun;
            let unsent_lock = !st.open
                && idle_locks
                && (matches!(st.sent_state.as_str(), "open" | "waiting") || st.busy != st.sent_busy)
                && (retry_due || (n >= retry_at && n.saturating_sub(st.last_status) > 60 * 1000));
            due || unsent_lock
        };
        if status_due && !self.inproc {
            if let Err(e) = self.send_status().await {
                log::info!("status: {e:#}");
                // A failed status (refused, rate limited, relay down) is tried again in a
                // minute, not on every 15 s tick.
                let mut st = self.st();
                st.last_status = self.now();
                st.status_dirty = true;
            }
        }
    }

    /// Locks an Open session whose time is up (SPEC 6.4). The tick does this every 15 seconds,
    /// and every request for a key does it first, so a request right after a wake from sleep
    /// does not get a key, or count as work, before the tick has run. Returns whether it locked.
    fn expire(self: &Arc<Self>) -> bool {
        let n = self.now();
        self.lock_soon(
            "idle",
            false,
            |st| {
                if st.open {
                    expired(&st.saved, n)
                } else {
                    None
                }
            },
        )
    }

    /// A spawned daemon exits after 10 minutes Locked with no client (SPEC 6.1). A request
    /// on the phone is a client too: an SSH signature comes over the agent socket, not
    /// `daemon.sock`.
    fn idle_exit_due(&self) -> bool {
        let n = self.now();
        let st = self.st();
        // an exit would stop a running lock's backups
        let lock_running = *self.locks_done.borrow() < st.locks_begun;
        !st.open
            && st.clients == 0
            && st.waiting_since.is_none()
            && !lock_running
            && n.saturating_sub(st.last_client) > 10 * 60 * 1000
            // a reader of a served path waits in `open` until a daemon serves it again
            && !self.files.any()
    }

    /// Whether the daemon has begun to exit.
    fn is_exiting(&self) -> bool {
        *self.exiting.borrow()
    }

    /// From now on no session opens, and on-lock backups still running stop.
    fn begin_exit(&self) {
        self.exiting.send_replace(true);
        self.stop_backups.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The daemon is about to exit: it locks as any exit does (SPEC 6.3), and lets any lock
    /// still running finish its unmounts (its backups stop). Returns once the session is
    /// Locked with no lock running.
    async fn on_exit(self: &Arc<Self>) {
        self.begin_exit();
        loop {
            if self.st().open {
                self.lock("cli", true, false).await;
            }
            let begun = self.st().locks_begun;
            let mut rx = self.locks_done.subscribe();
            let _ = rx.wait_for(|d| *d >= begun).await;
            let st = self.st();
            if !st.open && st.locks_begun == begun {
                return;
            }
        }
    }

    /// Handles one socket request.
    pub async fn handle(self: &Arc<Self>, req: Value, ev: Events) -> Result<Value> {
        let desktop = Desktop {
            show: req["notify"].as_bool().unwrap_or(false),
            about: None,
        };
        match req["op"].as_str().unwrap_or("") {
            "status" => Ok(self.status()),
            "open" => {
                let ctx = self
                    .context(
                        None,
                        req["cmd"].as_str().unwrap_or(""),
                        req["cwd"].as_str().unwrap_or(""),
                        None,
                    )
                    .await;
                self.op_open(ctx, &ev, &desktop).await
            }
            "lock" => {
                let force = req["force"].as_bool().unwrap_or(false);
                let nb = req["noBackup"].as_bool().unwrap_or(false);
                // the session locks at once; its volumes close after the backups of a lock
                // still running (up to 15 minutes)
                if *self.locks_done.borrow() < self.st().locks_begun {
                    ev(json!({"event": "lock-waits"}));
                }
                Ok(self.lock("cli", nb, force).await)
            }
            "values" => {
                let r: ValuesReq = serde_json::from_value(req.clone())
                    .map_err(|_| fail(exit::USAGE, "bad values request"))?;
                let vals = self.op_values(r, &ev).await?;
                let out: Vec<Value> = vals
                    .iter()
                    .map(|(n, v)| json!({"name": n, "value": B64.encode(v.as_slice())}))
                    .collect();
                Ok(json!({"values": out}))
            }
            "keys" => {
                let items: Vec<RequestItem> = serde_json::from_value(req["items"].clone())
                    .map_err(|_| fail(exit::USAGE, "bad keys request"))?;
                let subject = req["subject"]["k"].as_str().map(|k| {
                    (
                        k.to_string(),
                        req["subject"]["n"].as_str().unwrap_or("").to_string(),
                    )
                });
                // `only`: a boot volume's key, asked by `boot-open` in its own process
                let (keys, words) = if req["only"].as_bool() == Some(true) {
                    if !self.inproc {
                        return Err(fail(exit::USAGE, "keys only: not over the socket"));
                    }
                    self.op_keys_only(items, subject, req["cmd"].as_str().unwrap_or(""), &ev, &desktop)
                        .await?
                } else {
                    self.op_keys(items, subject, &ev, &desktop).await?
                };
                let out: Vec<String> = keys.iter().map(|k| k.b64u().to_string()).collect();
                Ok(json!({"keys": out, "words": words}))
            }
            "store" => self.op_store(&req, &ev).await,
            "files" => {
                if req["reload"].as_bool().unwrap_or(false) {
                    if self.inproc {
                        return Err(fail(
                            exit::ERROR,
                            "Secret files are served by the sealctl daemon; unset SEALCTL_NO_DAEMON.",
                        ));
                    }
                    files::reload(self).await?;
                }
                Ok(json!({"files": files::status(self)}))
            }
            "exit" => {
                self.begin_exit();
                self.lock("cli", true, false).await;
                self.shutdown.notify_one();
                Ok(json!({}))
            }
            other => Err(fail(exit::USAGE, format!("unknown daemon op {other}"))),
        }
    }
}

/// Input idle time in seconds (macOS `HIDIdleTime`); `None` where unknown.
pub fn idle_input_secs() -> Option<u64> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-c", "IOHIDSystem", "-d", "4", "-k", "HIDIdleTime"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let ns: u64 = text
        .lines()
        .find_map(|l| l.split("\"HIDIdleTime\" = ").nth(1))?
        .trim()
        .parse()
        .ok()?;
    Some(ns / 1_000_000_000)
}

/// SPEC 6.7: no core dumps, and no other process of this user attaching a debugger or
/// reading the daemon's memory.
fn harden() {
    let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
    #[cfg(target_os = "linux")]
    if let Err(e) = nix::sys::prctl::set_dumpable(false) {
        log::info!("PR_SET_DUMPABLE: {e}");
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: PT_DENY_ATTACH takes no address or data and only marks this process.
        let r = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if r != 0 {
            log::info!("PT_DENY_ATTACH: {}", std::io::Error::last_os_error());
        }
    }
}

/// One daemon per user: `daemon.lock` beside the socket, held while the daemon runs. A lock
/// held by a daemon that does not answer yet (starting) or any more (locking on its way out)
/// is waited for; one that answers means this daemon is not needed.
async fn instance_lock(sock: &std::path::Path) -> Result<nix::fcntl::Flock<std::fs::File>> {
    use nix::fcntl::{Flock, FlockArg};
    use std::os::unix::fs::OpenOptionsExt;
    let path = sock.with_file_name("daemon.lock");
    let until = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .context("opening daemon.lock")?;
        match Flock::lock(f, FlockArg::LockExclusiveNonblock) {
            Ok(l) => return Ok(l),
            Err((_, nix::errno::Errno::EWOULDBLOCK)) => {
                if tokio::net::UnixStream::connect(sock).await.is_ok() || tokio::time::Instant::now() >= until
                {
                    return Err(fail(exit::USAGE, "The daemon is running already."));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err((_, e)) => return Err(anyhow::Error::from(e).context("locking daemon.lock")),
        }
    }
}

async fn serve_conn(d: Arc<Daemon>, stream: tokio::net::UnixStream) {
    if let Ok(cred) = stream.peer_cred() {
        if cred.uid() != nix::unistd::getuid().as_raw() {
            return;
        }
    } else {
        return;
    }
    {
        let mut st = d.st();
        st.clients += 1;
        st.last_client = now();
    }
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    if let Ok(Some(line)) = lines.next_line().await {
        let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
        let ev: Events = Arc::new(move |v| {
            let _ = tx.send(v);
        });
        let version_ok = req["cli"].as_str() == Some(VERSION);
        let d2 = d.clone();
        // the client closing its connection (Ctrl-C) withdraws its request (SPEC 6.3)
        let (gone_tx, gone_rx) = tokio::sync::watch::channel(false);
        let work = tokio::spawn(GONE.scope(gone_rx, async move {
            if !version_ok {
                return Err(fail(
                    exit::ERROR,
                    "The sealctl daemon was another version; it restarts. Run the command again.",
                ));
            }
            d2.handle(req, ev).await
        }));
        tokio::pin!(work);
        let mut reading = true;
        let result = loop {
            tokio::select! {
                Some(e) = rx.recv() => {
                    let _ = w.write_all(format!("{e}\n").as_bytes()).await;
                }
                l = lines.next_line(), if reading => {
                    // one request per connection: anything more is ignored; the end is Ctrl-C
                    if !matches!(l, Ok(Some(_))) {
                        reading = false;
                        let _ = gone_tx.send(true);
                    }
                }
                r = &mut work => break r,
            }
        };
        while let Ok(e) = rx.try_recv() {
            let _ = w.write_all(format!("{e}\n").as_bytes()).await;
        }
        let answer = match result {
            Ok(Ok(mut v)) => {
                v["ok"] = json!(true);
                v
            }
            Ok(Err(e)) => json!({"ok": false, "code": exit::code_of(&e), "message": exit::message_of(&e)}),
            Err(_) => json!({"ok": false, "code": 1, "message": "the daemon failed"}),
        };
        let _ = w.write_all(format!("{answer}\n").as_bytes()).await;
        let _ = w.flush().await;
        if !version_ok {
            d.shutdown.notify_one();
        }
    }
    let mut st = d.st();
    st.clients = st.clients.saturating_sub(1);
    st.last_client = now();
}

/// `sealctl daemon [--spawned]`: serves the session until stopped.
pub fn run(spawned: bool) -> Result<()> {
    harden();
    IN_DAEMON.store(true, std::sync::atomic::Ordering::SeqCst);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let sock = paths::daemon_socket()?;
        paths::ensure_private_dir(sock.parent().context("state dir")?)?;
        // the state is read only once a daemon locking on its way out has written it
        let _instance = instance_lock(&sock).await?;
        let d = Daemon::new(false)?;
        let _ = std::fs::remove_file(&sock);
        let listener = tokio::net::UnixListener::bind(&sock).context("binding the daemon socket")?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
        crate::ssh::start_agent(d.clone());
        // the secret files of files.toml (SPEC 28.2)
        if let Err(e) = files::reload(&d).await {
            log::warn!("secret files: {e:#}");
        }
        files::start_checks(&d);
        // A daemon run by its login service brings the service file an earlier version
        // installed up to date, once it serves requests, without stopping itself (SPEC 6.1).
        if !spawned {
            tokio::task::spawn_blocking(crate::service::refresh_daemon);
        }
        // the service manager stops the daemon with SIGTERM (logout, `launchctl bootout`,
        // `systemctl stop`): that is a daemon exit too, and locks
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("SIGTERM handler")?;
        let ticker = {
            let d = d.clone();
            tokio::spawn(async move {
                let mut t = tokio::time::interval(Duration::from_secs(15));
                loop {
                    t.tick().await;
                    d.tick().await;
                    if spawned && d.idle_exit_due() {
                        d.shutdown.notify_one();
                    }
                }
            })
        };
        loop {
            tokio::select! {
                a = listener.accept() => {
                    if let Ok((s, _)) = a {
                        tokio::spawn(serve_conn(d.clone(), s));
                    }
                }
                _ = d.shutdown.notified() => break,
                _ = tokio::signal::ctrl_c() => break,
                _ = term.recv() => break,
            }
        }
        ticker.abort();
        // Stop taking requests first, so the next CLI call starts the new daemon (which waits
        // for `daemon.lock`); then lock as any daemon exit does (SPEC 6.3), the version
        // mismatch included.
        drop(listener);
        let _ = std::fs::remove_file(&sock);
        // lock first, as any exit (SPEC 6.1, 6.5): keys and kept values go before anything else;
        // then readers waiting in `open` wait on for the next daemon
        d.on_exit().await;
        files::stop_all(&d).await;
        let _ = std::fs::remove_file(paths::ssh_agent_socket()?);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refused status waits for the relay's Retry-After, but a clock set back after the
    /// refusal never holds statuses for longer than the longest Retry-After.
    #[test]
    fn a_status_retry_time_beyond_the_longest_retry_after_is_dropped() {
        let n = 1_795_000_000_000;
        let mut st = State::default();
        assert_eq!(st.status_retry_at(n), 0);
        st.status_retry_at = n + 120_000;
        assert_eq!(st.status_retry_at(n), n + 120_000);
        // an hour and 10% ahead is still a Retry-After
        st.status_retry_at = n + 3_960_000;
        assert_eq!(st.status_retry_at(n), n + 3_960_000);
        // the clock went back two hours after a 2-minute Retry-After
        st.status_retry_at = n + 7_200_000 + 120_000;
        assert_eq!(st.status_retry_at(n), 0);
        assert_eq!(st.status_retry_at, 0);
    }

    fn notice(
        what: &str,
        state: &str,
        place: Option<&str>,
        machine: Option<&str>,
    ) -> sealctl_core::wire::Notice {
        sealctl_core::wire::Notice {
            what: what.into(),
            state: state.into(),
            machine: machine.map(Into::into),
            delay: Some("d1".into()),
            at: Some(1_795_251_600_000),
            report: None,
            place: place.map(Into::into),
        }
    }

    /// A place the phone trusted (protocol.md, Message body; SPEC 6.6): named as the place,
    /// never as an approval away from a trusted place.
    #[test]
    fn a_place_notice_names_the_place() {
        let at = session::hhmm(1_795_251_600_000);
        let t = notice_text(&notice("place", "pending", Some("Home"), None), 0).unwrap();
        assert_eq!(
            t.text.as_deref(),
            Some(
                format!("Your phone trusted the place Home. It skips the two-hour wait from {at}. Not you? Run: sealctl cancel")
                    .as_str()
            )
        );
        assert_eq!(t.what, "trusting the place Home");
        let t = notice_text(&notice("place", "cancelled", Some("Home"), None), 0).unwrap();
        assert_eq!(
            t.text.as_deref(),
            Some("Cancelled from your phone: trusting the place Home")
        );
        let t = notice_text(&notice("place", "done", Some("Home"), None), 0).unwrap();
        assert_eq!(t.text, None);
        assert!(notice_text(&notice("place", "later", Some("Home"), None), 0).is_none());
    }

    /// The place's name comes from the phone: control and direction-changing characters are
    /// dropped and it is cut short, as machine names are; a missing or empty one is "a new place".
    #[test]
    fn a_place_name_from_the_phone_is_cleaned() {
        let t = notice_text(
            &notice("place", "pending", Some("Ho\u{1b}[2Jme\n\u{202e}Office"), None),
            0,
        )
        .unwrap();
        let text = t.text.unwrap();
        assert!(
            text.starts_with("Your phone trusted the place Ho [2Jme Office. "),
            "{text}"
        );
        assert!(
            !text.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{text:?}"
        );
        assert_eq!(t.what, "trusting the place Ho [2Jme Office");
        let long = "x".repeat(200);
        let t = notice_text(&notice("place", "pending", Some(&long), None), 0).unwrap();
        assert_eq!(t.what.chars().count(), "trusting the place ".len() + NAME_MAX);
        for empty in [None, Some(""), Some(" \u{200f}\t")] {
            let t = notice_text(&notice("place", "pending", empty, None), 0).unwrap();
            assert_eq!(t.what, "trusting the place a new place", "{empty:?}");
        }
    }

    /// The kinds before it read as before; one this CLI does not know is "a sensitive action",
    /// never its code from the phone.
    #[test]
    fn other_notices_read_as_before_and_an_unknown_kind_is_not_echoed() {
        let at = session::hhmm(1_795_251_600_000);
        let t = notice_text(
            &notice("unseal_all", "pending", None, Some("dev@mbp.example.com")),
            0,
        )
        .unwrap();
        assert_eq!(
            t.text.unwrap(),
            format!("Your phone approved leaving sealctl on dev@mbp.example.com away from a trusted place. It takes effect at {at}. Not you? Run: sealctl cancel")
        );
        let t = notice_text(&notice("words", "cancelled", None, None), 0).unwrap();
        assert_eq!(t.text.unwrap(), "Cancelled from your phone: showing the words");
        let t = notice_text(&notice("\u{1b}]0;x\u{7}", "pending", None, None), 0).unwrap();
        assert_eq!(t.what, "a sensitive action");
        assert!(t
            .text
            .unwrap()
            .starts_with("Your phone approved a sensitive action away"));
    }

    fn entry(i: u64) -> LogEntry {
        LogEntry {
            time: i,
            ..LogEntry::default()
        }
    }

    fn times(v: &[LogEntry]) -> Vec<u64> {
        v.iter().map(|e| e.time).collect()
    }

    /// Fifty uses with long command lines (an agent's `sealctl run …`) made a status too large
    /// to seal; it failed every minute and its uses were never acknowledged, until a restart.
    #[test]
    fn a_status_full_of_long_uses_still_seals() {
        let keys = sealctl_core::MachineKeys::generate().unwrap();
        let mut raw = [0u8; 64];
        getrandom::fill(&mut raw).unwrap();
        let phone_keys = sealctl_core::PhoneKeys::from_bytes(raw.to_vec()).unwrap();
        let phone = sealctl_core::PhonePublic {
            identity: *phone_keys.identity_public(),
            box_key: *phone_keys.box_public(),
        };
        let long = |i: u64| LogEntry {
            time: 1_796_311_103_868 + i,
            agent: Some("Claude Code".into()),
            repository: Some("github.com/oleksiyp/edge-ops".into()),
            command: format!(
                "sealctl run --no-project -e V=ndr/r2-read -- sh -c '{}'",
                "x".repeat(400)
            ),
            names: vec!["ndr/r2-read".into(), "ndr/gcp-sealctl-staging".into()],
            own: false,
        };
        let state = sealctl_core::wire::SessionState {
            session: "open".into(),
            left: Some(14_000),
            idle: Some(10),
            allow: Some(14_400),
            stop: Some(1_796_346_000_000),
            place: Some("trusted".into()),
            busy: Vec::new(),
        };
        let status = |log: Vec<LogEntry>| sealctl_core::wire::MachineStatus {
            version: 1,
            time: 1_796_311_103_868,
            seq: 1752,
            state: Some(state.clone()),
            log,
            inventory: Vec::new(),
            migrate: None,
        };
        let mut log = UsageLog::default();
        for i in 0..60 {
            log.push(long(i));
        }
        // as before: fifty, whatever their size
        let all = log.clone().carry(1, usize::MAX);
        assert_eq!(all.len(), 50);
        assert!(sealctl_core::channel::seal_status(&keys, &phone, &status(all)).is_err());
        // now: as many as fit, and the rest goes with the next status
        let base = serde_json::to_vec(&status(Vec::new())).unwrap().len();
        let first = log.carry(1, STATUS_BODY_MAX - base - BODY_SLACK);
        assert!(!first.is_empty() && first.len() < 50);
        sealctl_core::channel::seal_status(&keys, &phone, &status(first.clone())).unwrap();
        assert!(log.ack(1));
        let second = log.carry(2, STATUS_BODY_MAX - base - BODY_SLACK);
        assert_eq!(second[0].time, first.last().unwrap().time + 1);
        // a report (the fallback) fits its smaller body as well
        let mut b = crate::approve::body("report");
        b.seq = Some(3);
        b.state = Some(state.clone());
        let rbase = serde_json::to_vec(&b).unwrap().len();
        b.log = log.carry(3, sealctl_core::request::MAX_BODY - rbase - BODY_SLACK);
        assert!(!b.log.is_empty());
        let id = sealctl_core::request::new_request_id().unwrap();
        sealctl_core::request::seal_request(&keys, &phone, &id, b).unwrap();
    }

    #[test]
    fn a_use_too_long_by_itself_is_cut_to_fit() {
        let mut log = UsageLog::default();
        log.push(LogEntry {
            time: 1,
            command: "é".repeat(3000),
            ..LogEntry::default()
        });
        log.push(entry(2));
        let one = log.carry(1, 500);
        assert_eq!(one.len(), 1);
        assert!(one[0].command.ends_with('…'));
        assert!(entry_len(&one[0]) + 2 <= 500);
        assert!(log.ack(1));
        assert_eq!(times(&log.carry(2, 500)), [2]);
    }

    #[test]
    fn failing_statuses_warn_once_then_hourly_and_show_after_twenty_minutes() {
        let mut st = State {
            open: true,
            ..State::default()
        };
        let t = 1_796_000_000_000;
        assert!(st.status_failed(t, "relay down".into()));
        assert!(!st.status_failed(t + 60_000, "relay down".into()));
        assert_eq!(st.status_problem(t + 20 * 60_000), None);
        assert_eq!(
            st.status_problem(t + 3 * 3_600_000).unwrap(),
            "your phone has not heard from this machine for 3 h (statuses failing: relay down)"
        );
        assert!(st.status_failed(t + 3_600_000, "relay down".into()));
        // Locked: nothing to say (no statuses are due)
        st.open = false;
        assert_eq!(st.status_problem(t + 3 * 3_600_000), None);
        st.open = true;
        assert!(st.status_delivered(t + 4 * 3_600_000));
        assert_eq!(st.status_problem(t + 5 * 3_600_000), None);
        assert_eq!(st.heard_at, t + 4 * 3_600_000);
        assert!(!st.status_delivered(t + 5 * 3_600_000));
    }

    #[test]
    fn an_ack_drops_only_what_its_status_carried() {
        let mut log = UsageLog::default();
        for i in 1..=3 {
            log.push(entry(i));
        }
        assert_eq!(times(&log.carry(7, usize::MAX)), [1, 2, 3]);
        // a use after status 7 was built, before its ack
        log.push(entry(4));
        assert!(log.ack(7));
        assert_eq!(times(&log.carry(8, usize::MAX)), [4]);
        // an ack of an older status changes nothing more
        assert!(log.ack(7));
        assert!(!log.ack(8));
        assert!(log.carry(9, usize::MAX).is_empty());
    }

    #[test]
    fn a_backlog_goes_out_oldest_first_fifty_at_a_time() {
        let mut log = UsageLog::default();
        for i in 1..=120 {
            log.push(entry(i));
        }
        let first = log.carry(1, usize::MAX);
        assert_eq!(times(&first), (1..=50).collect::<Vec<_>>());
        assert!(log.ack(1));
        assert_eq!(times(&log.carry(2, usize::MAX)), (51..=100).collect::<Vec<_>>());
        assert!(log.ack(2));
        assert_eq!(times(&log.carry(3, usize::MAX)), (101..=120).collect::<Vec<_>>());
        assert!(!log.ack(3));
    }

    #[test]
    fn the_log_keeps_the_newest_two_hundred() {
        let mut log = UsageLog::default();
        for i in 1..=250 {
            log.push(entry(i));
        }
        assert_eq!(log.carry(1, usize::MAX)[0].time, 51);
        // an ack for a status this daemon did not send drops nothing
        let mut fresh = UsageLog::default();
        fresh.push(entry(1));
        assert!(fresh.ack(99));
    }
}
