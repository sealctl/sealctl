//! Serving secret files (SPEC 28.2): for each path in `files.toml` the daemon keeps sealctl's
//! pipe there and one thread that blocks in `open(O_WRONLY)` on it, which returns when a program
//! opens the path to read. Nothing happens, and nothing reaches the phone, until then. The thread
//! finds the one process that holds the pipe for reading, judges it against the path's readers,
//! asks for the secret as any use of it is asked (`op_values`: nothing in an Open session, the
//! session opens when Locked, every use for an own-approval secret), checks again that the same
//! single process holds the pipe, writes the value and closes it. Otherwise it closes without
//! writing: the reader reads an empty file, and a desktop notification and the usage log say why.
//!
//! A thread blocked in `open` is woken by the daemon opening the pipe for reading itself (when it
//! stops serving the path, or exits). A pipe deleted or replaced while its thread waits leaves
//! that thread blocked on a name that no longer leads to it: it is marked stopped and ends with
//! the daemon.

use std::collections::VecDeque;
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{save_saved, session, Daemon, Events, ValuesReq};
use crate::caller;
use crate::desktop;
use crate::exit;
use crate::files::{self, reader, Entry, Found};
use crate::paths;
use sealctl_core::wire::LogEntry;

/// The same process opening the path again within this time is served without a new request,
/// for a secret approved per session (tools that read a file twice).
const REREAD_MS: u64 = 10_000;
/// After a decline, the same executable gets end of file this long without a request.
const DECLINED_QUIET_MS: u64 = 60_000;
/// At most this many phone requests per path in [`REQUESTS_PER_MS`].
const REQUESTS_MAX: usize = 6;
const REQUESTS_PER_MS: u64 = 10 * 60_000;
/// How often every served path is checked.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// How often values kept for a second read are wiped once their window is over.
const WIPE_EVERY: Duration = Duration::from_secs(2);
/// How long a reader may take to read the value.
const WRITE_LIMIT: Duration = Duration::from_secs(30);
/// How long after `open` returns the reader's descriptor may take to show.
const FIND_LIMIT: Duration = Duration::from_secs(1);
/// A second program opening at the same moment shows within this time.
const SETTLE: Duration = Duration::from_millis(25);

/// The served paths of this daemon.
#[derive(Default)]
pub(crate) struct Served {
    paths: Mutex<Vec<Arc<Ctl>>>,
}

impl Served {
    /// Whether any path is being served (a spawned daemon then does not exit when idle).
    pub(crate) fn any(&self) -> bool {
        self.paths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| c.serving())
    }

    /// Wipes each value kept for a second read whose window is over: its 10 seconds passed, or a
    /// lock began after it (`locks`: the locks begun so far). The lock calls it at once (SPEC 6.5
    /// step 1), and a timer every few seconds, so no value outlives its window by more than that.
    pub(crate) fn wipe_values(&self, locks: u64) {
        let n = now();
        for c in lock(&self.paths).iter() {
            let mut s = lock(&c.state);
            if s.window
                .as_ref()
                .is_some_and(|w| w.locks != locks || n.saturating_sub(w.at) >= REREAD_MS)
            {
                s.window = None;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    Serving,
    Replaced,
    Removed,
    Failed(String),
    Stopped,
}

impl Status {
    fn word(&self) -> String {
        match self {
            Status::Serving => "serving".into(),
            Status::Replaced => "replaced".into(),
            Status::Removed => "removed".into(),
            Status::Failed(why) => why.clone(),
            Status::Stopped => "stopped".into(),
        }
    }
}

/// What the session-approved value of the last read is kept with, for [`REREAD_MS`].
struct Window {
    pid: i32,
    start: u64,
    at: u64,
    /// Locks begun by then: a lock since ends the window.
    locks: u64,
    value: Zeroizing<Vec<u8>>,
}

struct PathState {
    status: Status,
    /// Times of phone requests, Unix ms.
    requests: VecDeque<u64>,
    /// Executables declined on the phone, and when.
    declined: Vec<(PathBuf, u64)>,
    window: Option<Window>,
    /// `(time, reader)` of the last read.
    last_read: Option<(u64, String)>,
    /// `(time, reader, reason)` of the last refusal.
    last_refused: Option<(u64, String, String)>,
}

/// One served path: its entry, its pipe and its thread.
struct Ctl {
    entry: Entry,
    stop: AtomicBool,
    /// The pipe's (dev, inode).
    pipe: Mutex<Option<(u64, u64)>>,
    state: Mutex<PathState>,
    /// Signalled when the thread ends.
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The wall clock, Unix ms, with the test offset (`test-clock-ahead-ms`, test-hooks builds) in it.
fn now() -> u64 {
    crate::relay::wall_clock().0
}

impl Ctl {
    fn new(entry: Entry) -> Ctl {
        Ctl {
            entry,
            stop: AtomicBool::new(false),
            pipe: Mutex::new(None),
            state: Mutex::new(PathState {
                status: Status::Stopped,
                requests: VecDeque::new(),
                declined: Vec::new(),
                window: None,
                last_read: None,
                last_refused: None,
            }),
            done: Mutex::new(None),
        }
    }

    fn shown(&self) -> String {
        paths::tilde(&self.entry.path)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn serving(&self) -> bool {
        !self.stopped() && lock(&self.state).status == Status::Serving
    }

    /// Stops serving with `status`; tells the user when it was serving until now.
    fn end(&self, status: Status, notice: Option<String>) {
        self.stop.store(true, Ordering::SeqCst);
        let was = {
            let mut s = lock(&self.state);
            std::mem::replace(&mut s.status, status)
        };
        if was == Status::Serving {
            if let Some(n) = notice {
                log::warn!("{n}");
                desktop::notice(&n);
            }
        }
    }

    /// The path is still the pipe this thread serves; else it stops serving it and says why.
    fn check(&self) -> Option<(u64, u64)> {
        let pipe = *lock(&self.pipe);
        let shown = self.shown();
        match files::look(&self.entry.path) {
            Ok(Found::Pipe(dev, ino)) if Some((dev, ino)) == pipe => return pipe,
            Ok(Found::Plain(_)) => self.end(
                Status::Replaced,
                Some(format!(
                    "{shown} was replaced by a plain file; sealctl stopped serving it. Run: sealctl file import {shown}"
                )),
            ),
            // another pipe of this user's in its place (not one this daemon made)
            Ok(Found::Pipe(..)) => self.end(
                Status::Replaced,
                Some(format!(
                    "{shown} was replaced; sealctl stopped serving it. Run: sealctl file serve {shown} --secret {}",
                    self.entry.secret
                )),
            ),
            Ok(Found::Missing) => self.end(
                Status::Removed,
                Some(format!(
                    "{shown} was removed; sealctl stopped serving it. Run: sealctl file serve {shown} --secret {}",
                    self.entry.secret
                )),
            ),
            Ok(Found::Other(what)) => self.end(
                Status::Failed(format!("not served: it is {what}")),
                Some(format!("{shown} is now {what}; sealctl stopped serving it.")),
            ),
            Err(e) => self.end(
                Status::Failed(format!("not served: {e:#}")),
                Some(format!("sealctl stopped serving {shown}: {e:#}")),
            ),
        }
        None
    }

    /// Stops the thread: wakes it from `open` by opening the pipe for reading, and waits a
    /// moment for it to end.
    fn halt(&self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let mut s = lock(&self.state);
            if s.status == Status::Serving {
                s.status = Status::Stopped;
            }
            s.window = None;
        }
        let pipe = *lock(&self.pipe);
        // only the pipe this thread waits on: never a file put in its place
        let wake = match (pipe, files::look(&self.entry.path)) {
            (Some(p), Ok(Found::Pipe(dev, ino))) if p == (dev, ino) => std::fs::OpenOptions::new()
                .read(true)
                .custom_flags((nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_NOFOLLOW).bits())
                .open(&self.entry.path)
                .ok(),
            _ => None,
        };
        if let Some(rx) = lock(&self.done).take() {
            let _ = rx.recv_timeout(Duration::from_secs(3));
        }
        drop(wake);
    }

    /// The JSON `status` and `files` answer with.
    fn json(&self) -> Value {
        let s = lock(&self.state);
        json!({
            "path": self.shown(),
            "secret": self.entry.secret,
            "state": s.status.word(),
            "lastRead": s.last_read.as_ref().map(|(t, _)| session::rfc3339(*t)),
            "lastBy": s.last_read.as_ref().map(|(_, by)| by),
            "lastRefused": s.last_refused.as_ref().map(|(t, by, why)| json!({"at": session::rfc3339(*t), "by": by, "reason": why})),
        })
    }
}

/// The served paths as `status` and `files` show them.
/// Each path is checked first: one replaced or removed since the last check shows so at once.
pub(crate) fn status(d: &Daemon) -> Vec<Value> {
    let list: Vec<Arc<Ctl>> = lock(&d.files.paths).clone();
    for c in list.iter().filter(|c| c.serving()) {
        c.check();
    }
    list.iter().map(|c| c.json()).collect()
}

/// Serves what `files.toml` says: starts the paths not served yet (making the pipe where it is
/// missing), stops those no longer listed or changed, and leaves the others as they are.
pub(crate) async fn reload(d: &Arc<Daemon>) -> Result<()> {
    let rt = tokio::runtime::Handle::current();
    let d = d.clone();
    tokio::task::spawn_blocking(move || reload_now(&d, rt))
        .await
        .map_err(|_| anyhow::anyhow!("reloading files.toml stopped"))?
}

/// Reads `files.toml` while it holds the list, so two reloads at once apply in the order they
/// read the file and the last one is what the file says.
fn reload_now(d: &Arc<Daemon>, rt: tokio::runtime::Handle) -> Result<()> {
    let mut list = lock(&d.files.paths);
    let wanted = files::Files::load()?.files;
    let old = std::mem::take(&mut *list);
    let mut keep = Vec::new();
    for c in old {
        let same = wanted.contains(&c.entry);
        // another pipe at the path (imported again before a check saw the old one go): this
        // thread waits on the old one, so a new one serves the path
        let moved = c.serving()
            && matches!(
                (*lock(&c.pipe), files::look(&c.entry.path)),
                (Some(p), Ok(Found::Pipe(dev, ino))) if p != (dev, ino)
            );
        // a path that stopped by itself (replaced, removed) stays so while it still is
        let still = same
            && !moved
            && (c.serving() || {
                let status = lock(&c.state).status.clone();
                matches!(status, Status::Replaced | Status::Removed)
                    && !matches!(files::look(&c.entry.path), Ok(Found::Pipe(..)))
            });
        if still {
            keep.push(c);
        } else {
            c.halt();
        }
    }
    for e in wanted {
        if keep.iter().any(|c| c.entry == e) {
            continue;
        }
        keep.push(start(d, &rt, e));
    }
    *list = keep;
    Ok(())
}

/// Starts serving `e`: its pipe (made where nothing is), then its thread.
fn start(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, e: Entry) -> Arc<Ctl> {
    let ctl = Arc::new(Ctl::new(e));
    let path = ctl.entry.path.clone();
    let shown = ctl.shown();
    let pipe = match files::look(&path) {
        Ok(Found::Missing) => files::make_pipe(&path).map_err(|e| exit::message_of(&e)),
        Ok(Found::Pipe(dev, ino)) => files::check_folder(&path)
            .map(|_| (dev, ino))
            .map_err(|e| exit::message_of(&e)),
        Ok(Found::Plain(_)) => {
            lock(&ctl.state).status = Status::Replaced;
            let n = format!(
                "{shown} is a plain file; sealctl does not serve it. Run: sealctl file import {shown}"
            );
            log::warn!("{n}");
            desktop::notice(&n);
            return ctl;
        }
        Ok(Found::Other(what)) => Err(format!("it is {what}")),
        Err(e) => Err(format!("{e:#}")),
    };
    let pipe = match pipe {
        Ok(p) => p,
        Err(why) => {
            lock(&ctl.state).status = Status::Failed(format!("not served: {why}"));
            let n = format!("sealctl cannot serve {shown}: {why}");
            log::warn!("{n}");
            desktop::notice(&n);
            return ctl;
        }
    };
    *lock(&ctl.pipe) = Some(pipe);
    lock(&ctl.state).status = Status::Serving;
    let (tx, rx) = std::sync::mpsc::channel();
    *lock(&ctl.done) = Some(rx);
    let (d2, rt2, c2) = (d.clone(), rt.clone(), ctl.clone());
    let spawned = std::thread::Builder::new()
        .name("sealctl-file".into())
        .spawn(move || {
            serve_path(&d2, &rt2, &c2);
            let _ = tx.send(());
        });
    if let Err(e) = spawned {
        ctl.end(Status::Failed(format!("not served: {e}")), None);
    }
    ctl
}

/// Stops serving every path (the daemon exits): each thread is woken and ends.
pub(crate) async fn stop_all(d: &Arc<Daemon>) {
    let list = std::mem::take(&mut *lock(&d.files.paths));
    let _ = tokio::task::spawn_blocking(move || {
        for c in list {
            c.halt();
        }
    })
    .await;
}

/// Checks every served path each minute (SPEC 28.2): one deleted or replaced by a plain file is
/// no longer served, and the user is told.
pub(crate) fn start_checks(d: &Arc<Daemon>) {
    let w = d.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(WIPE_EVERY);
        loop {
            t.tick().await;
            let locks = w.st().locks_begun;
            w.files.wipe_values(locks);
        }
    });
    let d = d.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(CHECK_EVERY);
        t.tick().await;
        loop {
            t.tick().await;
            let list: Vec<Arc<Ctl>> = lock(&d.files.paths).clone();
            let _ = tokio::task::spawn_blocking(move || {
                for c in list.iter().filter(|c| c.serving()) {
                    c.check();
                }
            })
            .await;
        }
    });
}

/// The thread of one path: wait for a program to open it, serve that open, wait for the program
/// to close it, again.
fn serve_path(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, ctl: &Arc<Ctl>) {
    // notifications and the phone request go through the daemon's runtime
    let _rt = rt.enter();
    let path = ctl.entry.path.clone();
    while !ctl.stopped() {
        // checked before serving: still sealctl's pipe
        let Some(pipe) = ctl.check() else { return };
        // blocks until a program opens the path to read; never follows a link put in its place
        let file = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(&path);
        let file = match file {
            Ok(f) => f,
            Err(e) => {
                if ctl.check().is_some() {
                    ctl.end(
                        Status::Failed(format!("not served: {e}")),
                        Some(format!("sealctl stopped serving {}: {e}", ctl.shown())),
                    );
                }
                return;
            }
        };
        if ctl.stopped() {
            return;
        }
        // the descriptor is the pipe that was checked (the path may have changed since)
        let same = file
            .metadata()
            .is_ok_and(|m| m.file_type().is_fifo() && (m.dev(), m.ino()) == pipe);
        if !same {
            continue;
        }
        serve_one(d, rt, ctl, pipe, file);
        wait_closed(ctl, &path, pipe);
    }
}

/// Waits until no program holds the pipe for reading any more, so that the reader that was just
/// served (or refused) reads its end of file before the path is opened for the next one (a new
/// writer would take that end of file away, and a second value would follow the first).
///
/// macOS: a reader woken in `open` by the writer can return from it only after the writer has
/// closed again, and then wait in `read` for a writer that never comes (seen with two readers
/// opening at once, one refused at once). Each second a reader is left, the pipe is opened for
/// writing and closed at once, which gives a reader waiting in `read` its end of file; a reader
/// that has read it already sees nothing new.
fn wait_closed(ctl: &Ctl, path: &Path, pipe: (u64, u64)) {
    let me = std::process::id() as i32;
    let mut pause = Duration::from_millis(10);
    let mut since = Instant::now();
    while !ctl.stopped() && !reader::holders(pipe.0, pipe.1, me).is_empty() {
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(250));
        if cfg!(target_os = "macos") && since.elapsed() >= Duration::from_secs(1) {
            since = Instant::now();
            let kick = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags((nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_NOFOLLOW).bits())
                .open(path);
            // only this pipe; anything else put at the path is closed untouched
            if let Ok(f) = kick {
                let _same = f.metadata().is_ok_and(|m| (m.dev(), m.ino()) == pipe);
            }
        }
    }
}

/// The one process that opened the pipe to read: `open` returns as the reader starts its own,
/// whose descriptor shows a moment later. More than one, or none: an error saying so.
fn find_reader(pipe: (u64, u64)) -> std::result::Result<i32, &'static str> {
    let me = std::process::id() as i32;
    let until = Instant::now() + FIND_LIMIT;
    let mut found = reader::holders(pipe.0, pipe.1, me);
    while found.is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
        found = reader::holders(pipe.0, pipe.1, me);
    }
    if found.is_empty() {
        return Err("no program could be found that opened it");
    }
    std::thread::sleep(SETTLE);
    let found = reader::holders(pipe.0, pipe.1, me);
    log::debug!("readers of the pipe: {found:?}");
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err("no program could be found that opened it"),
        _ => Err("more than one program opened it"),
    }
}

/// Who read, for the refusal.
struct Who<'a> {
    by: Option<&'a str>,
    agent: Option<&'a str>,
    cwd: Option<&'a Path>,
}

const NOBODY: Who<'static> = Who {
    by: None,
    agent: None,
    cwd: None,
};

/// Serves one open of the pipe: the value to the one allowed, approved reader, or nothing.
fn serve_one(
    d: &Arc<Daemon>,
    rt: &tokio::runtime::Handle,
    ctl: &Arc<Ctl>,
    pipe: (u64, u64),
    file: std::fs::File,
) {
    let me = std::process::id() as i32;
    let e = &ctl.entry;
    let shown = ctl.shown();
    let pid = match find_reader(pipe) {
        Ok(p) => p,
        Err(why) => return refuse(d, ctl, &NOBODY, why),
    };
    let chain = caller::chain(pid, 32);
    let (Some(start), Some(proc)) = (caller::start_time(pid), chain.first().filter(|p| p.pid == pid)) else {
        return refuse(d, ctl, &NOBODY, "the program ended");
    };
    let by = reader::trimmed(proc);
    let agent = reader::agent_of(pid, &chain);
    let cwd = caller::cwd_of(pid);
    let who = Who {
        by: Some(&by),
        agent,
        cwd: cwd.as_deref(),
    };
    // a listed reader, or with --any-reader any program outside an agent
    if !reader::listed_in(&e.readers, proc, cwd.as_deref()) && !(e.any_reader && agent.is_none()) {
        let why = match agent {
            Some(a) if e.any_reader => format!("{a} runs it, and it is not a reader of this file"),
            _ => "not a reader of this file".to_string(),
        };
        return refuse(d, ctl, &who, &why);
    }
    // for the minute after a decline: the executable, or the script an interpreter runs
    let exe = reader::program_in(proc, cwd.as_deref());
    // an own-approval secret asks on every use, whatever files.toml says
    let own = d
        .store()
        .and_then(|s| s.header(&e.secret))
        .is_ok_and(|h| h.mode == sealctl_core::sealed::Mode::OwnApproval);
    let every_use = e.every_use || own;
    // the idle allowance and the hard stop are checked before any key use (SPEC 6.4), a read
    // served from the window included
    d.expire();
    let n = now();
    let (open, locks) = {
        let st = d.st();
        (st.open, st.locks_begun)
    };
    let cached = {
        let mut s = lock(&ctl.state);
        s.declined
            .retain(|(_, t)| n.saturating_sub(*t) < DECLINED_QUIET_MS);
        s.requests.retain(|t| n.saturating_sub(*t) < REQUESTS_PER_MS);
        if s.declined.iter().any(|(x, _)| *x == exe) {
            drop(s);
            return refuse(d, ctl, &who, "declined on your phone less than a minute ago");
        }
        if s.window
            .as_ref()
            .is_some_and(|w| n.saturating_sub(w.at) >= REREAD_MS)
        {
            s.window = None;
        }
        match &s.window {
            Some(w) if !every_use && w.locks == locks && w.pid == pid && w.start == start => {
                Some(w.value.clone())
            }
            _ => None,
        }
    };
    let ctx_cmd = format!("{by} · reads {shown}");
    // only an approved read opens the window: a read served from it keeps the window's start,
    // so a program polling the path asks again 10 seconds after its approval
    let from_window = cached.is_some();
    let value = match cached {
        Some(v) => {
            log_use(d, &who, &ctx_cmd, &e.secret);
            v
        }
        None => {
            // the phone may be asked: Locked, every use, or an agent's use
            let may_ask = !open || every_use || agent.is_some();
            // Locked with an every-use secret: the session opens, then the secret asks too
            let at_most = if !open && every_use { 2 } else { 1 };
            if may_ask && lock(&ctl.state).requests.len() + at_most > REQUESTS_MAX {
                return refuse(d, ctl, &who, "6 requests in 10 minutes; try again later");
            }
            let asked = Arc::new(AtomicUsize::new(0));
            let a2 = asked.clone();
            let ev: Events = Arc::new(move |v| {
                if v["event"] == "waiting" {
                    a2.fetch_add(1, Ordering::SeqCst);
                }
            });
            let repo = cwd.as_deref().and_then(crate::approve::repo_of);
            let req = ValuesReq {
                names: vec![e.secret.clone()],
                agent: agent.map(str::to_owned),
                cmd: ctx_cmd.clone(),
                cwd: cwd
                    .as_deref()
                    .map(|c| c.display().to_string())
                    .unwrap_or_default(),
                subject: None,
                // nobody watches a terminal: the tool's own output says nothing of sealctl
                notify: true,
                about: Some(desktop::About {
                    what: format!("Give {shown} to {by}"),
                    verb: desktop::Verb::Use,
                    repo: repo.map(|r| r.name).filter(|r| !r.is_empty()),
                    agent: agent.map(str::to_owned),
                }),
            };
            // the reader ending (Ctrl-C) or the path being stopped withdraws the request
            let (gone_tx, gone_rx) = tokio::sync::watch::channel(false);
            let c2 = ctl.clone();
            let watch = rt.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if c2.stopped() || !caller::alive(pid, start) {
                        let _ = gone_tx.send(true);
                        return;
                    }
                }
            });
            let r = rt.block_on(super::for_client(gone_rx, d.op_values(req, &ev)));
            watch.abort();
            // each request that reached the phone counts
            for _ in 0..asked.load(Ordering::SeqCst) {
                lock(&ctl.state).requests.push_back(now());
            }
            match r {
                Ok(mut v) if !v.is_empty() => v.remove(0).1,
                Ok(_) => return refuse(d, ctl, &who, "nothing came back"),
                Err(err) => {
                    let code = exit::code_of(&err);
                    let why = match code {
                        exit::DECLINED => {
                            lock(&ctl.state).declined.push((exe, now()));
                            "declined on your phone".to_string()
                        }
                        exit::NO_ANSWER => "no answer from your phone".to_string(),
                        _ if ctl.stopped() => "sealctl stopped serving it".to_string(),
                        _ if !caller::alive(pid, start) => "the program ended".to_string(),
                        _ => exit::message_of(&err),
                    };
                    return refuse(d, ctl, &who, &why);
                }
            }
        }
    };
    // the same single process still holds the pipe: nobody joined it while the phone was asked
    if reader::holders(pipe.0, pipe.1, me) != [pid] || !caller::alive(pid, start) {
        return refuse(
            d,
            ctl,
            &who,
            "another program opened it meanwhile, or the reader ended",
        );
    }
    if let Err(why) = write_value(file, &value) {
        return refuse(d, ctl, &who, why);
    }
    // a lock that began while the phone was asked or the value was written ends the window
    // before it opens
    let unchanged = d.st().locks_begun == locks;
    let mut s = lock(&ctl.state);
    s.last_read = Some((now(), by.clone()));
    if from_window || !unchanged {
        return;
    }
    s.window = (!every_use).then(|| Window {
        pid,
        start,
        at: now(),
        locks,
        value,
    });
}

/// Writes the value and closes the pipe; the reader gets the value, then end of file. A reader
/// that does not read it within [`WRITE_LIMIT`] gets what it read so far.
fn write_value(file: std::fs::File, value: &[u8]) -> std::result::Result<(), &'static str> {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    let flags = fcntl(&file, FcntlArg::F_GETFL).map_err(|_| "the pipe could not be written")?;
    fcntl(
        &file,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .map_err(|_| "the pipe could not be written")?;
    let mut f = file;
    let until = Instant::now() + WRITE_LIMIT;
    let mut rest = value;
    while !rest.is_empty() {
        match f.write(rest) {
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= until {
                    return Err("the program did not read it in time");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("the program closed it before reading it all"),
        }
    }
    Ok(())
}

/// The repository (or folder) of a reader, as the usage log names it.
fn repo_id(cwd: Option<&Path>) -> Option<String> {
    let cwd = cwd?;
    Some(
        crate::approve::repo_of(cwd)
            .map(|r| r.id)
            .unwrap_or_else(|| cwd.display().to_string()),
    )
}

/// A read served again within [`REREAD_MS`]: logged like any other use.
fn log_use(d: &Daemon, who: &Who, cmd: &str, secret: &str) {
    let repository = repo_id(who.cwd);
    let n = d.now();
    {
        let mut st = d.st();
        if st.open {
            st.saved.work(n);
            save_saved(&st.saved);
        }
        st.log.push(LogEntry {
            time: n,
            agent: who.agent.map(str::to_owned),
            repository,
            command: crate::guard::mask_command(cmd).chars().take(120).collect(),
            names: vec![secret.to_string()],
            own: false,
        });
        st.status_dirty = true;
    }
    d.count_used(1);
}

/// The text of a refusal: `sealctl did not give ~/.cloudflared/cert.pem to cat: not a reader of
/// this file`.
fn refusal_text(shown: &str, by: Option<&str>, why: &str) -> String {
    match by {
        Some(b) => format!("sealctl did not give {shown} to {b}: {why}"),
        None => format!("sealctl did not give {shown}: {why}"),
    }
}

/// Nothing was written (the pipe closes, the reader reads an empty file): a desktop notification
/// and the usage log say why.
fn refuse(d: &Daemon, ctl: &Ctl, who: &Who, why: &str) {
    let shown = ctl.shown();
    let text = refusal_text(&shown, who.by, why);
    log::info!("{text}");
    // the daemon stopping a path is no refusal to tell anyone of
    if !ctl.stopped() {
        desktop::notice(&text);
    }
    lock(&ctl.state).last_refused = Some((now(), who.by.unwrap_or_default().to_string(), why.to_string()));
    let repository = repo_id(who.cwd);
    let n = d.now();
    let mut st = d.st();
    st.log.push(LogEntry {
        time: n,
        agent: who.agent.map(str::to_owned),
        repository,
        command: crate::guard::mask_command(&format!(
            "{} · not given {shown}: {why}",
            who.by.unwrap_or("a program")
        ))
        .chars()
        .take(120)
        .collect(),
        names: Vec::new(),
        own: false,
    });
    st.status_dirty = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_name_the_path_and_the_reader() {
        assert_eq!(
            refusal_text(
                "~/.cloudflared/cert.pem",
                Some("cat"),
                "not a reader of this file"
            ),
            "sealctl did not give ~/.cloudflared/cert.pem to cat: not a reader of this file"
        );
        assert_eq!(
            refusal_text("~/.netrc", None, "more than one program opened it"),
            "sealctl did not give ~/.netrc: more than one program opened it"
        );
    }

    #[test]
    fn a_kept_value_is_wiped_when_its_window_is_over() {
        let served = Served::default();
        let entry = |p: &str| Entry {
            path: PathBuf::from(p),
            secret: "s".into(),
            readers: vec![],
            any_reader: false,
            every_use: false,
        };
        let keep = |c: &Ctl, at: u64, locks: u64| {
            lock(&c.state).window = Some(Window {
                pid: 1,
                start: 1,
                at,
                locks,
                value: Zeroizing::new(b"v".to_vec()),
            });
        };
        let kept = |c: &Ctl| lock(&c.state).window.is_some();
        let (a, b, c) = (
            Arc::new(Ctl::new(entry("/a"))),
            Arc::new(Ctl::new(entry("/b"))),
            Arc::new(Ctl::new(entry("/c"))),
        );
        lock(&served.paths).extend([a.clone(), b.clone(), c.clone()]);
        let n = now();
        keep(&a, n, 3);
        keep(&b, n - REREAD_MS, 3);
        keep(&c, n, 2);
        served.wipe_values(3);
        // within its 10 seconds and no lock since: kept; over, or a lock since: wiped
        assert!(kept(&a) && !kept(&b) && !kept(&c));
        // a lock wipes the rest
        served.wipe_values(4);
        assert!(!kept(&a));
    }

    #[test]
    fn a_value_goes_to_a_reader_then_end_of_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p");
        files::make_pipe(&path).unwrap();
        let p2 = path.clone();
        let reader = std::thread::spawn(move || std::fs::read(p2).unwrap());
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // larger than a pipe's buffer: the write waits for the reader
        let value = vec![7u8; 60 * 1024];
        write_value(f, &value).unwrap();
        assert_eq!(reader.join().unwrap(), value);
    }
}
