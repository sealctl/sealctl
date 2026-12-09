//! Serving secret files (SPEC 28.2): for each path in `files.toml` the daemon keeps sealctl's
//! pipe there and one thread that blocks in `open(O_WRONLY)` on it, which returns when a program
//! opens the path to read. Nothing happens, and nothing reaches the phone, until then. The thread
//! finds the one process that holds the pipe for reading, judges it against the path's readers,
//! asks for the secret as any use of it is asked (`op_values`: nothing in an Open session, the
//! session opens when Locked, every use for an own-approval secret), checks again that the same
//! single process holds the pipe, writes the value and closes it. Otherwise it closes without
//! writing: the reader reads an empty file, and a desktop notification and the usage log say why.
//!
//! A tool that writes the path gets its new credential sealed, after approval, and the pipe stays
//! (or comes back):
//! - a program that opens the pipe to write waits in `open`, as nobody reads. Every 2 seconds the
//!   thread is woken and opens the pipe to read itself, without blocking: that lets such a writer
//!   in, and the thread reads what it writes (the probe);
//! - a plain file put in the pipe's place (a rename over it, or a delete and a create) is read
//!   once it is still and nobody holds it, overwritten with zeros and removed, and the pipe is
//!   made again; a pipe that was removed is made again.
//!
//! Either way the new value is sealed in place of the secret's once the phone approves it as a use
//! of that secret (`op_values` with `replace`).
//!
//! The thread is woken (from `open`, which then returns `EINTR`) by a signal sent to it alone: by
//! a timer every 2 seconds, by a watch on the path's folder (kqueue on macOS, inotify on Linux)
//! when something changes there, and when the daemon stops serving the path or exits.

use std::collections::VecDeque;

// libc is a dependency on macOS only; nix re-exports it everywhere
use nix::libc;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{save_saved, session, Daemon, Events, NewValue, ValuesReq};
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
/// How often every served path's thread is woken: it looks at the path and lets a program
/// waiting to write it in. Values kept for a second read are wiped as often.
const WAKE_EVERY: Duration = Duration::from_secs(2);
/// How long a reader may take to read the value.
const WRITE_LIMIT: Duration = Duration::from_secs(30);
/// How long after `open` returns the reader's descriptor may take to show.
const FIND_LIMIT: Duration = Duration::from_secs(1);
/// A second program opening at the same moment shows within this time.
const SETTLE: Duration = Duration::from_millis(25);
/// How long a program may take to write a new value into the pipe, and a plain file put in its
/// place may take to be still and closed.
const TAKE_LIMIT: Duration = Duration::from_secs(30);
/// A plain file put in the pipe's place is taken in once it has not changed for this long and no
/// program holds it.
const STILL: Duration = Duration::from_millis(300);
/// How long stopping a path waits for its thread to end. The thread looks at the stop at least
/// every 250 ms (writing a value to a slow reader aside), which a busy machine can make slow.
const HALT_LIMIT: Duration = Duration::from_secs(15);
/// The signal that wakes a path's thread from `open`.
const WAKE_SIGNAL: libc::c_int = libc::SIGUSR2;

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

    /// Wakes the thread of each served path (in `folder`, or all): it looks at its path again.
    fn wake(&self, folder: Option<&Path>) {
        for c in lock(&self.paths).iter() {
            if folder.is_none_or(|f| c.entry.path.parent() == Some(f)) {
                c.wake();
            }
        }
    }

    /// The folders of the paths still served, each once.
    fn folders(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = lock(&self.paths)
            .iter()
            .filter(|c| !c.stopped())
            .filter_map(|c| c.entry.path.parent().map(Path::to_path_buf))
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    Serving,
    Replaced,
    Failed(String),
    Stopped,
}

impl Status {
    fn word(&self) -> String {
        match self {
            Status::Serving => "serving".into(),
            Status::Replaced => "replaced".into(),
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
    /// `(time, writer)` of the last new value sealed.
    last_sealed: Option<(u64, String)>,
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
    /// Set by [`Ctl::wake`]; the thread looks at the path again before it blocks in `open`.
    woken: AtomicBool,
    /// The thread is in (or about to enter) its blocking `open`.
    in_open: AtomicBool,
    /// The thread, while it runs: set by it, and cleared by it under this lock before it ends.
    thread: Mutex<Option<libc::pthread_t>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The wall clock, Unix ms, with the test offset (`test-clock-ahead-ms`, test-hooks builds) in it.
fn now() -> u64 {
    crate::relay::wall_clock().0
}

/// Installs the wake signal's handler once: it does nothing, and without `SA_RESTART`, so a
/// blocking `open` it interrupts returns `EINTR`.
fn install_wake() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
        extern "C" fn nothing(_: libc::c_int) {}
        let sa = SigAction::new(SigHandler::Handler(nothing), SaFlags::empty(), SigSet::empty());
        // SAFETY: the handler does nothing, so it is async-signal-safe.
        if let Err(e) = unsafe { sigaction(Signal::SIGUSR2, &sa) } {
            log::warn!("secret files: the wake signal could not be set up: {e}");
        }
    });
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
                last_sealed: None,
            }),
            done: Mutex::new(None),
            woken: AtomicBool::new(false),
            in_open: AtomicBool::new(false),
            thread: Mutex::new(None),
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

    /// Makes the thread look at the path again: at once when it waits in `open` (the signal
    /// interrupts it), else before it next blocks there.
    fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
        if self.in_open.load(Ordering::SeqCst) {
            if let Some(t) = *lock(&self.thread) {
                // SAFETY: `t` is this path's running thread: it clears `thread` under this lock
                // before it ends.
                unsafe {
                    libc::pthread_kill(t, WAKE_SIGNAL);
                }
            }
        }
    }

    /// Stops serving with `status`, without telling the user; the status it had.
    fn mark(&self, status: Status) -> Status {
        self.stop.store(true, Ordering::SeqCst);
        std::mem::replace(&mut lock(&self.state).status, status)
    }

    /// Stops serving with `status`; tells the user when it was serving until now.
    fn end(&self, status: Status, notice: Option<String>) {
        if self.mark(status) == Status::Serving {
            if let Some(n) = notice {
                log::warn!("{n}");
                desktop::notice(&n);
            }
        }
    }

    /// Stops the thread: wakes it until it ends, for [`HALT_LIMIT`] at most. A reload waits for
    /// this, so `file stop` looks at the path only once the thread no longer changes it (a plain
    /// file the thread was taking in is sealed and the pipe made again, or given back).
    fn halt(&self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let mut s = lock(&self.state);
            if s.status == Status::Serving {
                s.status = Status::Stopped;
            }
            s.window = None;
        }
        let Some(rx) = lock(&self.done).take() else {
            return;
        };
        let until = Instant::now() + HALT_LIMIT;
        loop {
            self.wake();
            match rx.recv_timeout(Duration::from_millis(50)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if Instant::now() < until => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    log::warn!(
                        "secret files: the thread of {} did not end within {} seconds",
                        self.shown(),
                        HALT_LIMIT.as_secs()
                    );
                    break;
                }
                _ => break,
            }
        }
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
            "lastSealed": s.last_sealed.as_ref().map(|(t, by)| json!({"at": session::rfc3339(*t), "by": by})),
        })
    }
}

/// Clears the thread's handle when the thread ends, so no signal goes to a thread that is gone.
struct ThreadGone<'a>(&'a Ctl);

impl Drop for ThreadGone<'_> {
    fn drop(&mut self) {
        *lock(&self.0.thread) = None;
        self.0.in_open.store(false, Ordering::SeqCst);
    }
}

/// The served paths as `status` and `files` show them. Each thread is woken first, so a path
/// replaced or removed is looked at again at once.
pub(crate) fn status(d: &Daemon) -> Vec<Value> {
    d.files.wake(None);
    let list: Vec<Arc<Ctl>> = lock(&d.files.paths).clone();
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
        // a path that stopped by itself (a plain file left there) stays so while it still is
        let still = same
            && !moved
            && (c.serving() || {
                let status = lock(&c.state).status.clone();
                status == Status::Replaced && !matches!(files::look(&c.entry.path), Ok(Found::Pipe(..)))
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

/// Starts serving `e`: its pipe (made where nothing is), then its thread. A plain file there (a
/// tool wrote it while no daemon served the path) is taken in by the thread.
fn start(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, e: Entry) -> Arc<Ctl> {
    install_wake();
    let ctl = Arc::new(Ctl::new(e));
    let path = ctl.entry.path.clone();
    let shown = ctl.shown();
    let pipe = match files::look(&path) {
        Ok(Found::Missing) => files::make_pipe(&path)
            .map(Some)
            .map_err(|e| exit::message_of(&e)),
        Ok(Found::Pipe(dev, ino)) => files::check_folder(&path)
            .map(|_| Some((dev, ino)))
            .map_err(|e| exit::message_of(&e)),
        Ok(Found::Plain(_)) => files::check_folder(&path)
            .map(|_| None)
            .map_err(|e| exit::message_of(&e)),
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
    *lock(&ctl.pipe) = pipe;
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

/// Wakes every served path's thread every 2 seconds (it looks at its path and lets a program
/// waiting to write it in) and wipes the values kept for a second read whose window is over; and
/// watches the folders of the served paths, waking their threads when something changes there.
pub(crate) fn start_checks(d: &Arc<Daemon>) {
    let w = d.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(WAKE_EVERY);
        loop {
            t.tick().await;
            let locks = w.st().locks_begun;
            w.files.wipe_values(locks);
            w.files.wake(None);
        }
    });
    let d = d.clone();
    let _ = std::thread::Builder::new()
        .name("sealctl-watch".into())
        .spawn(move || watch_folders(&d));
}

/// Watches the folders of the served paths until the daemon exits; the set is looked at again
/// each second, so paths served later are watched too.
fn watch_folders(d: &Daemon) {
    let mut folders: Vec<PathBuf> = Vec::new();
    let mut w: Option<watch::Watch> = None;
    while !d.is_exiting() {
        let now = d.files.folders();
        if now != folders || w.is_none() {
            folders = now;
            w = match watch::Watch::new(&folders) {
                Ok(w) => Some(w),
                Err(e) => {
                    log::debug!("secret files: no folder watch: {e}");
                    None
                }
            };
        }
        match &w {
            Some(w) => {
                for i in w.wait(Duration::from_secs(1)) {
                    if let Some(f) = folders.get(i) {
                        d.files.wake(Some(f));
                    }
                }
            }
            None => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

/// A watch on folders: which of them changed (an entry added, removed or renamed).
#[cfg(target_os = "macos")]
mod watch {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::PathBuf;
    use std::time::Duration;

    use nix::fcntl::OFlag;
    use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
    use nix::sys::stat::Mode;

    pub struct Watch {
        kq: Kqueue,
        _dirs: Vec<OwnedFd>,
    }

    impl Watch {
        pub fn new(folders: &[PathBuf]) -> nix::Result<Watch> {
            let kq = Kqueue::new()?;
            let mut dirs = Vec::new();
            let mut changes = Vec::new();
            for (i, f) in folders.iter().enumerate() {
                let Ok(fd) = nix::fcntl::open(
                    f,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) else {
                    continue;
                };
                changes.push(KEvent::new(
                    fd.as_raw_fd() as libc::uintptr_t,
                    EventFilter::EVFILT_VNODE,
                    EvFlags::EV_ADD | EvFlags::EV_CLEAR,
                    FilterFlag::NOTE_WRITE | FilterFlag::NOTE_DELETE | FilterFlag::NOTE_RENAME,
                    0,
                    i as libc::intptr_t,
                ));
                dirs.push(fd);
            }
            kq.kevent(
                &changes,
                &mut [],
                Some(libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )?;
            Ok(Watch { kq, _dirs: dirs })
        }

        /// The indexes of the folders that changed, within `limit`.
        pub fn wait(&self, limit: Duration) -> Vec<usize> {
            let empty = KEvent::new(
                0,
                EventFilter::EVFILT_VNODE,
                EvFlags::empty(),
                FilterFlag::empty(),
                0,
                0,
            );
            let mut events = [empty; 16];
            let ts = libc::timespec {
                tv_sec: limit.as_secs() as libc::time_t,
                tv_nsec: limit.subsec_nanos() as libc::c_long,
            };
            match self.kq.kevent(&[], &mut events, Some(ts)) {
                Ok(n) => events[..n].iter().map(|e| e.udata() as usize).collect(),
                Err(_) => {
                    std::thread::sleep(limit);
                    Vec::new()
                }
            }
        }
    }
}

/// A watch on folders: which of them changed (an entry added, removed, renamed or written).
#[cfg(target_os = "linux")]
mod watch {
    use std::os::fd::AsFd;
    use std::path::PathBuf;
    use std::time::Duration;

    use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
    use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};

    pub struct Watch {
        ino: Inotify,
        wds: Vec<(WatchDescriptor, usize)>,
    }

    impl Watch {
        pub fn new(folders: &[PathBuf]) -> nix::Result<Watch> {
            let ino = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC)?;
            let mut wds = Vec::new();
            for (i, f) in folders.iter().enumerate() {
                let flags = AddWatchFlags::IN_CREATE
                    | AddWatchFlags::IN_DELETE
                    | AddWatchFlags::IN_MOVED_TO
                    | AddWatchFlags::IN_MOVED_FROM
                    | AddWatchFlags::IN_CLOSE_WRITE
                    | AddWatchFlags::IN_DELETE_SELF
                    | AddWatchFlags::IN_MOVE_SELF;
                if let Ok(wd) = ino.add_watch(f, flags) {
                    wds.push((wd, i));
                }
            }
            Ok(Watch { ino, wds })
        }

        /// The indexes of the folders that changed, within `limit`.
        pub fn wait(&self, limit: Duration) -> Vec<usize> {
            let ms = u16::try_from(limit.as_millis()).unwrap_or(u16::MAX);
            let mut fds = [PollFd::new(self.ino.as_fd(), PollFlags::POLLIN)];
            if !matches!(poll(&mut fds, PollTimeout::from(ms)), Ok(n) if n > 0) {
                return Vec::new();
            }
            let mut out: Vec<usize> = self
                .ino
                .read_events()
                .unwrap_or_default()
                .iter()
                .filter_map(|e| self.wds.iter().find(|(w, _)| *w == e.wd).map(|(_, i)| *i))
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        }
    }
}

/// No folder watch: the timer alone wakes the threads.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod watch {
    use std::path::PathBuf;
    use std::time::Duration;

    pub struct Watch;

    impl Watch {
        pub fn new(_: &[PathBuf]) -> std::io::Result<Watch> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        pub fn wait(&self, limit: Duration) -> Vec<usize> {
            std::thread::sleep(limit);
            Vec::new()
        }
    }
}

/// The thread of one path: look at the path (a plain file or nothing in the pipe's place is dealt
/// with), let a program waiting to write it in, wait for a program to open it to read, serve that
/// open, wait for the program to close it, again.
fn serve_path(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, ctl: &Arc<Ctl>) {
    // notifications and the phone request go through the daemon's runtime
    let _rt = rt.enter();
    // SAFETY: pthread_self has no preconditions.
    *lock(&ctl.thread) = Some(unsafe { libc::pthread_self() });
    let _gone = ThreadGone(ctl);
    let path = ctl.entry.path.clone();
    while !ctl.stopped() {
        // a wake from here on is seen before the thread blocks
        ctl.woken.store(false, Ordering::SeqCst);
        let Some(pipe) = settle(d, rt, ctl) else { return };
        // a program waiting to write the path: what it writes is sealed in place of the secret
        if let Some(c) = probe(d, ctl, pipe) {
            adopt(d, rt, ctl, c.value, c.writer, How::Writes);
            continue;
        }
        ctl.in_open.store(true, Ordering::SeqCst);
        if ctl.woken.load(Ordering::SeqCst) || ctl.stopped() {
            ctl.in_open.store(false, Ordering::SeqCst);
            continue;
        }
        // blocks until a program opens the path to read, or the thread is woken; never follows a
        // link put in its place
        let opened = nix::fcntl::open(
            &path,
            OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        );
        ctl.in_open.store(false, Ordering::SeqCst);
        let file = match opened {
            Ok(fd) => std::fs::File::from(fd),
            Err(Errno::EINTR) => continue,
            Err(e) => {
                // the path changed (removed, replaced): looked at again; else it cannot be served
                if matches!(files::look(&path), Ok(Found::Pipe(dev, ino)) if (dev, ino) == pipe) {
                    ctl.end(
                        Status::Failed(format!("not served: {e}")),
                        Some(format!("sealctl stopped serving {}: {e}", ctl.shown())),
                    );
                    return;
                }
                continue;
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

/// The path as the thread needs it: sealctl's pipe, whose (dev, inode) it returns. A plain file
/// in its place is taken in, a missing pipe is made again; anything else stops serving the path
/// (`None`), and the user is told.
fn settle(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, ctl: &Arc<Ctl>) -> Option<(u64, u64)> {
    let path = ctl.entry.path.clone();
    let shown = ctl.shown();
    loop {
        if ctl.stopped() {
            return None;
        }
        let pipe = *lock(&ctl.pipe);
        match files::look(&path) {
            Ok(Found::Pipe(dev, ino)) if pipe == Some((dev, ino)) => return pipe,
            Ok(Found::Plain(_)) => {
                if !take_plain(d, rt, ctl) {
                    return None;
                }
            }
            Ok(Found::Missing) => match files::make_pipe(&path) {
                Ok(p) => {
                    *lock(&ctl.pipe) = Some(p);
                    if pipe.is_some() {
                        let n = format!(
                            "{shown} was removed; sealctl put its pipe back. To stop serving it: sealctl file stop {shown}"
                        );
                        log::info!("{n}");
                        desktop::notice(&n);
                    }
                }
                // something came there meanwhile: looked at again
                Err(_) if !matches!(files::look(&path), Ok(Found::Missing)) => {}
                Err(e) => {
                    ctl.end(
                        Status::Failed(format!("not served: {}", exit::message_of(&e))),
                        Some(format!(
                            "sealctl stopped serving {shown}: {}",
                            exit::message_of(&e)
                        )),
                    );
                    return None;
                }
            },
            // another pipe of this user's in its place (not one this daemon made)
            Ok(Found::Pipe(..)) => {
                ctl.end(
                    Status::Replaced,
                    Some(format!(
                        "{shown} was replaced; sealctl stopped serving it. Run: sealctl file serve {shown} --secret {}",
                        ctl.entry.secret
                    )),
                );
                return None;
            }
            Ok(Found::Other(what)) => {
                ctl.end(
                    Status::Failed(format!("not served: it is {what}")),
                    Some(format!("{shown} is now {what}; sealctl stopped serving it.")),
                );
                return None;
            }
            Err(e) => {
                ctl.end(
                    Status::Failed(format!("not served: {e:#}")),
                    Some(format!("sealctl stopped serving {shown}: {e:#}")),
                );
                return None;
            }
        }
    }
}

/// A plain file a tool put in the pipe's place: once it has not changed for [`STILL`] and no
/// program holds it, its bytes are read, it is overwritten with zeros and removed, the pipe is
/// made again, and the bytes are sealed in place of the secret's after approval ([`adopt`]).
/// False when the path is no longer served.
fn take_plain(d: &Arc<Daemon>, rt: &tokio::runtime::Handle, ctl: &Arc<Ctl>) -> bool {
    let path = ctl.entry.path.clone();
    let shown = ctl.shown();
    let me = std::process::id() as i32;
    let left_alone = || {
        format!("{shown} was replaced by a plain file; sealctl stopped serving it. Run: sealctl file import {shown}")
    };
    let until = Instant::now() + TAKE_LIMIT;
    let mut seen = None;
    let mut since = Instant::now();
    loop {
        if ctl.stopped() {
            return false;
        }
        let m = match files::look(&path) {
            Ok(Found::Plain(m)) => m,
            // it changed again: looked at anew
            _ => return true,
        };
        let now = (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
        if seen != Some(now) {
            seen = Some(now);
            since = Instant::now();
        } else if since.elapsed() >= STILL && reader::holding(m.dev(), m.ino(), me).is_empty() {
            break;
        }
        if Instant::now() >= until {
            ctl.end(Status::Replaced, Some(left_alone()));
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let value = match files::read_plain(&path) {
        Ok(v) if !v.is_empty() => v,
        Ok(_) => {
            ctl.end(Status::Replaced, Some(left_alone()));
            return false;
        }
        Err(e) => {
            ctl.end(
                Status::Replaced,
                Some(format!(
                    "{shown} was replaced by a plain file sealctl does not take in: {}",
                    exit::message_of(&e)
                )),
            );
            return false;
        }
    };
    if let Err(e) = files::zero_and_remove(&path) {
        ctl.end(
            Status::Replaced,
            Some(format!(
                "{shown} was replaced by a plain file sealctl could not remove: {}",
                exit::message_of(&e)
            )),
        );
        return false;
    }
    match files::make_pipe(&path) {
        Ok(p) => *lock(&ctl.pipe) = Some(p),
        Err(e) => {
            // the bytes go back where they were, unless something else is there now
            if matches!(files::look(&path), Ok(Found::Missing)) {
                let _ = paths::write_private(&path, &value);
            }
            ctl.end(
                Status::Failed(format!("not served: {}", exit::message_of(&e))),
                Some(format!(
                    "sealctl stopped serving {shown}: {}",
                    exit::message_of(&e)
                )),
            );
            return false;
        }
    }
    adopt(d, rt, ctl, value, None, How::Replaced);
    !ctl.stopped()
}

/// The program writing a new value, as the card, the notification and the usage log show it.
struct Writer {
    by: String,
    agent: Option<&'static str>,
    cwd: Option<PathBuf>,
    /// The executable (the script, for an interpreter), as a decline remembers it.
    exe: PathBuf,
}

/// What a program wrote into the pipe.
struct Captured {
    value: Zeroizing<Vec<u8>>,
    writer: Option<Writer>,
}

/// The program that holds the pipe to write, if one does now. Of several, one that none of the
/// others is a parent of: a shell that opened it (`exec 3> path`) rather than the command it runs
/// meanwhile, which inherited the descriptor.
fn writer_of(pipe: (u64, u64), me: i32) -> Option<Writer> {
    let pids = reader::writers(pipe.0, pipe.1, me);
    // each one's chain starts with itself; one that ended meanwhile has none
    let chains: Vec<_> = pids
        .iter()
        .map(|&pid| caller::chain(pid, 32))
        .filter(|c| c.first().is_some_and(|p| pids.contains(&p.pid)))
        .collect();
    let chain = chains
        .iter()
        .find(|c| !c.iter().skip(1).any(|p| pids.contains(&p.pid)))
        .or(chains.first())?;
    let proc = &chain[0];
    let pid = proc.pid;
    Some(Writer {
        by: reader::trimmed(proc),
        agent: reader::agent_of(pid, chain),
        cwd: caller::cwd_of(pid),
        exe: reader::program(proc),
    })
}

/// Opens the pipe to read without blocking, which lets in a program waiting in `open` to write
/// it, and reads what that program writes until it closes the pipe. `None` when no program holds
/// the pipe to write (end of file at once), or what was written cannot be taken in (the user is
/// told why).
///
/// While the probe holds the pipe open to read, a program that opens it to write gets in at once
/// instead of waiting (there is a reader), and once the probe closes, what it then writes has no
/// reader and is lost (`EPIPE`). So the probe reads once more as the last thing before it closes,
/// and after closing looks for a program still holding the pipe to write: one there came in during
/// that last moment, and the probe opens the pipe again for it before it writes.
fn probe(d: &Daemon, ctl: &Ctl, pipe: (u64, u64)) -> Option<Captured> {
    // a few rounds at most: each one after the first means a writer came in as the probe closed
    for _ in 0..4 {
        match probe_once(d, ctl, pipe) {
            Probe::Got(c) => return Some(c),
            Probe::Nothing => return None,
            Probe::Again if ctl.stopped() => return None,
            Probe::Again => {}
        }
    }
    // still one there: it is left to the next wake (2 seconds)
    None
}

/// What one look at the pipe found.
enum Probe {
    Got(Captured),
    Nothing,
    /// A program held the pipe to write when the probe had closed it: look again at once.
    Again,
}

/// Tests only (`test-hooks`): while the file `test-probe-pause` is in the state folder, a probe
/// that read end of file stops there (the pipe still open to read), after writing
/// `test-probe-paused`, so a test can open the pipe to write in that moment.
fn test_probe_pause() {
    #[cfg(feature = "test-hooks")]
    if let Ok(dir) = paths::state_dir() {
        let pause = dir.join("test-probe-pause");
        if pause.exists() {
            let _ = std::fs::write(dir.join("test-probe-paused"), b"");
            let until = Instant::now() + Duration::from_secs(30);
            while pause.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Tests only (`test-hooks`): while the file `test-writer-late` is in the state folder, the
/// probe's looks for the writer find none in the first 500 ms after `since`, as on a busy machine
/// where the writer the probe let in is not back from `open` yet.
fn test_writer_late(since: Instant) -> bool {
    #[cfg(feature = "test-hooks")]
    if since.elapsed() < Duration::from_millis(500)
        && paths::state_dir().is_ok_and(|d| d.join("test-writer-late").exists())
    {
        return true;
    }
    let _ = since;
    false
}

fn probe_once(d: &Daemon, ctl: &Ctl, pipe: (u64, u64)) -> Probe {
    let me = std::process::id() as i32;
    let Ok(fd) = nix::fcntl::open(
        &ctl.entry.path,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return Probe::Nothing;
    };
    let mut f = std::fs::File::from(fd);
    // only sealctl's pipe; anything else put at the path is closed untouched
    if !f
        .metadata()
        .is_ok_and(|m| m.file_type().is_fifo() && (m.dev(), m.ino()) == pipe)
    {
        return Probe::Nothing;
    }
    // room for the largest value and one read more, so the bytes never move in memory
    let mut got = Zeroizing::new(Vec::with_capacity(files::MAX_SIZE as usize + 4096));
    let mut buf = Zeroizing::new(vec![0u8; 4096]);
    // A read without a writer is end of file; with one that has not written yet, it would block.
    let first = loop {
        match f.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => break r,
        }
    };
    let first = match first {
        Ok(0) => {
            test_probe_pause();
            // the last read before closing: a program that opened the pipe to write since the
            // first one (this read end let it in) is seen here, by what it wrote or by holding it
            let last = loop {
                match f.read(&mut buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    r => break r,
                }
            };
            if matches!(last, Ok(0)) {
                drop(f);
                // one that came in between that read and the close holds the pipe to write with
                // no reader: open it again before that program writes
                return if reader::writers(pipe.0, pipe.1, me).is_empty() {
                    Probe::Nothing
                } else {
                    Probe::Again
                };
            }
            last
        }
        r => r,
    };
    match first {
        Ok(0) => return Probe::Nothing,
        Ok(n) => got.extend_from_slice(&buf[..n]),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(_) => return Probe::Nothing,
    }
    // Who writes, while it still holds the pipe (one that wrote and closed at once is gone). The
    // writer this read end let in is counted by the pipe as soon as the probe opens it, but its
    // descriptor shows only once it is back from `open`, which a busy machine can delay past a
    // first look (as a reader's, `find_reader`). Unseen, an agent's writer would be taken for a
    // person's program, which an Open session does not ask about: so it is looked for again for
    // as long as the pipe is held to write, every 10 ms for [`FIND_LIMIT`], then every 250 ms.
    let since = Instant::now();
    let look = || {
        if test_writer_late(since) {
            return None;
        }
        writer_of(pipe, me)
    };
    let mut writer = look();
    let mut looked = Instant::now();
    let by = |w: &Option<Writer>| {
        w.as_ref()
            .map(|w| w.by.clone())
            .unwrap_or_else(|| "a program".into())
    };
    let mut shared = !reader::holders(pipe.0, pipe.1, me).is_empty();
    let until = Instant::now() + TAKE_LIMIT;
    loop {
        if ctl.stopped() {
            return Probe::Nothing;
        }
        if writer.is_none() {
            let every = if since.elapsed() < FIND_LIMIT {
                Duration::from_millis(10)
            } else {
                Duration::from_millis(250)
            };
            if looked.elapsed() >= every {
                writer = look();
                looked = Instant::now();
            }
        }
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if got.len() + n > files::MAX_SIZE as usize {
                    not_sealed(d, ctl, &by(&writer), writer.as_ref(), "it is over 64 KiB");
                    return Probe::Nothing;
                }
                got.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= until {
                    not_sealed(
                        d,
                        ctl,
                        &by(&writer),
                        writer.as_ref(),
                        "it did not finish writing within 30 seconds",
                    );
                    return Probe::Nothing;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Probe::Nothing,
        }
    }
    shared |= !reader::holders(pipe.0, pipe.1, me).is_empty();
    if shared {
        // a reader that opened the pipe meanwhile read part of it, or all
        not_sealed(
            d,
            ctl,
            &by(&writer),
            writer.as_ref(),
            "another program read it at the same time",
        );
        return Probe::Nothing;
    }
    // opened and closed without writing: nothing new
    if got.is_empty() {
        return Probe::Nothing;
    }
    Probe::Got(Captured { value: got, writer })
}

/// How the new value came.
#[derive(Clone, Copy)]
enum How {
    /// Written into the pipe.
    Writes,
    /// A plain file in the pipe's place.
    Replaced,
}

/// Seals `value` in place of the path's secret once the phone approves it as a use of that
/// secret (`op_values` with `replace`: nothing in an Open session for a person's program, the
/// session opens when Locked, every time for an own-approval secret, an agent use for an agent's
/// program). Declined: the bytes are dropped and the old value is served on. Not answered, or not
/// sealed for another reason: the bytes are written back as a plain 0600 file and the path is not
/// served any more, so nothing is lost.
fn adopt(
    d: &Arc<Daemon>,
    rt: &tokio::runtime::Handle,
    ctl: &Arc<Ctl>,
    value: Zeroizing<Vec<u8>>,
    writer: Option<Writer>,
    how: How,
) {
    let e = &ctl.entry;
    let shown = ctl.shown();
    let by = writer
        .as_ref()
        .map(|w| w.by.clone())
        .unwrap_or_else(|| "a program".into());
    let agent = writer.as_ref().and_then(|w| w.agent);
    let cwd = writer.as_ref().and_then(|w| w.cwd.clone());
    let verb = match how {
        How::Writes => "writes",
        How::Replaced => "replaced",
    };
    let ctx_cmd = format!("{by} · {verb} {shown}");
    let n = now();
    {
        let mut s = lock(&ctl.state);
        s.declined
            .retain(|(_, t)| n.saturating_sub(*t) < DECLINED_QUIET_MS);
        s.requests.retain(|t| n.saturating_sub(*t) < REQUESTS_PER_MS);
        let quiet = writer
            .as_ref()
            .is_some_and(|w| s.declined.iter().any(|(x, _)| *x == w.exe));
        let full = s.requests.len() >= REQUESTS_MAX;
        drop(s);
        // A decline is the person's answer; these two are limits sealctl sets, so the new value
        // (often a rotated credential, the old one revoked) is given back, never dropped.
        if quiet {
            return give_back(
                ctl,
                &value,
                &by,
                "the same program was declined on your phone less than a minute ago",
            );
        }
        if full {
            return give_back(ctl, &value, &by, "6 requests in 10 minutes");
        }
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
        cmd: ctx_cmd,
        cwd: cwd
            .as_deref()
            .map(|c| c.display().to_string())
            .unwrap_or_default(),
        subject: None,
        notify: true,
        about: Some(desktop::About {
            what: format!("Seal the new {shown} from {by}"),
            verb: desktop::Verb::Use,
            repo: repo.map(|r| r.name).filter(|r| !r.is_empty()),
            agent: agent.map(str::to_owned),
        }),
        replace: Some(NewValue(value.clone())),
    };
    // the path being stopped withdraws the request
    let (gone_tx, gone_rx) = tokio::sync::watch::channel(false);
    let c2 = ctl.clone();
    let watch = rt.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if c2.stopped() {
                let _ = gone_tx.send(true);
                return;
            }
        }
    });
    let r = rt.block_on(super::for_client(gone_rx, d.op_values(req, &ev)));
    watch.abort();
    for _ in 0..asked.load(Ordering::SeqCst) {
        lock(&ctl.state).requests.push_back(now());
    }
    let err = match r {
        Ok(_) => {
            {
                let mut s = lock(&ctl.state);
                // a value kept for a second read is the old one
                s.window = None;
                s.last_sealed = Some((now(), by.clone()));
            }
            let n = format!("sealctl sealed the new {shown} as {}", e.secret);
            log::info!("{n}");
            desktop::notice(&n);
            return;
        }
        Err(err) => err,
    };
    let code = exit::code_of(&err);
    if code == exit::DECLINED {
        if let Some(w) = &writer {
            lock(&ctl.state).declined.push((w.exe.clone(), now()));
        }
        return not_sealed(
            d,
            ctl,
            &by,
            writer.as_ref(),
            "declined on your phone; it serves the one it had",
        );
    }
    if ctl.stopped() {
        // The daemon stopped serving the path meanwhile (it exits, or `file stop` or `file
        // renew`). Still sealctl's pipe: the new value goes back in its place as a plain file, so
        // nothing is lost (the next daemon start takes it in again); anything else there is left.
        let ours = matches!(files::look(&ctl.entry.path), Ok(Found::Pipe(dev, ino)) if Some((dev, ino)) == *lock(&ctl.pipe));
        let why = if ours && paths::write_private(&ctl.entry.path, &value).is_ok() {
            "sealctl stopped serving it; it is a plain file again"
        } else {
            "sealctl stopped serving it"
        };
        return not_sealed(d, ctl, &by, writer.as_ref(), why);
    }
    let why = if code == exit::NO_ANSWER {
        "no answer on your phone".to_string()
    } else {
        exit::message_of(&err)
    };
    give_back(ctl, &value, &by, &why)
}

/// Nothing is lost: a new value that is not sealed goes back in place of the pipe as a plain
/// 0600 file, and the path is not served any more (`file import` takes it in later).
fn give_back(ctl: &Ctl, value: &[u8], by: &str, why: &str) {
    let shown = ctl.shown();
    // not served before the file is there: `file ls` never shows a plain file as served
    let was = ctl.mark(Status::Replaced);
    let n = match paths::write_private(&ctl.entry.path, value) {
        Ok(()) => format!(
            "{shown} was not sealed: {why}. It is a plain file again and sealctl stopped serving it. Run: sealctl file import {shown}"
        ),
        Err(we) => {
            ctl.mark(Status::Failed(format!("not served: {}", exit::message_of(&we))));
            format!(
                "sealctl did not seal the new {shown} from {by}: {why}; it could not write it back: {}",
                exit::message_of(&we)
            )
        }
    };
    if was == Status::Serving {
        log::warn!("{n}");
        desktop::notice(&n);
    }
}

/// A new value that is not sealed: a desktop notification and the usage log say why.
fn not_sealed(d: &Daemon, ctl: &Ctl, by: &str, writer: Option<&Writer>, why: &str) {
    let shown = ctl.shown();
    let text = format!("sealctl did not seal the new {shown} from {by}: {why}");
    log::info!("{text}");
    desktop::notice(&text);
    let repository = repo_id(writer.and_then(|w| w.cwd.as_deref()));
    let n = d.now();
    let mut st = d.st();
    st.log.push(LogEntry {
        time: n,
        agent: writer.and_then(|w| w.agent).map(str::to_owned),
        repository,
        command: crate::guard::mask_command(&format!("{by} · not sealed {shown}: {why}"))
            .chars()
            .take(120)
            .collect(),
        names: Vec::new(),
        own: false,
    });
    st.status_dirty = true;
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
            let kick = nix::fcntl::open(
                path,
                OFlag::O_WRONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            );
            // only this pipe; anything else put at the path is closed untouched
            if let Ok(fd) = kick {
                let f = std::fs::File::from(fd);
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

/// What a reader is refused when a program writes the pipe while it reads: it shares the pipe
/// with that writer.
const WRITER_TOO: &str = "another program writes it at the same time";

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
    // a program that was waiting to write came in with this reader: it reads what that one writes
    if !reader::writers(pipe.0, pipe.1, me).is_empty() {
        return refuse(d, ctl, &who, WRITER_TOO);
    }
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
                replace: None,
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
    if !reader::writers(pipe.0, pipe.1, me).is_empty() {
        return refuse(d, ctl, &who, WRITER_TOO);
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
    use nix::fcntl::{fcntl, FcntlArg};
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

    /// The thread's wake: a signal to that thread alone makes its blocking `open` return EINTR.
    #[test]
    fn the_wake_signal_interrupts_a_blocking_open() {
        install_wake();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p");
        files::make_pipe(&path).unwrap();
        let ctl = Arc::new(Ctl::new(Entry {
            path: path.clone(),
            secret: "s".into(),
            readers: vec![],
            any_reader: false,
            every_use: false,
        }));
        let (c2, p2) = (ctl.clone(), path.clone());
        let t = std::thread::spawn(move || {
            // SAFETY: pthread_self has no preconditions.
            *lock(&c2.thread) = Some(unsafe { libc::pthread_self() });
            let _gone = ThreadGone(&c2);
            c2.in_open.store(true, Ordering::SeqCst);
            nix::fcntl::open(&p2, OFlag::O_WRONLY | OFlag::O_CLOEXEC, Mode::empty()).map(drop)
        });
        // woken until it returns (a signal sent before it blocks is lost, as in the daemon)
        let mut r = None;
        for _ in 0..200 {
            ctl.wake();
            if t.is_finished() {
                r = Some(t.join().unwrap());
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(r, Some(Err(Errno::EINTR)));
        assert!(
            lock(&ctl.thread).is_none(),
            "the handle is cleared as the thread ends"
        );
    }

    /// The probe: end of file at once when nobody waits to write; a program waiting in `open` to
    /// write is let in, and what it writes is read until it closes.
    #[test]
    fn a_waiting_writer_is_let_in_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p");
        let pipe = files::make_pipe(&path).unwrap();
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"printf 'new value' > "$0""#)
            .arg(&path)
            .spawn()
            .unwrap();
        // a raw probe, as the thread's (no daemon here)
        let mut got = Vec::new();
        for _ in 0..200 {
            let f = nix::fcntl::open(
                &path,
                OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let mut f = std::fs::File::from(f);
            let mut buf = [0u8; 64];
            match f.read(&mut buf) {
                // nobody waits to write yet: closed at once, as the daemon does (a writer
                // opening while it is open would write into it)
                Ok(0) => {
                    drop(f);
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
            }
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            break;
        }
        assert!(
            child.wait().unwrap().success(),
            "the writer was let in and finished"
        );
        assert_eq!(got, b"new value");
        let _ = pipe;
    }
}
