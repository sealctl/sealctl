//! Test harness: a temporary HOME, a relay (the in-process fake, or a live one named by
//! `SEALCTL_TEST_RELAY`), a scripted phone, and the real `sealctl` binary. Commands that need
//! a terminal run on a pseudo-terminal.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sealctl_core::RequestKind;
use sealctl_fakerelay::{Answer, FakeRelay, Machine, Options, Phone};

/// A test environment.
pub struct Env {
    pub home: tempfile::TempDir,
    pub origin: String,
    pub fake: Option<FakeRelay>,
    pub phone: Arc<Phone>,
    pub rt: tokio::runtime::Runtime,
    pub machine: Option<Machine>,
    owner: bool,
    /// The relay's developer key (`SEALCTL_RELAY_KEY`), given to `sealctl` and the phone: taken
    /// from the test's environment for a live relay, set by [`Env::fake_keyed`] for the fake.
    pub relay_key: Option<String>,
}

/// The live relay to test against, if any.
pub fn live_relay() -> Option<String> {
    std::env::var("SEALCTL_TEST_RELAY").ok().filter(|s| !s.is_empty())
}

/// A random marker value (built at run time; never a credential-shaped literal).
pub fn canary() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).unwrap();
    format!(
        "canary{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

/// Programs that would reach the developer's desktop: `open` and `xdg-open` (a browser tab
/// with a checkout link), and the clipboard tools. Tests run stand-ins of these instead.
const DESKTOP_TOOLS: &[&str] = &["open", "xdg-open", "pbcopy", "wl-copy", "xclip"];

/// The PATH for a `sealctl` run with `home` as HOME: a folder of stand-ins for
/// [`DESKTOP_TOOLS`] first, then the test's own PATH, so no test opens a browser tab or writes
/// the clipboard on the machine that runs it. Each stand-in reads its stdin and adds a line
/// `<program> <arguments>` to [`desktop_log`], and writes the same line to the pipe of
/// [`next_desktop_call`] when a test waits on one.
pub fn test_path(home: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let bin = home.join("test-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = desktop_log(home);
    let fifo = desktop_fifo(home);
    for tool in DESKTOP_TOOLS {
        let path = bin.join(tool);
        if path.exists() {
            continue;
        }
        // written whole, then renamed: a run in another thread never sees half a script
        let tmp = bin.join(format!(".{tool}.tmp"));
        std::fs::write(
            &tmp,
            format!(
                "#!/bin/sh\ncat > /dev/null\nprintf '%s\\n' \"{tool} $*\" >> '{}'\n\
                 if [ -p '{1}' ]; then printf '%s\\n' \"{tool} $*\" > '{1}'; fi\n",
                log.display(),
                fifo.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
    }
    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default())
}

/// Where the stand-ins of [`test_path`] record their calls.
pub fn desktop_log(home: &Path) -> PathBuf {
    home.join("desktop.log")
}

fn desktop_fifo(home: &Path) -> PathBuf {
    home.join("desktop.fifo")
}

/// The next call of a stand-in of [`test_path`] (`<program> <arguments>`), as an explicit
/// signal: a named pipe the stand-in writes its line to, read by a thread of its own, so the
/// test blocks on `recv_timeout` instead of polling. Needed where sealctl starts the program
/// without waiting for it (the browser opener), so it may still run after sealctl exits. Call
/// it before the command; the pipe is removed once read, so later calls only go to the log.
pub fn next_desktop_call(home: &Path) -> std::sync::mpsc::Receiver<String> {
    let fifo = desktop_fifo(home);
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // blocks until a stand-in opens the pipe; its line ends when it closes it
        let mut line = String::new();
        let read = std::fs::File::open(&fifo).and_then(|mut f| f.read_to_string(&mut line));
        let _ = std::fs::remove_file(&fifo);
        if read.is_ok() {
            let _ = tx.send(line.trim_end().to_string());
        }
    });
    rx
}

impl Env {
    /// Against the live relay when `SEALCTL_TEST_RELAY` is set, else a fake one.
    pub fn new() -> Env {
        Self::with(Options::default(), true)
    }

    /// Always the fake relay (for tests that need its switches).
    pub fn fake(opts: Options) -> Env {
        Self::with(opts, false)
    }

    /// The live relay when set (its own settings apply), else a fake one with `opts`.
    pub fn with_options(opts: Options) -> Env {
        Self::with(opts, true)
    }

    /// The fake relay asking for `key` on every call (a staging relay with `STAGING_KEY`);
    /// `sealctl` and the phone both get it.
    pub fn fake_keyed(opts: Options, key: &str) -> Env {
        let f = FakeRelay::start(opts);
        f.require_relay_key(Some(key));
        Self::build(f.origin.clone(), Some(f), Some(key.to_string()))
    }

    fn with(opts: Options, allow_live: bool) -> Env {
        match live_relay().filter(|_| allow_live) {
            // a live staging relay may ask for its key: the test's own SEALCTL_RELAY_KEY
            Some(o) => {
                let key = std::env::var("SEALCTL_RELAY_KEY").ok().filter(|k| !k.is_empty());
                Self::build(o, None, key)
            }
            None => {
                let f = FakeRelay::start(opts);
                Self::build(f.origin.clone(), Some(f), None)
            }
        }
    }

    fn build(origin: String, fake: Option<FakeRelay>, relay_key: Option<String>) -> Env {
        let home = tempfile::Builder::new().prefix("sc").tempdir_in("/tmp").unwrap();
        let phone = Arc::new(Phone::new(&origin).with_relay_key(relay_key.clone()));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        Env {
            home,
            origin,
            fake,
            phone,
            rt,
            machine: None,
            owner: true,
            relay_key,
        }
    }

    /// A second machine (another HOME) on the same relay and phone.
    pub fn second(&self) -> Env {
        let home = tempfile::Builder::new().prefix("sc").tempdir_in("/tmp").unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        Env {
            home,
            origin: self.origin.clone(),
            fake: None,
            phone: self.phone.clone(),
            rt,
            machine: None,
            owner: false,
            relay_key: self.relay_key.clone(),
        }
    }

    /// The HOME folder.
    pub fn h(&self) -> &Path {
        self.home.path()
    }

    /// `sealctl` with this environment.
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sealctl"));
        let h = self.h();
        c.env_clear()
            .env("HOME", h)
            .env("PATH", test_path(h))
            .env("USER", "tester")
            .env("TMPDIR", std::env::temp_dir())
            .env("XDG_STATE_HOME", h.join("s"))
            .env("SEALCTL_RELAY", &self.origin)
            .env("SEALCTL_NO_SERVICE", "1")
            .env("SEALCTL_NO_NOTIFY", "1")
            .env("SEALCTL_AGENT", "0")
            .env("NO_COLOR", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(h);
        if let Ok(l) = std::env::var("SEALCTL_LOG") {
            c.env("SEALCTL_LOG", l);
        }
        if let Some(k) = &self.relay_key {
            c.env("SEALCTL_RELAY_KEY", k);
        }
        c
    }

    /// Runs `sealctl args` without a terminal; returns (code, stdout, stderr).
    pub fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.cmd().args(args).stdin(Stdio::null()).output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Runs with stdin data.
    pub fn run_in(&self, args: &[&str], input: &[u8]) -> (i32, String, String) {
        let mut c = self
            .cmd()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input).unwrap();
        let out = c.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Pairs: `sealctl pair` prints the link (no terminal), the phone scans it.
    pub fn pair(&mut self) -> Machine {
        let mut child = self
            .cmd()
            .args([
                "pair",
                "--name",
                if self.owner {
                    "tester@box.test"
                } else {
                    "second@box.test"
                },
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = child.stdout.take().unwrap();
        let mut link = String::new();
        let mut buf = [0u8; 1];
        while out.read(&mut buf).unwrap() == 1 {
            if buf[0] == b'\n' {
                break;
            }
            link.push(buf[0] as char);
        }
        assert!(link.starts_with("https://sealctl.com/p#"), "pairing link: {link}");
        let m = self.block(self.phone.pair(&link)).unwrap();
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        let st = child.wait().unwrap();
        let mut err = String::new();
        child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert!(st.success(), "pair failed: {err}");
        let name = if self.owner {
            "tester@box.test"
        } else {
            "second@box.test"
        };
        assert!(rest.contains(&format!("Paired: {name} #")), "{rest}");
        self.machine = Some(m.clone());
        m
    }

    /// Runs a future on the test runtime.
    pub fn block<F: std::future::Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }

    /// Answers the next request with a closure, on a thread, while `body` runs.
    pub fn with_phone<T>(
        &self,
        answer: sealctl_fakerelay::Answer,
        body: impl FnOnce() -> T,
    ) -> (T, Vec<String>) {
        let bg = sealctl_fakerelay::Background::start(self.phone.clone(), answer);
        let r = body();
        std::thread::sleep(Duration::from_millis(50));
        let log = bg.answered();
        drop(bg);
        (r, log)
    }

    /// Stops this HOME's daemon.
    pub fn stop_daemon(&self) {
        let _ = self
            .cmd()
            .args(["daemon", "--stop"])
            .stdin(Stdio::null())
            .output();
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop_daemon();
        if self.fake.is_none() && self.owner {
            // live relay: remove what this test made there
            let _ = self.rt.block_on(self.phone.delete());
        }
    }
}

/// A command on a pseudo-terminal: stdin and stderr are the terminal, stdout is a pipe.
pub struct Pty {
    pub child: Child,
    master: Arc<Mutex<std::fs::File>>,
    pub screen: Arc<Mutex<String>>,
    pub stdout: Arc<Mutex<String>>,
}

impl Pty {
    /// Starts `cmd` on a new pseudo-terminal.
    pub fn spawn(mut cmd: Command) -> Pty {
        let pty = nix::pty::openpty(None, None).unwrap();
        let slave: OwnedFd = pty.slave;
        let master = std::fs::File::from(pty.master);
        let s_in = slave.try_clone().unwrap();
        let s_err = slave.try_clone().unwrap();
        cmd.stdin(Stdio::from(s_in))
            .stderr(Stdio::from(s_err))
            .stdout(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        drop(slave);
        let screen = Arc::new(Mutex::new(String::new()));
        let stdout = Arc::new(Mutex::new(String::new()));
        let mut rd = master.try_clone().unwrap();
        let s2 = screen.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match rd.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => s2.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
        });
        let mut out = child.stdout.take().unwrap();
        let o2 = stdout.clone();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = out.read_to_string(&mut s);
            o2.lock().unwrap().push_str(&s);
        });
        let _ = master.as_raw_fd();
        Pty {
            child,
            master: Arc::new(Mutex::new(master)),
            screen,
            stdout,
        }
    }

    /// Waits until the terminal shows `text`; returns the screen.
    pub fn expect(&self, text: &str, timeout: Duration) -> String {
        let start = Instant::now();
        loop {
            let s = self.screen.lock().unwrap().clone();
            if s.contains(text) {
                return s;
            }
            if start.elapsed() > timeout {
                panic!("timed out waiting for {text:?}; screen:\n{s}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Types a line.
    pub fn line(&self, text: &str) {
        let mut m = self.master.lock().unwrap();
        // the program may have exited already; `wait` shows why
        let _ = m.write_all(text.as_bytes());
        let _ = m.write_all(b"\r");
        let _ = m.flush();
    }

    /// Waits for the exit code.
    pub fn wait(mut self, timeout: Duration) -> (i32, String, String) {
        let start = Instant::now();
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                std::thread::sleep(Duration::from_millis(200));
                let screen = self.screen.lock().unwrap().clone();
                let out = self.stdout.lock().unwrap().clone();
                return (st.code().unwrap_or(-1), out, screen);
            }
            if start.elapsed() > timeout {
                let _ = self.child.kill();
                panic!("timed out; screen:\n{}", self.screen.lock().unwrap());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The number shown after `pick ` on the terminal.
pub fn number_on(screen: &str) -> Option<u32> {
    let i = screen.rfind("pick ")?;
    screen[i + 5..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

/// Is a tool on PATH?
pub fn have(bin: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

/// A path for display in assertions.
pub fn p(p: &Path) -> PathBuf {
    p.to_path_buf()
}

#[derive(Clone, Copy)]
pub enum Pick {
    /// The number shown.
    Right,
    /// Another offered number.
    Wrong,
}

/// A phone that answers everything: `unseal` with the number read from the terminal (or a
/// wrong one) and `delay`; reports acknowledged; anything else approved for the session.
pub struct PhoneThread {
    stop: Arc<AtomicBool>,
    h: Option<std::thread::JoinHandle<()>>,
    kinds: Arc<Mutex<Vec<String>>>,
    /// A report request arrived.
    pub report_seen: Arc<AtomicBool>,
    /// Reports are answered only once this is set.
    pub report_release: Arc<AtomicBool>,
    /// `unseal` requests that asked for the number match.
    pub numbers: Arc<AtomicUsize>,
}

impl PhoneThread {
    pub fn start(
        phone: Arc<Phone>,
        screen: Arc<Mutex<String>>,
        pick: Pick,
        delay: Option<u64>,
    ) -> PhoneThread {
        Self::start_gated(phone, screen, pick, delay, true)
    }

    /// As `start`; with `release_reports` false, a report is held until `report_release`.
    pub fn start_gated(
        phone: Arc<Phone>,
        screen: Arc<Mutex<String>>,
        pick: Pick,
        delay: Option<u64>,
        release_reports: bool,
    ) -> PhoneThread {
        let stop = Arc::new(AtomicBool::new(false));
        let kinds = Arc::new(Mutex::new(Vec::new()));
        let report_seen = Arc::new(AtomicBool::new(false));
        let report_release = Arc::new(AtomicBool::new(release_reports));
        let (s2, k2) = (stop.clone(), kinds.clone());
        let (seen2, rel2) = (report_seen.clone(), report_release.clone());
        let numbers = Arc::new(AtomicUsize::new(0));
        let n2 = numbers.clone();
        let h = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut seen = Vec::new();
                while !s2.load(Ordering::SeqCst) {
                    let Ok(r) = phone.next(&mut seen, Duration::from_millis(300)).await else {
                        continue;
                    };
                    let req = phone.open(&r).unwrap();
                    k2.lock().unwrap().push(format!("{:?}", req.kind()));
                    match req.kind() {
                        RequestKind::Unseal => {
                            let p = if req.has_match() {
                                n2.fetch_add(1, Ordering::SeqCst);
                                let shown = loop {
                                    if let Some(n) = number_on(&screen.lock().unwrap()) {
                                        break n;
                                    }
                                    if s2.load(Ordering::SeqCst) {
                                        return; // the test ended without a number on screen
                                    }
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                };
                                let choices = req.match_choices();
                                assert!(choices.contains(&shown), "the shown number is offered");
                                Some(match pick {
                                    Pick::Right => shown,
                                    Pick::Wrong => *choices.iter().find(|c| **c != shown).unwrap(),
                                })
                            } else {
                                None
                            };
                            phone.answer_unseal(&r, &req, p, delay).await.unwrap();
                        }
                        RequestKind::Report => {
                            seen2.store(true, Ordering::SeqCst);
                            while !rel2.load(Ordering::SeqCst) {
                                if s2.load(Ordering::SeqCst) {
                                    return; // the test ended without releasing the report
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            phone.answer_report(&r, &req).await.unwrap()
                        }
                        _ => {
                            phone.auto(&r, &Answer::Session).await.unwrap();
                        }
                    }
                }
            });
        });
        PhoneThread {
            stop,
            h: Some(h),
            kinds,
            report_seen,
            report_release,
            numbers,
        }
    }

    pub fn kinds(&self) -> Vec<String> {
        self.kinds.lock().unwrap().clone()
    }
}

impl Drop for PhoneThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
    }
}
