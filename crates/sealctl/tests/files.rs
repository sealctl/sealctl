//! Secret files (SPEC 28.2): `sealctl file import | serve | ls | stop | renew` and the daemon
//! serving a pipe to the readers on its list, against the fake relay and a scripted phone, in
//! temporary HOMEs.
//!
//! Readers run away from this test's process tree (their parent exits at once), so that an AI
//! agent running the tests is not among their parents; the agent tests put one there on purpose.

mod common;

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{canary, Env};
use sealctl_fakerelay::{Answer, Options};
use serde_json::Value;

/// Polls `f` every 50 ms for up to `secs` seconds.
fn until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..secs * 20 {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A reader started away from the test's process tree; its output goes to files.
struct Reader {
    out: PathBuf,
    err: PathBuf,
    done: PathBuf,
    started: PathBuf,
}

impl Reader {
    /// Its exit code, stdout and stderr, once it ended (within `secs`).
    fn wait(&self, secs: u64) -> (i32, String, String) {
        // on failure, the logs of the daemons this test started
        assert!(
            until(secs, || self.done.exists()),
            "{} did not end within {secs} s; {}",
            self.done.display(),
            std::fs::read_dir(self.done.parent().unwrap().parent().unwrap())
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".log"))
                .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
                .collect::<String>()
        );
        let code = std::fs::read_to_string(&self.done)
            .unwrap()
            .trim()
            .parse()
            .unwrap_or(-1);
        (
            code,
            std::fs::read_to_string(&self.out).unwrap_or_default(),
            std::fs::read_to_string(&self.err).unwrap_or_default(),
        )
    }

    fn ended(&self) -> bool {
        self.done.exists()
    }
}

/// Starts `script` (bash, with the served path in `$F`) detached: an outer shell starts it in
/// the background and exits, so its parents are that orphaned shell and init. With `agent`, it
/// runs under a process named `claude` with `CLAUDECODE=1`, as Claude Code runs commands.
fn read_with(env: &Env, file: &Path, script: &str, agent: bool) -> Reader {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let dir = env.h().join("readers");
    std::fs::create_dir_all(&dir).unwrap();
    let r = Reader {
        out: dir.join(format!("{n}.out")),
        err: dir.join(format!("{n}.err")),
        done: dir.join(format!("{n}.done")),
        started: dir.join(format!("{n}.started")),
    };
    let script = if agent {
        format!("exec -a claude bash -c '{script}; true'")
    } else {
        script.to_string()
    };
    let mut c = Command::new("bash");
    c.env_clear()
        .env("HOME", env.h())
        .env("PATH", common::test_path(env.h()))
        .env("F", file)
        .current_dir(env.h())
        .arg("-c")
        .arg(
            r#"{ : > "$4"; bash -c "$0" > "$1" 2> "$2" < /dev/null; echo $? > "$3.tmp"; mv "$3.tmp" "$3"; } > /dev/null 2>&1 < /dev/null &"#,
        )
        .arg(&script)
        .arg(&r.out)
        .arg(&r.err)
        .arg(&r.done)
        .arg(&r.started)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if agent {
        c.env("CLAUDECODE", "1");
    }
    assert!(c.status().unwrap().success());
    r
}

/// `fakereader`, the reader on the list: a bash script that reads each file named in its
/// arguments itself (no child process opens it) and prints it. bash runs it, so it is judged as
/// an interpreter with its script (SPEC 28.2, 10.6).
fn fake_reader(env: &Env) {
    let bin = env.h().join("test-bin");
    common::test_path(env.h());
    let p = bin.join("fakereader");
    std::fs::write(
        &p,
        // with FR_MARK it writes its pid there just before it opens the first file, so a test
        // knows it reached `open`
        "#!/bin/bash\nfor f in \"$@\"; do [ -n \"$FR_MARK\" ] && { echo $$ > \"$FR_MARK.tmp\"; mv \"$FR_MARK.tmp\" \"$FR_MARK\"; FR_MARK=; }; IFS= read -r -d '' v < \"$f\"; printf '%s' \"$v\"; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn read(env: &Env, file: &Path) -> Reader {
    read_with(env, file, r#"fakereader "$F""#, false)
}

/// Every use asks: `own` requests answered "Allow once" (not "Allow for this session", which
/// keeps the key until the lock, SPEC 6.4), the rest with a session.
fn own_once() -> Answer {
    Answer::ForOwn(Box::new(Answer::Once), Box::new(Answer::Session))
}

/// A paired machine, Open, with a credential file at `~/.config/tool/token` (0600 in a 0700
/// folder) holding a random value.
fn machine() -> (Env, PathBuf, String) {
    let mut env = Env::fake(Options::default());
    env.pair();
    fake_reader(&env);
    let dir = env.h().join(".config/tool");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("token");
    let value = canary();
    std::fs::write(&path, &value).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (env, path, value)
}

/// Imports `path` with `args`, approving on the phone.
fn import(env: &Env, path: &Path, args: &[&str]) {
    let p = path.to_str().unwrap();
    let mut a = vec!["file", "import", p];
    a.extend_from_slice(args);
    // `own` once: importing an every-use secret reads it back, and a session answer would keep
    // its key for the rest of the test's session (SPEC 6.4)
    let ((code, _, err), _) = env.with_phone(own_once(), || env.run(&a));
    assert_eq!(code, 0, "{err}");
}

fn ls(env: &Env) -> Vec<Value> {
    let (code, out, err) = env.run(&["file", "ls", "--json"]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    v["files"].as_array().unwrap().clone()
}

fn is_pipe(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_fifo())
}

fn lock(env: &Env) {
    let (code, _, err) = env.run(&["lock"]);
    assert_eq!(code, 0, "{err}");
}

/// The last refusal `file ls` shows for the first path.
fn refused(env: &Env) -> (String, String) {
    let f = &ls(env)[0];
    (
        f["lastRefused"]["by"].as_str().unwrap_or("").to_string(),
        f["lastRefused"]["reason"].as_str().unwrap_or("").to_string(),
    )
}

/// Stops this HOME's daemon and waits until its process has ended (it holds `daemon.lock`
/// until then), so no part of it holds a pipe any more.
fn stop_daemon(env: &Env) {
    use nix::fcntl::{Flock, FlockArg};
    env.stop_daemon();
    let lock = env.h().join("s/sealctl/daemon.lock");
    assert!(
        until(30, || {
            let f = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
            Flock::lock(f, FlockArg::LockExclusiveNonblock).is_ok()
        }),
        "the daemon ended"
    );
}

/// Starts this HOME's daemon (it serves files.toml at once), as launchd or systemd would.
fn start_daemon(env: &Env) {
    let child = env
        .cmd()
        .args(["daemon", "--spawned"])
        .env("SEALCTL_LOG", "debug")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(env.h().join("daemon-test.log")).unwrap())
        .spawn()
        .unwrap();
    assert!(
        until(20, || env.h().join("s/sealctl/daemon.sock").exists()),
        "the daemon started"
    );
    reap(child);
}

/// Waits for `child` on a thread of its own, so it leaves no zombie behind.
fn reap(mut child: std::process::Child) {
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

#[test]
fn an_allowed_reader_gets_the_value_and_cat_gets_nothing() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    assert!(is_pipe(&path), "the file is a pipe now");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let toml = env.h().join(".config/sealctl/files.toml");
    assert_eq!(
        std::fs::metadata(&toml).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let f = &ls(&env)[0];
    assert_eq!(f["secret"], "file/config-tool-token");
    assert_eq!(f["state"], "serving");
    assert_eq!(f["approval"], "session");

    // the session is Open: the reader on the list gets the value with no request
    let ((code, out, err), asked) = env.with_phone(Answer::Deny, || read(&env, &path).wait(20));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, value);
    assert!(asked.is_empty(), "{asked:?}");
    let f = &ls(&env)[0];
    assert_eq!(f["lastBy"], "fakereader");
    assert!(f["lastRead"].is_string());

    // cat is not on the list: end of file
    let ((code, out, _), asked) = env.with_phone(Answer::Deny, || {
        read_with(&env, &path, r#"cat "$F""#, false).wait(20)
    });
    assert_eq!(code, 0);
    assert_eq!(out, "", "cat read nothing");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(
        refused(&env),
        ("cat".to_string(), "not a reader of this file".to_string())
    );
    // the path is served on: the reader gets it again
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, value);
}

#[test]
fn an_agent_gets_nothing_unless_its_program_is_on_the_list() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader", "--any-reader"]);
    lock(&env);
    // any reader, but cat under an agent: end of file, and the phone is not asked
    let ((code, out, _), asked) = env.with_phone(Answer::Session, || {
        read_with(&env, &path, r#"cat "$F""#, true).wait(20)
    });
    assert_eq!(code, 0);
    assert_eq!(out, "");
    assert!(asked.is_empty(), "{asked:?}");
    let (by, why) = refused(&env);
    assert_eq!(by, "cat");
    assert!(
        why.ends_with("runs it, and it is not a reader of this file"),
        "{why}"
    );
    // the same cat outside an agent: any reader may, once approved
    let ((_, out, _), asked) = env.with_phone(Answer::Session, || {
        read_with(&env, &path, r#"cat "$F""#, false).wait(20)
    });
    assert_eq!(out, value);
    assert_eq!(asked, vec!["Open"]);
    // the listed reader under an agent: an agent use (SPEC 9), asked once in the session
    let ((_, out, _), asked) = env.with_phone(Answer::Session, || {
        read_with(&env, &path, r#"fakereader "$F""#, true).wait(20)
    });
    assert_eq!(out, value);
    assert_eq!(asked, vec!["Agent"]);
    let ((_, out, _), asked) = env.with_phone(Answer::Session, || {
        read_with(&env, &path, r#"fakereader "$F""#, true).wait(20)
    });
    assert_eq!(out, value);
    assert!(asked.is_empty(), "{asked:?}");
}

#[test]
fn the_agent_hooks_commands_are_refused_inside_an_agent() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    let p = path.to_str().unwrap();
    let agent = |args: &[&str]| {
        let o = env
            .cmd()
            .env("SEALCTL_AGENT", "")
            .env("CLAUDECODE", "1")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    for args in [
        vec!["file", "stop", p],
        vec!["file", "stop", p, "--keep-secret"],
        vec!["file", "renew", p, "--", "true"],
        vec![
            "file",
            "serve",
            p,
            "--secret",
            "file/config-tool-token",
            "--any-reader",
        ],
        vec!["file", "import", p, "--any-reader"],
        // serve points readers at a stored secret: never from an agent, listed readers or not
        vec![
            "file",
            "serve",
            p,
            "--secret",
            "file/config-tool-token",
            "--reader",
            "fakereader",
        ],
    ] {
        let (code, err) = agent(&args);
        assert_eq!(code, 8, "{args:?}: {err}");
        assert!(err.contains("Not inside an AI agent"), "{err}");
    }
    // listing is fine
    let (code, err) = agent(&["file", "ls"]);
    assert_eq!(code, 0, "{err}");
    assert!(is_pipe(&path), "still served");
    // import from an agent seals only its own file's bytes: naming a stored secret is refused,
    // even the one this path served before (a tool's plain file in place of the pipe)
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "agent-chosen-bytes").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (code, err) = agent(&[
        "file",
        "import",
        p,
        "--secret",
        "file/config-tool-token",
        "--reader",
        "fakereader",
    ]);
    assert_eq!(code, 8, "{err}");
    assert!(err.contains("Not inside an AI agent"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "agent-chosen-bytes");
}

#[test]
fn two_readers_at_once_get_nothing_and_a_waiting_reader_is_served_after_a_restart() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    // the daemon stops (it locks): readers wait in `open`
    stop_daemon(&env);
    let marks: Vec<PathBuf> = (1..=2).map(|i| env.h().join(format!("at-open{i}"))).collect();
    let one = read_with(
        &env,
        &path,
        &format!(r#"FR_MARK="{}" fakereader "$F""#, marks[0].display()),
        false,
    );
    let two = read_with(
        &env,
        &path,
        &format!(r#"FR_MARK="{}" fakereader "$F""#, marks[1].display()),
        false,
    );
    // each reader wrote its mark as the step before its `open`; on Linux the kernel also shows
    // it waiting there for a writer
    assert!(until(10, || marks.iter().all(|m| m.exists())));
    #[cfg(target_os = "linux")]
    for m in &marks {
        let pid = std::fs::read_to_string(m).unwrap().trim().to_string();
        assert!(
            until(10, || std::fs::read_to_string(format!("/proc/{pid}/wchan"))
                .is_ok_and(|w| w.contains("partner") || w.contains("fifo"))),
            "reader {pid} waits in open"
        );
    }
    let ((), asked) = env.with_phone(Answer::Session, || {
        start_daemon(&env);
        let (c1, o1, _) = one.wait(20);
        let (c2, o2, _) = two.wait(20);
        assert_eq!((c1, c2), (0, 0));
        assert_eq!((o1.as_str(), o2.as_str()), ("", ""), "neither got the value");
    });
    assert!(asked.is_empty(), "nothing reached the phone: {asked:?}");
    assert_eq!(refused(&env).1, "more than one program opened it");

    // a reader waiting while the daemon is down is served once it is back (Locked: it asks)
    stop_daemon(&env);
    let waiting = read(&env, &path);
    assert!(until(10, || waiting.started.exists()));
    let (code, out, _) = env.run(&["status"]);
    assert_eq!(code, 0);
    assert!(
        out.contains(&format!(
            "{}: not served (daemon not running)",
            "~/.config/tool/token"
        )),
        "{out}"
    );
    assert!(!waiting.ended(), "it waits");
    let (r, asked) = env.with_phone(Answer::Session, || {
        start_daemon(&env);
        waiting.wait(20)
    });
    assert_eq!(r.1, value);
    assert_eq!(asked, vec!["Open"]);
}

#[test]
fn every_use_asks_on_every_read() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader", "--every-use"]);
    assert_eq!(ls(&env)[0]["approval"], "every use");
    // in an Open session, each read asks: twice in one process, then again in another
    let p = path.to_str().unwrap();
    let ((_, out, _), asked) = env.with_phone(own_once(), || {
        read_with(&env, &path, &format!(r#"fakereader "$F" "{p}""#), false).wait(30)
    });
    assert_eq!(out, format!("{value}{value}"));
    assert_eq!(asked, vec!["Own", "Own"]);
    let ((_, out, _), asked) = env.with_phone(own_once(), || read(&env, &path).wait(20));
    assert_eq!(out, value);
    assert_eq!(asked, vec!["Own"]);
}

#[test]
fn a_second_read_within_ten_seconds_asks_nothing_more() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    // approved once: the session stays Locked, and the same process reading the file again
    // at once is served without a second request
    let p = path.to_str().unwrap();
    let ((_, out, _), asked) = env.with_phone(Answer::Once, || {
        read_with(&env, &path, &format!(r#"fakereader "$F" "{p}""#), false).wait(30)
    });
    assert_eq!(out, format!("{value}{value}"));
    assert_eq!(asked, vec!["Open"]);
    // another process asks again
    let ((_, out, _), asked) = env.with_phone(Answer::Once, || read(&env, &path).wait(20));
    assert_eq!(out, value);
    assert_eq!(asked, vec!["Open"]);
}

/// The window counts from the approved read, not from the last read: a program reading the path
/// at 0, 6 and 12 seconds (the wall clock moved on by the test hook) asks again at 12.
#[cfg(feature = "test-hooks")]
#[test]
fn the_ten_seconds_count_from_the_approved_read() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let gates: Vec<PathBuf> = (1..=2).map(|i| env.h().join(format!("gate{i}"))).collect();
    for g in &gates {
        assert!(Command::new("mkfifo").arg(g).status().unwrap().success());
    }
    let ahead = env.h().join("s/sealctl/test-clock-ahead-ms");
    let (p, g1, g2) = (
        path.to_str().unwrap(),
        gates[0].to_str().unwrap(),
        gates[1].to_str().unwrap(),
    );
    let ((_, out, _), asked) = env.with_phone(Answer::Once, || {
        let r = read_with(
            &env,
            &path,
            &format!(r#"fakereader "{p}" "{g1}" "{p}" "{g2}" "{p}""#),
            false,
        );
        for (n, (gate, ms)) in gates.iter().zip([6_000, 12_000]).enumerate() {
            assert!(
                until(30, || std::fs::read_to_string(&r.out)
                    .unwrap_or_default()
                    .matches(value.as_str())
                    .count()
                    > n),
                "read {} served",
                n + 1
            );
            std::fs::write(&ahead, ms.to_string()).unwrap();
            std::fs::write(gate, "").unwrap();
        }
        r.wait(30)
    });
    let _ = std::fs::remove_file(&ahead);
    assert_eq!(out, format!("{value}{value}{value}"));
    assert_eq!(asked, vec!["Open", "Open"]);
}

#[test]
fn a_decline_quiets_that_program_for_a_minute() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let ((_, out, _), asked) = env.with_phone(Answer::Deny, || read(&env, &path).wait(20));
    assert_eq!(out, "");
    assert_eq!(asked, vec!["Open"]);
    assert_eq!(refused(&env).1, "declined on your phone");
    // the same executable within the minute: end of file, no request
    let ((_, out, _), asked) = env.with_phone(Answer::Session, || read(&env, &path).wait(20));
    assert_eq!(out, "");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(refused(&env).1, "declined on your phone less than a minute ago");
}

#[test]
fn at_most_six_requests_per_path_in_ten_minutes() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    // each approved once: the session stays Locked, so every read asks
    for _ in 0..6 {
        let ((_, out, _), asked) = env.with_phone(Answer::Once, || read(&env, &path).wait(20));
        assert_eq!(out, value);
        assert_eq!(asked, vec!["Open"]);
    }
    let ((_, out, _), asked) = env.with_phone(Answer::Once, || read(&env, &path).wait(20));
    assert_eq!(out, "");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(refused(&env).1, "6 requests in 10 minutes; try again later");
    // an Open session needs no request, and is not limited
    let ((code, _, err), _) = env.with_phone(Answer::Session, || env.run(&["open"]));
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, value);
}

/// The last new value sealed at the first path, as `file ls` shows it: `(at, by)`.
fn sealed(env: &Env) -> Option<(String, String)> {
    let f = &ls(env)[0];
    let s = f["lastSealed"].as_object()?;
    Some((
        s["at"].as_str().unwrap_or("").to_string(),
        s["by"].as_str().unwrap_or("").to_string(),
    ))
}

/// A tool that writes the served path (opens it and writes, as `printf > file` does): it waits in
/// `open` until the daemon lets it in, what it writes is sealed in place of the secret once the
/// phone approves it as a use (Locked: the session opens), and the next reader gets it.
#[test]
fn a_tool_writing_the_pipe_has_its_new_value_sealed() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let new = canary();
    let ((code, _, err), asked) = env.with_phone(Answer::Session, || {
        let w = read_with(&env, &path, &format!(r#"printf %s {new} > "$F""#), false);
        let r = w.wait(30);
        assert!(until(20, || sealed(&env).is_some()), "{:?}", ls(&env));
        r
    });
    assert_eq!(code, 0, "the tool's write went through: {err}");
    assert_eq!(asked, vec!["Open"]);
    assert!(is_pipe(&path), "still sealctl's pipe");
    assert_eq!(ls(&env)[0]["state"], "serving");
    // the session is Open now: the reader gets the new value with no request
    let ((_, out, _), asked) = env.with_phone(Answer::Deny, || read(&env, &path).wait(20));
    assert_eq!(out, new);
    assert_ne!(out, value);
    assert!(asked.is_empty(), "{asked:?}");
    // Open, a person's program, a secret approved per session: sealed with no request, as
    // `secret set --force` would
    let newer = canary();
    let ((code, _, _), asked) = env.with_phone(Answer::Deny, || {
        let before = sealed(&env);
        let r = read_with(&env, &path, &format!(r#"printf %s {newer} > "$F""#), false).wait(30);
        assert!(until(20, || sealed(&env) != before), "{:?}", ls(&env));
        r
    });
    assert_eq!(code, 0);
    assert!(asked.is_empty(), "{asked:?}");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, newer);
}

/// A program that opens the pipe to write while a probe holds it open to read gets in without
/// waiting, and writes before the probe would wait for it: what it writes is taken in, not lost
/// when the probe closes. The test hook stops a probe at its end of file, pipe still open, while
/// the program writes.
#[cfg(feature = "test-hooks")]
#[test]
fn a_writer_let_in_by_a_probe_is_not_lost() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    let state = env.h().join("s/sealctl");
    let pause = state.join("test-probe-pause");
    let paused = state.join("test-probe-paused");
    std::fs::write(&pause, b"").unwrap();
    // a probe (one every 2 seconds) stops at its end of file with the pipe open to read
    assert!(until(30, || paused.exists()), "a probe paused");
    let new = canary();
    let before = sealed(&env);
    let ((code, _, err), _) = env.with_phone(Answer::Session, || {
        // the pipe has a reader: this program does not wait in open, it writes and ends
        let r = read_with(&env, &path, &format!(r#"printf %s {new} > "$F""#), false).wait(30);
        std::fs::remove_file(&pause).unwrap();
        assert!(until(30, || sealed(&env) != before), "{:?}", ls(&env));
        r
    });
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = env.with_phone(Answer::Session, || read(&env, &path).wait(20)).0;
    assert_eq!(out, new);
}

/// A plain file put in the pipe's place, by a rename over it or by a delete and a create: it is
/// sealed once approved, removed, and the pipe is put back.
#[test]
fn a_file_put_in_the_pipes_place_is_sealed_and_the_pipe_put_back() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let tmp = env.h().join(".config/tool/token.tmp");
    for (n, script) in [
        // written beside it and renamed over it
        format!(
            r#"printf %s NEW > "{t}" && chmod 600 "{t}" && mv "{t}" "$F""#,
            t = tmp.display()
        ),
        // removed, then created again
        r#"rm -f "$F" && printf %s NEW > "$F""#.to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        let new = canary();
        let script = script.replace("NEW", &new);
        let (code, _, err) = read_with(&env, &path, &script, false).wait(30);
        assert_eq!(code, 0, "case {n}: {err}");
        // The request to seal it, waited for and answered here. (`lastSealed` cannot tell the two
        // cases apart: its time is whole seconds and both are "a program".)
        let mut seen = Vec::new();
        let r = env
            .block(env.phone.next(&mut seen, Duration::from_secs(30)))
            .unwrap_or_else(|e| panic!("case {n}: a request on the phone: {e:#}; {:?}", ls(&env)));
        let asked = env.block(env.phone.auto(&r, &Answer::Once)).unwrap();
        assert_eq!(format!("{asked:?}"), "Open", "case {n}");
        assert!(until(30, || is_pipe(&path)), "case {n}: {:?}", ls(&env));
        assert!(!tmp.exists());
        // the path's one thread seals the new value before it serves the next reader
        let (_, out, _) = env.with_phone(Answer::Once, || read(&env, &path).wait(20)).0;
        assert_eq!(out, new, "case {n}: {:?}", ls(&env));
        assert!(sealed(&env).is_some());
    }
}

/// A secret with its own approval (every use): the new value is sealed with that secret's own key
/// after one `own` request, and each read asks as before.
#[test]
fn an_every_use_secret_takes_its_new_value_with_its_own_key() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader", "--every-use"]);
    let new = canary();
    let ((code, _, _), asked) = env.with_phone(own_once(), || {
        let r = read_with(&env, &path, &format!(r#"printf %s {new} > "$F""#), false).wait(30);
        assert!(until(20, || sealed(&env).is_some()), "{:?}", ls(&env));
        r
    });
    assert_eq!(code, 0);
    assert_eq!(asked, vec!["Own"]);
    let (_, out, _) = env.run(&["secret", "ls"]);
    assert!(out.contains("file/config-tool-token  own approval"), "{out}");
    let ((_, out, _), asked) = env.with_phone(own_once(), || read(&env, &path).wait(20));
    assert_eq!(out, new);
    assert_ne!(out, value);
    assert_eq!(asked, vec!["Own"]);
}

/// Declined on the phone: the new value is dropped and the old one is served on.
#[test]
fn a_declined_new_value_keeps_the_old_one() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let w = read_with(&env, &path, r#"printf %s junk > "$F""#, false);
    // the request comes after the writer has ended (later on a busy machine): waited for, not
    // timed
    let mut seen = Vec::new();
    let r = env
        .block(env.phone.next(&mut seen, Duration::from_secs(20)))
        .unwrap_or_else(|e| panic!("a request on the phone: {e:#}; {:?}", ls(&env)));
    let asked = env.block(env.phone.auto(&r, &Answer::Deny)).unwrap();
    assert_eq!(format!("{asked:?}"), "Open");
    assert_eq!(w.wait(30).0, 0);
    // the path's one thread takes the decline in before it serves the next reader
    assert!(sealed(&env).is_none());
    assert!(is_pipe(&path));
    let ((_, out, _), _) = env.with_phone(Answer::Session, || read(&env, &path).wait(20));
    assert_eq!(out, value);
}

/// Past the request limit (6 in 10 minutes) a tool's new value is not dropped: it is written back
/// in place of the pipe as a plain 0600 file and the path is not served any more.
#[test]
fn a_new_value_past_the_request_limit_is_written_back() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    for _ in 0..6 {
        let ((_, out, _), _) = env.with_phone(Answer::Once, || read(&env, &path).wait(20));
        assert_eq!(out, value);
    }
    let new = canary();
    let ((code, _, err), asked) = env.with_phone(Answer::Session, || {
        read_with(&env, &path, &format!(r#"printf %s {new} > "$F""#), false).wait(30)
    });
    assert_eq!(code, 0, "the tool's write went through: {err}");
    assert!(asked.is_empty(), "{asked:?}");
    assert!(
        until(20, || std::fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_file())),
        "{:?}",
        ls(&env)
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), new);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(ls(&env)[0]["state"], "replaced");
}

/// Nobody answers: the new value goes back in place of the pipe as a plain 0600 file, and the path
/// is not served any more (the request's 5 minutes passed by the test clock).
#[cfg(feature = "test-hooks")]
#[test]
fn an_unanswered_new_value_is_written_back_and_not_served() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let new = canary();
    let w = read_with(&env, &path, &format!(r#"printf %s {new} > "$F""#), false);
    let mut seen = Vec::new();
    let req = env
        .block(env.phone.next(&mut seen, Duration::from_secs(20)))
        .expect("a request on the phone");
    let ahead = env.h().join("s/sealctl/test-clock-ahead-ms");
    std::fs::write(&ahead, (6 * 60_000).to_string()).unwrap();
    let plain = || {
        std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            && std::fs::read_to_string(&path).unwrap_or_default() == new
    };
    let ok = until(30, plain);
    std::fs::remove_file(&ahead).unwrap();
    let _ = req;
    assert!(ok, "the new value is a plain file again: {:?}", ls(&env));
    assert_eq!(w.wait(20).0, 0);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(ls(&env)[0]["state"], "replaced");
    // it stays a plain file: nothing takes it in again until the user imports it
    std::thread::sleep(Duration::from_secs(3));
    assert!(plain());
}

/// An agent's program writing the path: the request is an agent's use, and its card names the
/// writer (which still holds the pipe as the daemon looks).
#[test]
fn an_agent_writer_is_named_on_the_card() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    let new = canary();
    let w = read_with(
        &env,
        &path,
        &format!(r#"exec 3> "$F"; sleep 1; printf %s {new} >&3; exec 3>&-"#),
        true,
    );
    let mut seen = Vec::new();
    // without one, `file ls` shows whether the value was sealed, and as whose (an Open session
    // asks nothing for a writer not seen as an agent's)
    let r = env
        .block(env.phone.next(&mut seen, Duration::from_secs(20)))
        .unwrap_or_else(|e| panic!("a request on the phone: {e:#}; {:?}", ls(&env)));
    let req = env.phone.open(&r).unwrap();
    let ctx = req.ctx().expect("the request's context");
    assert_eq!(ctx.agent.as_deref(), Some("Claude Code"), "{ctx:?}");
    assert_eq!(ctx.command, "bash · writes ~/.config/tool/token", "{ctx:?}");
    assert_eq!(ctx.names, vec!["file/config-tool-token".to_string()]);
    env.block(env.phone.auto(&r, &Answer::Session)).unwrap();
    assert_eq!(w.wait(30).0, 0);
    assert!(until(20, || sealed(&env).is_some()), "{:?}", ls(&env));
    assert_eq!(sealed(&env).unwrap().1, "bash");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, new);
}

/// An agent's writer that the probe let in but whose descriptor shows late (a busy machine, where
/// it is not back from `open` yet as the daemon first looks; test hook: the daemon's looks in the
/// first 500 ms find no writer): it is looked for again while it holds the pipe, and its card
/// still names it, instead of its value being sealed as a person's program's without a request.
#[cfg(feature = "test-hooks")]
#[test]
fn an_agent_writer_seen_late_is_still_named_on_the_card() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    std::fs::write(env.h().join("s/sealctl/test-writer-late"), b"").unwrap();
    let new = canary();
    let w = read_with(
        &env,
        &path,
        &format!(r#"exec 3> "$F"; sleep 1; printf %s {new} >&3; exec 3>&-"#),
        true,
    );
    let mut seen = Vec::new();
    let r = env
        .block(env.phone.next(&mut seen, Duration::from_secs(20)))
        .unwrap_or_else(|e| panic!("a request on the phone: {e:#}; {:?}", ls(&env)));
    let req = env.phone.open(&r).unwrap();
    let ctx = req.ctx().expect("the request's context");
    assert_eq!(ctx.agent.as_deref(), Some("Claude Code"), "{ctx:?}");
    assert_eq!(ctx.command, "bash · writes ~/.config/tool/token", "{ctx:?}");
    env.block(env.phone.auto(&r, &Answer::Session)).unwrap();
    assert_eq!(w.wait(30).0, 0);
    assert!(until(20, || sealed(&env).is_some()), "{:?}", ls(&env));
    assert_eq!(sealed(&env).unwrap().1, "bash");
}

/// A reader that opens the path while a program writes it shares the pipe with that writer: the
/// daemon gives it nothing (it reads what the writer writes), and seals nothing.
#[test]
fn a_reader_racing_a_writer_gets_nothing_of_the_secret() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    // both open at once: the writer in the background, held open a while
    let ((code, out, _), asked) = env.with_phone(Answer::Session, || {
        read_with(
            &env,
            &path,
            r#"{ sleep 0.5; printf %s junk; sleep 1; } > "$F" & fakereader "$F"; wait"#,
            false,
        )
        .wait(30)
    });
    assert_eq!(code, 0);
    assert_eq!(out, "junk");
    assert_ne!(out, value);
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(refused(&env).1, "another program writes it at the same time");
    assert!(sealed(&env).is_none());
    // served on
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, value);
}

/// An empty file put in the pipe's place is not taken in: the path is no longer served, the file
/// is left alone, and `file import` serves a new one again.
#[test]
fn an_empty_file_in_the_pipes_place_is_left_alone() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(until(20, || ls(&env)[0]["state"] == "replaced"), "{:?}", ls(&env));
    let (_, out, _) = env.run(&["status"]);
    assert!(
        out.contains("~/.config/tool/token: not served (replaced by a plain file)"),
        "{out}"
    );
    assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "the file is left alone"
    );
    // importing a new one serves it
    let new = canary();
    std::fs::write(&path, &new).unwrap();
    import(&env, &path, &["--reader", "fakereader"]);
    assert_eq!(ls(&env)[0]["state"], "serving");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, new);
}

#[test]
fn renew_seals_what_the_tool_writes() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    let p = path.to_str().unwrap();
    // a stand-in login that writes a new credential file
    let new = canary();
    let script = format!("printf %s {new} > \"$1\"");
    let (code, _, err) = env.run(&["file", "renew", p, "--", "sh", "-c", &script, "login", p]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("Sealed the new"), "{err}");
    assert!(is_pipe(&path));
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, new);
    // a command that writes nothing: the secret is served as it was, with its exit code
    let (code, _, err) = env.run(&["file", "renew", p, "--", "sh", "-c", "exit 3"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("wrote no new"), "{err}");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, new);
    assert_ne!(out, value);
}

/// Two paths whose default names are the same (`~/.config/a/b` and `~/.config/a-b`): the
/// second import is refused, so it never replaces the first path's credential.
#[test]
fn a_default_name_another_path_uses_is_refused() {
    let (env, _, _) = machine();
    let base = env.h().join(".config/a");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let first = base.join("b");
    let second = env.h().join(".config/a-b");
    for (f, v) in [(&first, "first-value-1234"), (&second, "second-value-5678")] {
        std::fs::write(f, v).unwrap();
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    import(&env, &first, &["--reader", "fakereader"]);
    let ((code, _, err), _) = env.with_phone(Answer::Session, || {
        env.run(&[
            "file",
            "import",
            second.to_str().unwrap(),
            "--reader",
            "fakereader",
        ])
    });
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("~/.config/a/b already"), "{err}");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "second-value-5678");
    let (_, out, _) = read(&env, &first).wait(20);
    assert_eq!(out, "first-value-1234");
}

/// `sealctl file stop` started in the background (its request waits on the phone).
fn stop_in_background(env: &Env, path: &Path) -> std::process::Child {
    let child = env
        .cmd()
        .args(["file", "stop", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // the request waits on the phone
    assert!(
        until(30, || env.run(&["status"]).1.contains("Waiting")),
        "{}",
        env.run(&["status"]).1
    );
    child
}

/// Waits `secs` at most for `child`, reading its stderr meanwhile; killed and failed with what
/// the path is and what `file ls` says when it takes longer.
fn finish(env: &Env, path: &Path, mut child: std::process::Child, secs: u64) -> (bool, String) {
    use std::io::Read;
    let mut stderr = child.stderr.take().unwrap();
    let err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let mut status = None;
    if !until(secs, || {
        status = child.try_wait().unwrap();
        status.is_some()
    }) {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "it did not end within {secs} s: {}; the path: {:?}; {:?}",
            err.join().unwrap(),
            std::fs::symlink_metadata(path).map(|m| m.file_type()),
            ls(env)
        );
    }
    (status.unwrap().success(), err.join().unwrap())
}

/// A tool's new file renamed over the pipe (never a moment with nothing there, which the daemon
/// would fill with a new pipe).
fn put_plain(path: &Path, text: &str) {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, text).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

/// The bytes of the plain file at `path`; fails, instead of waiting for a writer, when it is not
/// one (a pipe left behind).
fn plain_text(path: &Path) -> String {
    let m = std::fs::symlink_metadata(path).unwrap();
    assert!(m.file_type().is_file(), "{:?} is not a plain file", m.file_type());
    std::fs::read_to_string(path).unwrap()
}

/// A tool that writes a plain file over the pipe while `file stop` waits for the phone keeps it:
/// the stored value is not renamed over the newer file. (The tool still holds the file, so the
/// daemon cannot take it in first: that case is the next test.)
#[test]
fn stop_leaves_a_file_a_tool_wrote_during_the_approval() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let child = stop_in_background(&env, &path);
    put_plain(&path, "newer-credential");
    let held = std::fs::File::open(&path).unwrap();
    let ((ok, err), _) = env.with_phone(Answer::Session, || finish(&env, &path, child, 60));
    drop(held);
    assert!(ok, "{err}");
    assert!(err.contains("the plain file there is left as it is"), "{err}");
    assert_eq!(plain_text(&path), "newer-credential");
    assert!(ls(&env).is_empty());
}

/// A tool's file the daemon takes in while `file stop` waits for the phone (sealed in place of
/// the secret, the pipe made again) is not lost, and no pipe is left that nobody serves: either
/// stop finds the file given back and leaves it, or it finds the new value sealed, writes no old
/// one, and the path is served again with the new one.
#[test]
fn stop_racing_the_daemon_taking_a_tools_file_in_loses_nothing() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    let child = stop_in_background(&env, &path);
    put_plain(&path, "newer-credential");
    // taken in: removed and the pipe made again, its sealing waits on the phone too
    assert!(until(20, || is_pipe(&path)), "{:?}", ls(&env));
    let ((ok, err), _) = env.with_phone(Answer::Session, || finish(&env, &path, child, 60));
    if ok {
        assert!(err.contains("left as it is"), "{err}");
        assert_eq!(plain_text(&path), "newer-credential");
        assert!(ls(&env).is_empty());
    } else {
        assert!(err.contains("Run the command again"), "{err}");
        assert!(is_pipe(&path));
        assert_eq!(ls(&env)[0]["state"], "serving", "{:?}", ls(&env));
        let ((_, out, _), _) = env.with_phone(Answer::Session, || read(&env, &path).wait(20));
        assert_eq!(out, "newer-credential");
    }
}

/// When files.toml cannot be saved after the approval, import puts the file back as it was: no
/// pipe is left without a daemon thread to serve it.
#[test]
fn import_puts_the_file_back_when_it_cannot_register_the_path() {
    let (env, path, value) = machine();
    lock(&env);
    let child = env
        .cmd()
        .args(["file", "import", path.to_str().unwrap(), "--reader", "fakereader"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(until(30, || env.run(&["status"]).1.contains("Waiting")));
    // files.toml can no longer be written
    let toml = env.h().join(".config/sealctl/files.toml");
    let _ = std::fs::remove_file(&toml);
    std::fs::create_dir(&toml).unwrap();
    let (out, _) = env.with_phone(Answer::Session, || child.wait_with_output().unwrap());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("kept as a plain file"), "{err}");
    let m = std::fs::symlink_metadata(&path).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), value);
    std::fs::remove_dir(&toml).unwrap();
}

#[test]
fn stop_writes_the_value_back_as_a_plain_file() {
    let (env, path, value) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    let p = path.to_str().unwrap();
    let (code, _, err) = env.run(&["file", "stop", p]);
    assert_eq!(code, 0, "{err}");
    let m = std::fs::symlink_metadata(&path).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), value);
    assert!(ls(&env).is_empty());
    // import again, then stop without writing it back: no file, the secret stays
    import(&env, &path, &["--reader", "fakereader"]);
    let (code, _, err) = env.run(&["file", "stop", p, "--keep-secret"]);
    assert_eq!(code, 0, "{err}");
    assert!(std::fs::symlink_metadata(&path).is_err());
    let (_, out, _) = env.run(&["secret", "ls"]);
    assert!(out.contains("file/config-tool-token"), "{out}");
    // serve puts it back without a file
    let (code, _, err) = env.run(&[
        "file",
        "serve",
        p,
        "--secret",
        "file/config-tool-token",
        "--reader",
        "fakereader",
    ]);
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = read(&env, &path).wait(20);
    assert_eq!(out, value);
    // a plain file there is refused: import it instead
    let (code, _, _) = env.run(&["file", "stop", p, "--keep-secret"]);
    assert_eq!(code, 0);
    std::fs::write(&path, "x").unwrap();
    let (code, _, err) = env.run(&[
        "file",
        "serve",
        p,
        "--secret",
        "file/config-tool-token",
        "--reader",
        "x",
    ]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("sealctl file import"), "{err}");
}

#[test]
fn import_refuses_what_it_cannot_serve_safely() {
    let (env, path, _) = machine();
    let p = path.to_str().unwrap();
    // no reader named, and none known
    let (code, _, err) = env.run(&["file", "import", p]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--reader"), "{err}");
    // a symbolic link
    let link = env.h().join(".config/tool/link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let (code, _, err) = env.run(&["file", "import", link.to_str().unwrap(), "--reader", "x"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("symbolic link"), "{err}");
    // over 64 KiB
    let big = env.h().join(".config/tool/big");
    std::fs::write(&big, vec![b'x'; 64 * 1024 + 1]).unwrap();
    let (code, _, err) = env.run(&["file", "import", big.to_str().unwrap(), "--reader", "x"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("64 KiB"), "{err}");
    // a folder others can write
    let open = env.h().join("shared");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let f = open.join("token");
    std::fs::write(&f, "x").unwrap();
    let (code, _, err) = env.run(&["file", "import", f.to_str().unwrap(), "--reader", "x"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("Others can write"), "{err}");
    // nothing changed
    assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());
    assert!(ls(&env).is_empty());
}

#[test]
fn the_cloudflared_certificate_needs_no_reader_and_asks_on_every_use() {
    let mut env = Env::fake(Options::default());
    env.pair();
    let dir = env.h().join(".cloudflared");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cert = dir.join("cert.pem");
    std::fs::write(&cert, canary()).unwrap();
    let tunnel = dir.join("6ff42ae2-765d-4adf-8112-31c55c1551ef.json");
    std::fs::write(&tunnel, canary()).unwrap();
    import(&env, &cert, &[]);
    import(&env, &tunnel, &[]);
    let files = ls(&env);
    assert_eq!(files[0]["secret"], "cloudflare/cert-pem");
    assert_eq!(files[0]["readers"], serde_json::json!(["cloudflared"]));
    assert_eq!(files[0]["approval"], "every use");
    assert_eq!(
        files[1]["secret"],
        "cloudflare/tunnel-6ff42ae2-765d-4adf-8112-31c55c1551ef"
    );
    assert_eq!(files[1]["approval"], "session");
    let (_, out, _) = env.run(&["secret", "ls"]);
    assert!(out.contains("cloudflare/cert-pem  own approval"), "{out}");
}

/// The real cloudflared (when installed) reads a dummy certificate from the pipe: `tunnel list`
/// at the default path and through `--origincert`. Its API is pointed at a closed local port, so
/// nothing leaves the machine; the account id it puts in the request URL comes from the value.
#[test]
fn cloudflared_reads_its_certificate_from_the_pipe() {
    let Some(bin) = [
        "/opt/homebrew/bin/cloudflared",
        "/usr/local/bin/cloudflared",
        "/usr/bin/cloudflared",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file()) else {
        eprintln!("cloudflared is not installed; skipped");
        return;
    };
    let mut env = Env::fake(Options::default());
    env.pair();
    let dir = env.h().join(".cloudflared");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cert = dir.join("cert.pem");
    // a dummy certificate: its token is no credential anywhere
    let account = canary().chars().take(32).collect::<String>();
    let token = format!(r#"{{"zoneID":"z","accountID":"{account}","apiToken":"dummy"}}"#);
    use base64::Engine;
    let pem = format!(
        "-----BEGIN ARGO TUNNEL TOKEN-----\n{}\n-----END ARGO TUNNEL TOKEN-----\n",
        base64::engine::general_purpose::STANDARD.encode(token)
    );
    std::fs::write(&cert, pem).unwrap();
    std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
    // the catalogue's approval: every use
    let ((code, _, err), _) = env.with_phone(own_once(), || {
        env.run(&[
            "file",
            "import",
            cert.to_str().unwrap(),
            "--secret",
            "cloudflare/test-cert",
        ])
    });
    assert_eq!(code, 0, "{err}");
    let run = |args: &str| {
        read_with(
            &env,
            &cert,
            &format!(
                "{} --no-autoupdate tunnel --api-url http://127.0.0.1:9/client/v4 {args} list",
                bin.display()
            ),
            false,
        )
    };
    for args in ["", r#"--origincert "$F""#] {
        let ((_, _, err), asked) = env.with_phone(own_once(), || run(args).wait(60));
        assert!(
            err.contains(&format!("accounts/{account}/cfd_tunnel")),
            "cloudflared used the value ({args}): {err}"
        );
        // one read, one request
        assert_eq!(asked, vec!["Own"]);
        assert_eq!(ls(&env)[0]["lastBy"], "cloudflared", "{:?}", ls(&env));
    }
}

/// The desktop notification of a refusal (SPEC 28.2), and a request nobody answers: the reader
/// gets end of file after the request's 5 minutes (the wall clock moved on by the test hook).
#[cfg(feature = "test-hooks")]
#[test]
fn a_refusal_notifies_and_an_unanswered_request_gives_nothing() {
    let (env, path, _) = machine();
    import(&env, &path, &["--reader", "fakereader"]);
    lock(&env);
    // the next daemon writes its notifications to a file
    stop_daemon(&env);
    let log = env.h().join("notifications.log");
    let mut d = env.cmd();
    d.env_remove("SEALCTL_NO_NOTIFY")
        .env("SEALCTL_TEST_NOTIFY_LOG", &log)
        .args(["daemon", "--spawned"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    reap(d.spawn().unwrap());
    assert!(until(20, || env.h().join("s/sealctl/daemon.sock").exists()));
    let (_, out, _) = read_with(&env, &path, r#"cat "$F""#, false).wait(20);
    assert_eq!(out, "");
    let mut shown = String::new();
    assert!(
        until(10, || {
            shown = std::fs::read_to_string(&log).unwrap_or_default();
            shown.contains("did not give")
        }),
        "{shown}"
    );
    assert!(
        shown.contains(
            "sealctl | sealctl did not give ~/.config/tool/token to cat: not a reader of this file"
        ),
        "{shown}"
    );
    // a request nobody answers
    let r = read(&env, &path);
    let mut seen = Vec::new();
    let req = env
        .block(env.phone.next(&mut seen, Duration::from_secs(20)))
        .expect("a request on the phone");
    let ahead = env.h().join("s/sealctl/test-clock-ahead-ms");
    std::fs::write(&ahead, (6 * 60_000).to_string()).unwrap();
    let (_, out, _) = r.wait(30);
    std::fs::remove_file(&ahead).unwrap();
    assert_eq!(out, "");
    assert_eq!(refused(&env).1, "no answer from your phone");
    let _ = req;
    assert!(
        until(10, || std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("Give ~/.config/tool/token to fakereader")),
        "the waiting notification names the path and the reader"
    );
}
