//! `SEALCTL_RELAY_KEY` (SPEC 4): a relay that asks for a developer key on every call (relay
//! SPEC 3.19) gets it on every HTTP call and WebSocket upgrade, from the command and its daemon;
//! without it, or with a wrong one, the command says so; the key never shows in output or files.

mod common;

use std::time::{Duration, Instant};

use common::{canary, Env};
use sealctl_fakerelay::{Answer, Options};

/// Every file under `dir` whose bytes contain `needle`.
fn files_with(dir: &std::path::Path, needle: &str) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                if let Ok(b) = std::fs::read(&p) {
                    if String::from_utf8_lossy(&b).contains(needle) {
                        found.push(p);
                    }
                }
            }
        }
    }
    found
}

#[test]
fn every_relay_call_carries_the_key() {
    let key = canary();
    let mut env = Env::fake_keyed(Options::default(), &key);
    let debug = |c: &mut std::process::Command| {
        c.env("SEALCTL_LOG", "debug");
    };

    // pairing: HTTP calls and the pairing wait
    let m = env.pair();
    let env = env;
    let fake = || env.fake.as_ref().unwrap();

    // a secret stored with one tap (the wait socket), then used by `run` through the daemon
    let value = canary();
    let ((code, _, err), log) = env.with_phone(Answer::Session, || {
        let mut c = env.cmd();
        debug(&mut c);
        let mut child = c
            .args(["secret", "set", "dev/x"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{value}\n").as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    });
    assert_eq!(code, 0, "{err}");
    assert_eq!(log, vec!["Open"], "{log:?}");
    assert!(!err.contains(&key), "{err}");
    let mut c = env.cmd();
    debug(&mut c);
    let o = c
        .args(["run", "-e", "K=dev/x", "--", "sh", "-c", "test -n \"$K\""])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!String::from_utf8_lossy(&o.stderr).contains(&key));
    let (code, out, err) = env.run(&["status", "--json"]);
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains(&key) && !err.contains(&key));

    // the daemon's machine channel (a WebSocket upgrade) reaches the relay too
    let phone = env.phone.id();
    let t = Instant::now();
    while !fake().machine_socket_open(&phone, &m.key) && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(fake().machine_socket_open(&phone, &m.key), "no machine socket");
    assert_eq!(fake().keyless_calls(), 0, "a call went out without the key");

    // without the key, or with a wrong one, the relay refuses and the command says why
    env.stop_daemon();
    let mut c = env.cmd();
    c.env_remove("SEALCTL_RELAY_KEY").args(["unpair", "--yes"]);
    let o = c.output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(6), "{err}");
    assert!(
        err.contains("This relay needs a developer key: set SEALCTL_RELAY_KEY."),
        "{err}"
    );
    let mut c = env.cmd();
    c.env("SEALCTL_RELAY_KEY", format!("{key}x"))
        .args(["unpair", "--yes"]);
    let o = c.output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(6), "{err}");
    assert!(
        err.contains("The relay refused the developer key in SEALCTL_RELAY_KEY."),
        "{err}"
    );
    assert!(!err.contains(&key), "{err}");
    assert!(fake().keyless_calls() >= 2);

    // a key that cannot be a header is a usage error, before anything is sent
    let before = fake().keyless_calls();
    let mut c = env.cmd();
    c.env("SEALCTL_RELAY_KEY", "a\u{1}b").args(["unpair", "--yes"]);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fake().keyless_calls(), before);

    // with the key, unpairing reaches the relay
    let (code, _, err) = env.run(&["unpair", "--yes"]);
    assert_eq!(code, 0, "{err}");

    // the key is in no file sealctl wrote (config, state, daemon.log with debug logging)
    assert_eq!(files_with(env.h(), &key), Vec::<std::path::PathBuf>::new());
}

/// A daemon without the key (the relay turned it on after the daemon started) meets
/// `401 staging_key` on its machine socket: a final answer, so the channel stops after one
/// try and says why in `daemon.log`, instead of reconnecting for as long as it runs.
#[test]
fn a_daemon_without_the_key_stops_its_channel() {
    let mut env = Env::fake(Options::default());
    let m = env.pair();
    let env = env;
    let fake = env.fake.as_ref().unwrap();
    let ((code, _, err), _) = env.with_phone(Answer::Session, || {
        env.run_in(&["secret", "set", "dev/x"], format!("{}\n", canary()).as_bytes())
    });
    assert_eq!(code, 0, "{err}");
    let phone = env.phone.id();
    let t = Instant::now();
    while !fake.machine_socket_open(&phone, &m.key) && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(fake.machine_socket_open(&phone, &m.key), "no machine socket");

    // the relay asks for a key from now on, and drops the socket (a restart)
    fake.require_relay_key(Some(&canary()));
    fake.restart_machine_sockets();
    let t = Instant::now();
    while fake.keyless_calls_to("/socket") == 0 && t.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        fake.keyless_calls_to("/socket"),
        1,
        "the channel did not try again"
    );
    // its next tries would come after 4 s, then 8 s: none comes
    std::thread::sleep(Duration::from_secs(9));
    assert_eq!(
        fake.keyless_calls_to("/socket"),
        1,
        "the channel retried a final answer"
    );
    let log = std::fs::read_to_string(env.h().join("s/sealctl/daemon.log")).unwrap_or_default();
    assert_eq!(log.matches("machine channel stopped").count(), 1, "{log}");
    assert!(
        log.contains("This relay needs a developer key: set SEALCTL_RELAY_KEY."),
        "{log}"
    );
    env.stop_daemon();
}
