//! Boot volumes (SPEC 13.1). `volume boot-open` asks the phone with one `keys` request (never an
//! `open`) and mounts with `sudo -n`: against the fake relay with stand-ins for `sudo` and
//! `cryptsetup` on any system, and on Linux with password-less `sudo` and `cryptsetup` (CI) a
//! real LUKS file opened by `boot-open` and kept mounted through a lock.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;

use common::Env;
use sealctl_fakerelay::Answer;

/// Stand-ins for `sudo` (records its arguments, reads its stdin, runs nothing) and
/// `cryptsetup` (accepts any passphrase) in this HOME's `test-bin`, which comes first on PATH.
fn stand_ins(env: &Env) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = env.h().join("test-bin");
    common::test_path(env.h());
    let log = env.h().join("sudo.log");
    for (name, body) in [
        (
            "sudo",
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncat > /dev/null\nexit 0\n",
                log.display()
            ),
        ),
        ("cryptsetup", "#!/bin/sh\ncat > /dev/null\nexit 0\n".to_string()),
    ] {
        let p = bin.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    log
}

fn sudo_calls(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A LUKS volume `data` made with the stand-ins, then marked a boot volume in its definition
/// (`boot enable` itself needs Linux with systemd).
fn boot_volume(env: &Env, owner: bool) -> (PathBuf, PathBuf) {
    let file = env.h().join("vaults/data.luks");
    let mnt = env.h().join("mnt/data");
    let mut args = vec!["volume", "create", "data", "--kind", "luks", "--size", "1m"];
    let (f, m) = (file.display().to_string(), mnt.display().to_string());
    args.extend(["--path", &f, "--mountpoint", &m]);
    if owner {
        args.extend(["--owner", "svc:svc", "--mode", "0750"]);
    }
    let ((code, _, err), _) = env.with_phone(Answer::Session, || env.run(&args));
    assert_eq!(code, 0, "{err}");
    mark_boot(env, true);
    (file, mnt)
}

fn mark_boot(env: &Env, on: bool) {
    let def = env.h().join(".config/sealctl/volumes/data.toml");
    let text = std::fs::read_to_string(&def).unwrap();
    let text: String = text
        .lines()
        .filter(|l| !l.starts_with("boot ="))
        .map(|l| format!("{l}\n"))
        .collect();
    let text = if on { format!("boot = true\n{text}") } else { text };
    std::fs::write(&def, text).unwrap();
}

#[test]
fn boot_open_asks_for_the_volume_key_only_and_mounts_with_sudo_n() {
    let mut env = Env::new();
    env.pair();
    let log = stand_ins(&env);
    let (file, mnt) = boot_volume(&env, true);
    env.stop_daemon();
    let _ = std::fs::remove_file(&log);

    let ((code, out, err), asked) =
        env.with_phone(Answer::Session, || env.run(&["volume", "boot-open", "data"]));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), mnt.display().to_string());
    // the volume's key alone, never a session
    assert_eq!(asked, vec!["Keys"], "{asked:?}");
    let calls = sudo_calls(&log);
    let (f, m) = (file.display(), mnt.display());
    for want in [
        format!("-n cryptsetup open --type luks2 --key-file=- {f} sealctl-data"),
        format!("-n mount /dev/mapper/sealctl-data {m}"),
        format!("-n chown svc:svc {m}"),
        format!("-n chmod 0750 {m}"),
    ] {
        assert!(calls.contains(&want), "{want} in {calls:?}");
    }
    // the exact arguments the sudoers file allows: nothing else ran as root
    assert_eq!(calls.len(), 4, "{calls:?}");
    // no daemon was started for it
    assert!(!env.h().join("s/sealctl/daemon.sock").exists());

    // `volume ls` names it a boot volume
    let (code, out, err) = env.run(&["volume", "ls"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("(boot)"), "{out}");
    let (_, json, _) = env.run(&["volume", "ls", "--json"]);
    assert!(json.contains("\"boot\":true"), "{json}");
}

#[test]
fn boot_open_declined_fails_and_a_plain_volume_is_refused() {
    let mut env = Env::new();
    env.pair();
    let log = stand_ins(&env);
    boot_volume(&env, false);
    env.stop_daemon();
    let _ = std::fs::remove_file(&log);

    let ((code, _, err), asked) = env.with_phone(Answer::Deny, || env.run(&["volume", "boot-open", "data"]));
    assert_eq!(code, 4, "{err}");
    assert_eq!(asked, vec!["Keys"], "{asked:?}");
    assert!(
        sudo_calls(&log).is_empty(),
        "nothing mounted: {:?}",
        sudo_calls(&log)
    );

    mark_boot(&env, false);
    let (code, _, err) = env.run(&["volume", "boot-open", "data"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not a boot volume"), "{err}");
}

#[test]
fn agents_may_not_enable_disable_or_run_boot_volumes() {
    let mut env = Env::new();
    env.pair();
    stand_ins(&env);
    boot_volume(&env, false);
    for args in [
        vec!["volume", "boot", "enable", "data"],
        vec!["volume", "boot", "disable", "data"],
    ] {
        let out = env
            .cmd()
            .env_remove("SEALCTL_AGENT")
            .env("CLAUDECODE", "1")
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(8),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `boot enable` without a terminal stages the files and prints the commands for root; it runs
/// no `sudo` itself. Linux with systemd only (elsewhere it says boot volumes need it).
#[test]
fn boot_enable_without_a_terminal_prints_the_root_commands() {
    let mut env = Env::new();
    env.pair();
    let log = stand_ins(&env);
    boot_volume(&env, true);
    mark_boot(&env, false);
    let _ = std::fs::remove_file(&log);
    let (code, out, err) = env.run(&["volume", "boot", "enable", "data"]);
    let systemd = cfg!(target_os = "linux") && Path::new("/run/systemd/system").is_dir();
    if !systemd {
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("need Linux with systemd"), "{err}");
        return;
    }
    assert_eq!(code, 0, "{err}");
    let staged = env.h().join(".config/sealctl/boot");
    for want in [
        format!(
            "sudo install -m 0644 {} /etc/systemd/system/sealctl-volume@data.service",
            staged.join("sealctl-volume@data.service").display()
        ),
        format!(
            "sudo install -m 0440 {} /etc/sudoers.d/sealctl-volume-data",
            staged.join("sealctl-volume-data").display()
        ),
        "sudo systemctl daemon-reload".to_string(),
        "sudo systemctl enable sealctl-volume@data.service sealctl-volumes.target".to_string(),
    ] {
        assert!(out.lines().any(|l| l == want), "{want} in\n{out}");
    }
    assert!(sudo_calls(&log).is_empty(), "{:?}", sudo_calls(&log));
    let unit = std::fs::read_to_string(staged.join("sealctl-volume@data.service")).unwrap();
    assert!(
        unit.contains("ExecStart=") && unit.contains("volume boot-open data"),
        "{unit}"
    );
    let sudoers = std::fs::read_to_string(staged.join("sealctl-volume-data")).unwrap();
    assert!(sudoers.contains("--key-file\\=-"), "{sudoers}");
    assert!(sudoers.contains("chown svc\\:svc"), "{sudoers}");
    let def = std::fs::read_to_string(env.h().join(".config/sealctl/volumes/data.toml")).unwrap();
    assert!(def.contains("boot = true"), "{def}");
}

/// Linux with password-less sudo and cryptsetup (CI): a real LUKS file, opened by `boot-open`,
/// still mounted after `sealctl lock`, closed by `volume close`.
#[cfg(target_os = "linux")]
#[test]
fn a_real_boot_volume_stays_mounted_through_a_lock() {
    use std::process::Command;
    let ok = |c: &str, a: &[&str]| Command::new(c).args(a).output().is_ok_and(|o| o.status.success());
    if !(ok("cryptsetup", &["--version"]) && ok("sudo", &["-n", "true"]) && ok("mkfs.ext4", &["-V"])) {
        eprintln!("skipped: needs cryptsetup, mkfs.ext4 and password-less sudo");
        return;
    }
    let mut env = Env::new();
    env.pair();
    let file = env.h().join("vaults/data.luks");
    let mnt = env.h().join("mnt/data");
    let run = |args: &[&str]| {
        let o = env
            .cmd()
            .env("SEALCTL_SUDO_NONINTERACTIVE", "1")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let mounted = || {
        let want = std::fs::canonicalize(&mnt).unwrap_or(mnt.clone());
        std::fs::read_to_string("/proc/self/mounts")
            .unwrap()
            .lines()
            .any(|l| l.split_whitespace().nth(1) == Some(want.to_str().unwrap()))
    };
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Command::new("sudo").arg("-n").arg("umount").arg(&self.0).output();
            let _ = Command::new("sudo")
                .args(["-n", "cryptsetup", "close", "sealctl-data"])
                .output();
        }
    }
    let _cleanup = Cleanup(mnt.clone());
    let (f, m) = (file.display().to_string(), mnt.display().to_string());
    let ((code, _, err), _) = env.with_phone(Answer::Session, || {
        run(&[
            "volume",
            "create",
            "data",
            "--kind",
            "luks",
            "--size",
            "64m",
            "--path",
            &f,
            "--mountpoint",
            &m,
        ])
    });
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["volume", "close", "data"]);
    assert_eq!(code, 0, "{err}");
    assert!(!mounted());
    mark_boot(&env, true);
    env.stop_daemon();

    let ((code, _, err), asked) = env.with_phone(Answer::Session, || run(&["volume", "boot-open", "data"]));
    assert_eq!(code, 0, "{err}");
    assert_eq!(asked, vec!["Keys"], "{asked:?}");
    assert!(mounted(), "mounted by boot-open");
    std::fs::write(mnt.join("kept.txt"), "data").unwrap();

    // a session opens and locks: the boot volume is neither asked for nor closed
    let ((code, _, err), _) = env.with_phone(Answer::Session, || run(&["open"]));
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = run(&["lock"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains("Volume data"), "{out}");
    assert!(mounted(), "kept mounted through the lock");
    let (_, out, _) = run(&["volume", "ls"]);
    assert!(out.contains("mounted (boot)"), "{out}");

    let (code, _, err) = run(&["volume", "close", "data"]);
    assert_eq!(code, 0, "{err}");
    assert!(!mounted());
}
