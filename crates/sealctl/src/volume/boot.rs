//! Boot volumes (SPEC 13.1): a LUKS volume that a system unit unlocks at every boot after an
//! approval on the phone, with nobody logged in, and that stays mounted across locks until it is
//! closed on purpose. Installing the unit and the sudoers file needs root: `boot enable` runs
//! `sudo` on a terminal, or prints the commands to run as root.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use sealctl_core::ObjectKey;

use super::{Kind, Volume};
use crate::daemon::client;
use crate::exit::{self, fail};
use crate::{paths, term};

/// The system unit of a boot volume.
pub fn unit_name(name: &str) -> String {
    format!("sealctl-volume@{name}.service")
}

/// What other units order after: every boot volume.
pub const TARGET: &str = "sealctl-volumes.target";

const SYSTEMD_DIR: &str = "/etc/systemd/system";
const SUDOERS_DIR: &str = "/etc/sudoers.d";

/// The sudoers file of a boot volume (no `.` in it: sudo skips such files in `sudoers.d`).
pub fn sudoers_name(name: &str) -> String {
    format!("sealctl-volume-{name}")
}

/// The user the unit runs as, and what the unit needs to know about them.
#[derive(Debug, Clone)]
pub struct Who {
    pub user: String,
    pub group: String,
    pub home: PathBuf,
    pub exe: PathBuf,
}

fn id(flag: &str) -> Result<String> {
    let out = Command::new("id").arg(flag).output().context("running id")?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || s.is_empty() {
        anyhow::bail!("id {flag} failed");
    }
    Ok(s)
}

fn who() -> Result<Who> {
    let exe = std::env::current_exe().context("finding sealctl")?;
    Ok(Who {
        user: id("-un")?,
        group: id("-gn")?,
        home: paths::home()?,
        exe: std::fs::canonicalize(&exe).unwrap_or(exe),
    })
}

/// The absolute paths sudo runs the tools from, as the sudoers file must name them: the first
/// of sudo's `secure_path` (Debian's) that has the tool.
#[derive(Debug, Clone)]
pub struct Tools {
    pub cryptsetup: String,
    pub mount: String,
    pub umount: String,
    pub chown: String,
    pub chmod: String,
}

const SECURE_PATH: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

fn tool(bin: &str, default_dir: &str) -> String {
    SECURE_PATH
        .iter()
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| format!("{default_dir}/{bin}"))
}

impl Tools {
    fn find() -> Tools {
        Tools {
            cryptsetup: tool("cryptsetup", "/usr/sbin"),
            mount: tool("mount", "/usr/bin"),
            umount: tool("umount", "/usr/bin"),
            chown: tool("chown", "/usr/bin"),
            chmod: tool("chmod", "/usr/bin"),
        }
    }
}

/// A path written into the unit and the sudoers file as it is: absolute, and letters, digits,
/// `.`, `_`, `-` and `/` only.
fn plain_path(p: &Path) -> bool {
    p.is_absolute()
        && p.to_str().is_some_and(|s| {
            !s.contains("//")
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        })
}

fn plain_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_lowercase() || f == '_')
        && c.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// `user` or `user:group`, as `chown` takes it.
pub fn check_owner(owner: &str) -> Result<()> {
    let ok = match owner.split_once(':') {
        Some((u, g)) => plain_name(u) && plain_name(g),
        None => plain_name(owner),
    };
    if !ok {
        return Err(fail(
            exit::USAGE,
            format!("--owner {owner}: give user or user:group (lower-case names)."),
        ));
    }
    Ok(())
}

/// An octal mode such as `0750` or `750`.
pub fn check_mode(mode: &str) -> Result<()> {
    let digits = mode.strip_prefix('0').filter(|d| d.len() == 3).unwrap_or(mode);
    if !(digits.len() == 3 && digits.chars().all(|c| ('0'..='7').contains(&c))) {
        return Err(fail(
            exit::USAGE,
            format!("--mode {mode}: give an octal mode such as 0750."),
        ));
    }
    Ok(())
}

/// The volume's system unit.
pub fn unit_text(v: &Volume, w: &Who) -> String {
    let n = &v.name;
    let exe = w.exe.display();
    format!(
        "# Written by `sealctl volume boot enable {n}` (SPEC 13.1). `sealctl volume boot disable {n}` removes it.
[Unit]
Description=sealctl volume {n}, unlocked after an approval on the phone
Wants=network-online.target
After=network-online.target
Before={TARGET}

[Service]
Type=oneshot
RemainAfterExit=yes
User={user}
Group={group}
Environment=HOME={home}
ExecStart={exe} volume boot-open {n}
ExecStop={exe} volume close {n}
TimeoutStartSec=infinity
TimeoutStopSec=90

[Install]
WantedBy=multi-user.target {TARGET}
",
        user = w.user,
        group = w.group,
        home = w.home.display(),
    )
}

/// The target other units order after.
pub fn target_text() -> String {
    "# Written by `sealctl volume boot enable` (SPEC 13.1): reached once every boot volume is mounted.
[Unit]
Description=sealctl boot volumes
After=network-online.target

[Install]
WantedBy=multi-user.target
"
    .to_string()
}

/// sudoers escapes `,`, `:`, `=` and `\` inside a command's arguments.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, ',' | ':' | '=' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The sudoers file: exactly the commands `boot-open` and the unit's stop run as root.
pub fn sudoers_text(v: &Volume, w: &Who, t: &Tools) -> Result<String> {
    let path = v.path.as_ref().context("a LUKS volume has a path")?;
    let mapper = format!("sealctl-{}", v.name);
    let mp = v.mountpoint.display().to_string();
    let mut cmds = vec![
        format!(
            "{} open --type luks2 {} {} {mapper}",
            t.cryptsetup,
            esc("--key-file=-"),
            esc(&path.display().to_string())
        ),
        format!("{} close {mapper}", t.cryptsetup),
        format!("{} /dev/mapper/{mapper} {}", t.mount, esc(&mp)),
        format!("{} {}", t.umount, esc(&mp)),
    ];
    if let Some(o) = &v.owner {
        cmds.push(format!("{} {} {}", t.chown, esc(o), esc(&mp)));
    }
    if let Some(m) = &v.mode {
        cmds.push(format!("{} {} {}", t.chmod, esc(m), esc(&mp)));
    }
    Ok(format!(
        "# Written by `sealctl volume boot enable {n}` (SPEC 13.1): what the unit {unit} runs as root.\n{user} ALL=(root) NOPASSWD: {}\n",
        cmds.join(", \\\n    "),
        n = v.name,
        unit = unit_name(&v.name),
        user = w.user,
    ))
}

fn supported(v: &Volume) -> Result<()> {
    let systemd = cfg!(target_os = "linux") && Path::new("/run/systemd/system").is_dir();
    if !systemd || v.kind != Kind::Luks {
        return Err(fail(
            exit::USAGE,
            "Boot volumes need Linux with systemd and a LUKS volume.",
        ));
    }
    let path = v.path.as_deref().unwrap_or(Path::new(""));
    if !plain_path(path) || !plain_path(&v.mountpoint) {
        return Err(fail(
            exit::USAGE,
            format!(
                "Volume {}: its file and mountpoint must be plain paths (letters, digits, . _ - /) to go into the sudoers file.",
                v.name
            ),
        ));
    }
    Ok(())
}

/// The user an installed unit runs as.
fn unit_user(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("User=")).map(str::trim)
}

/// Runs `cmds` with `sudo` on a terminal, or prints them for the user to run as root.
fn as_root(cmds: &[Vec<String>]) -> Result<bool> {
    let shown: Vec<String> = cmds.iter().map(|c| format!("sudo {}", c.join(" "))).collect();
    if !term::is_person() {
        eprintln!("Run these as root to finish:");
        for c in &shown {
            println!("{c}");
        }
        return Ok(false);
    }
    for (c, line) in cmds.iter().zip(&shown) {
        eprintln!("{line}");
        let st = Command::new("sudo")
            .args(c)
            .status()
            .with_context(|| format!("running {line}"))?;
        if !st.success() {
            return Err(fail(exit::ERROR, format!("{line} failed.")));
        }
    }
    Ok(true)
}

/// `sealctl volume boot enable <name>` (and `volume create --boot`).
pub fn enable(name: &str, owner: Option<String>, mode: Option<String>) -> Result<()> {
    term::refuse_agent("sealctl volume boot enable")?;
    let mut v = Volume::load(name)?;
    if let Some(o) = &owner {
        check_owner(o)?;
    }
    if let Some(m) = &mode {
        check_mode(m)?;
    }
    supported(&v)?;
    let w = who()?;
    let unit_file = Path::new(SYSTEMD_DIR).join(unit_name(name));
    if let Ok(t) = std::fs::read_to_string(&unit_file) {
        if let Some(u) = unit_user(&t).filter(|u| *u != w.user) {
            return Err(fail(
                exit::USAGE,
                format!(
                    "{} belongs to {u}; pick another volume name.",
                    unit_file.display()
                ),
            ));
        }
    }
    if owner.is_some() {
        v.owner = owner;
    }
    if mode.is_some() {
        v.mode = mode;
    }
    v.boot = true;
    let dir = paths::config_dir()?.join("boot");
    paths::ensure_private_dir(&dir)?;
    let staged_unit = dir.join(unit_name(name));
    let staged_target = dir.join(TARGET);
    let staged_sudoers = dir.join(sudoers_name(name));
    paths::write_mode(&staged_unit, unit_text(&v, &w).as_bytes(), 0o644)?;
    paths::write_mode(&staged_target, target_text().as_bytes(), 0o644)?;
    paths::write_private(&staged_sudoers, sudoers_text(&v, &w, &Tools::find())?.as_bytes())?;
    v.save()?;
    let s = |p: &Path| p.display().to_string();
    let mut cmds: Vec<Vec<String>> = vec![
        vec![
            "install".into(),
            "-m".into(),
            "0644".into(),
            s(&staged_unit),
            s(&unit_file),
        ],
        vec![
            "install".into(),
            "-m".into(),
            "0644".into(),
            s(&staged_target),
            s(&Path::new(SYSTEMD_DIR).join(TARGET)),
        ],
        vec!["visudo".into(), "-cf".into(), s(&staged_sudoers)],
        vec![
            "install".into(),
            "-m".into(),
            "0440".into(),
            s(&staged_sudoers),
            s(&Path::new(SUDOERS_DIR).join(sudoers_name(name))),
        ],
    ];
    if !v.mountpoint.exists() {
        cmds.push(vec![
            "install".into(),
            "-d".into(),
            "-o".into(),
            w.user.clone(),
            "-g".into(),
            w.group.clone(),
            s(&v.mountpoint),
        ]);
    }
    cmds.push(vec!["systemctl".into(), "daemon-reload".into()]);
    cmds.push(vec![
        "systemctl".into(),
        "enable".into(),
        unit_name(name),
        TARGET.into(),
    ]);
    let done = as_root(&cmds)?;
    eprintln!(
        "Volume {name} is a boot volume: at every boot {} asks your phone for its key and mounts it at {}. It stays mounted across locks until `sealctl volume close {name}`.",
        unit_name(name),
        v.mountpoint.display()
    );
    eprintln!(
        "Services that keep data on it: After={TARGET} (or Requires= and After={}).",
        unit_name(name)
    );
    if !done {
        eprintln!("The unit is not installed until the commands above run.");
    }
    Ok(())
}

/// `sealctl volume boot disable <name>`.
pub fn disable(name: &str) -> Result<()> {
    term::refuse_agent("sealctl volume boot disable")?;
    let mut v = Volume::load(name)?;
    v.boot = false;
    v.save()?;
    let dir = paths::config_dir()?.join("boot");
    let _ = std::fs::remove_file(dir.join(unit_name(name)));
    let _ = std::fs::remove_file(dir.join(sudoers_name(name)));
    let cmds: Vec<Vec<String>> = vec![
        vec!["systemctl".into(), "disable".into(), unit_name(name)],
        vec![
            "rm".into(),
            "-f".into(),
            Path::new(SYSTEMD_DIR).join(unit_name(name)).display().to_string(),
            Path::new(SUDOERS_DIR)
                .join(sudoers_name(name))
                .display()
                .to_string(),
        ],
        vec!["systemctl".into(), "daemon-reload".into()],
    ];
    if cfg!(target_os = "linux") {
        as_root(&cmds)?;
    }
    eprintln!(
        "Volume {name} is no longer a boot volume. It stays mounted until `sealctl volume close {name}`; after that a lock closes it as any other."
    );
    Ok(())
}

/// The first pause before asking again, and the longest.
const FIRST_PAUSE: Duration = Duration::from_secs(30);
const LONGEST_PAUSE: Duration = Duration::from_secs(600);

fn pause_text(d: Duration) -> String {
    match d.as_secs() {
        s if s < 60 => format!("{s} seconds"),
        s if s < 120 => "a minute".into(),
        s => format!("{} minutes", s / 60),
    }
}

/// Asks the phone for the volume's key until it answers: no answer, a relay not reachable yet
/// (the network still coming up) or a busy relay ask again after a pause that doubles up to 10
/// minutes; a decline, a wrong key and the like end it.
fn ask_until_answered(v: &Volume) -> Result<ObjectKey> {
    let cmd = format!("sealctl volume boot-open {} (at boot)", v.name);
    let mut pause = FIRST_PAUSE;
    loop {
        match client::keys_here(&[v.request_item()], ("volume", &v.name), &cmd) {
            Ok((mut keys, _)) if !keys.is_empty() => return Ok(keys.remove(0)),
            Ok(_) => return Err(fail(exit::ERROR, "The phone sent no key.")),
            Err(e) => {
                let code = exit::code_of(&e);
                if matches!(
                    code,
                    exit::DECLINED
                        | exit::WRONG_KEY
                        | exit::NOT_PAIRED
                        | exit::USAGE
                        | exit::NOT_FOUND
                        | exit::REFUSED
                        | exit::CLOCK
                ) {
                    return Err(e);
                }
                eprintln!(
                    "sealctl: {}. Asking again in {}.",
                    exit::message_of(&e).trim_end_matches('.'),
                    pause_text(pause)
                );
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        }
    }
}

/// A `sudo -n` that wanted a password, said in words the user can act on.
fn sudo_hint(e: anyhow::Error, name: &str) -> anyhow::Error {
    let m = format!("{e:#}");
    if m.contains("a password is required") || m.contains("a terminal is required") {
        let what = m.split(" failed").next().unwrap_or("a command").to_string();
        return fail(
            exit::REFUSED,
            format!(
                "sudo needs a password for {what}; install the sudoers file: sealctl volume boot enable {name}"
            ),
        );
    }
    e
}

/// `sealctl volume boot-open <name>`: what the unit runs at boot. Asks the phone for this
/// volume's key only (no session opens), mounts it with `sudo -n`, and exits.
pub fn boot_open(name: &str) -> Result<()> {
    // no terminal at boot: sudo must not wait for a password nobody types
    std::env::set_var("SEALCTL_SUDO_NONINTERACTIVE", "1");
    let v = Volume::load(name)?;
    if !v.boot {
        return Err(fail(
            exit::USAGE,
            format!("Volume {name} is not a boot volume: sealctl volume boot enable {name}"),
        ));
    }
    if v.is_mounted() {
        println!("{}", v.mountpoint.display());
        return Ok(());
    }
    let key = ask_until_answered(&v)?;
    super::open_with(&v, &key, Some(Duration::from_secs(60))).map_err(|e| sudo_hint(e, name))?;
    eprintln!("Volume {name} mounted at {}.", v.mountpoint.display());
    println!("{}", v.mountpoint.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol() -> Volume {
        Volume {
            name: "data".into(),
            kind: Kind::Luks,
            path: Some("/srv-data.luks".into()),
            id: "6f1c2a4e-1111-4222-8333-444455556666".into(),
            words: "qHWf".into(),
            check: "abc".into(),
            mountpoint: "/srv/data".into(),
            manual: false,
            boot: true,
            owner: Some("svc:svc".into()),
            mode: Some("0750".into()),
        }
    }

    fn who() -> Who {
        Who {
            user: "oleksiyp".into(),
            group: "oleksiyp".into(),
            home: "/home/oleksiyp".into(),
            exe: "/usr/bin/sealctl".into(),
        }
    }

    fn tools() -> Tools {
        Tools {
            cryptsetup: "/usr/sbin/cryptsetup".into(),
            mount: "/usr/bin/mount".into(),
            umount: "/usr/bin/umount".into(),
            chown: "/usr/bin/chown".into(),
            chmod: "/usr/bin/chmod".into(),
        }
    }

    #[test]
    fn the_unit_runs_boot_open_as_the_owner_before_the_target() {
        let t = unit_text(&vol(), &who());
        for line in [
            "Type=oneshot",
            "RemainAfterExit=yes",
            "User=oleksiyp",
            "Group=oleksiyp",
            "Environment=HOME=/home/oleksiyp",
            "ExecStart=/usr/bin/sealctl volume boot-open data",
            "ExecStop=/usr/bin/sealctl volume close data",
            "After=network-online.target",
            "Wants=network-online.target",
            "Before=sealctl-volumes.target",
            "TimeoutStartSec=infinity",
            "WantedBy=multi-user.target sealctl-volumes.target",
        ] {
            assert!(t.lines().any(|l| l == line), "{line} in\n{t}");
        }
        assert_eq!(unit_user(&t), Some("oleksiyp"));
        assert!(target_text().contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn sudoers_allows_exactly_the_commands_with_their_arguments_escaped() {
        let t = sudoers_text(&vol(), &who(), &tools()).unwrap();
        let body: String = t
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
            .replace(" \\\n    ", " ");
        assert_eq!(
            body,
            "oleksiyp ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks2 --key-file\\=- /srv-data.luks sealctl-data, \
             /usr/sbin/cryptsetup close sealctl-data, /usr/bin/mount /dev/mapper/sealctl-data /srv/data, \
             /usr/bin/umount /srv/data, /usr/bin/chown svc\\:svc /srv/data, /usr/bin/chmod 0750 /srv/data"
        );
        let mut plain = vol();
        plain.owner = None;
        plain.mode = None;
        let t = sudoers_text(&plain, &who(), &tools()).unwrap();
        assert!(!t.contains("chown") && !t.contains("chmod"), "{t}");
    }

    #[test]
    fn owners_modes_and_paths_are_checked() {
        assert!(check_owner("svc").is_ok());
        assert!(check_owner("svc:www-data").is_ok());
        for bad in ["", "Svc", "svc:", ":g", "a b", "a,b", "a:b:c", "1abc"] {
            assert!(check_owner(bad).is_err(), "{bad}");
        }
        for ok in ["0750", "750", "0700", "755"] {
            assert!(check_mode(ok).is_ok(), "{ok}");
        }
        for bad in ["", "0", "0758", "07500", "rwx", "u+x"] {
            assert!(check_mode(bad).is_err(), "{bad}");
        }
        assert!(plain_path(Path::new("/srv-data.luks")));
        assert!(plain_path(Path::new("/srv/data_1.x")));
        for bad in ["relative", "/a b", "/a,b", "/a:b", "/a=b", "//x", "/a\\b"] {
            assert!(!plain_path(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn pauses_are_said_in_words() {
        assert_eq!(pause_text(Duration::from_secs(30)), "30 seconds");
        assert_eq!(pause_text(Duration::from_secs(60)), "a minute");
        assert_eq!(pause_text(Duration::from_secs(600)), "10 minutes");
    }
}
