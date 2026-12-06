//! `machine.json`: this machine's pairing with a phone (SPEC 3, 8), and the machine facts
//! shown on the phone (name, OS, model, hardware hint).

use anyhow::{Context, Result};
use base64::Engine;
use sealctl_core::{MachineKeys, PhonePublic};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::exit::{self, fail};
use crate::paths;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The stored pairing. The keys are secret (0600 file); everything else is public.
#[derive(Serialize, Deserialize)]
pub struct MachineFile {
    /// `b64u(pairing seed ‖ machine box key)`.
    keys: Zeroizing<String>,
    /// The machine id `b64u(M)`.
    pub machine: String,
    /// `#tag`.
    pub tag: String,
    /// `user@full-hostname`.
    pub name: String,
    /// Relay origin recorded at pairing.
    pub relay: String,
    /// Phone identity key `P`.
    pub phone: String,
    /// Phone box key `X`.
    pub phone_box: String,
    /// The phone key before a words change, kept until objects are rewrapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_phone: Option<String>,
    /// Paired time, Unix ms.
    pub paired: u64,
    /// Last machine message `seq` seen.
    #[serde(default)]
    pub msg_seq: u64,
    /// Last status `seq` sent.
    #[serde(default)]
    pub status_seq: u64,
}

/// A paired machine, ready to sign and seal.
pub struct Paired {
    /// The pairing and box keys.
    pub keys: MachineKeys,
    /// The phone's public keys.
    pub phone: PhonePublic,
    /// The stored record.
    pub file: MachineFile,
}

impl Paired {
    /// The phone id (43 characters) used in relay paths.
    pub fn phone_id(&self) -> &str {
        &self.file.phone
    }

    /// `name #tag`.
    pub fn label(&self) -> String {
        format!("{} #{}", self.file.name, self.file.tag)
    }

    /// A copy of the machine keys, for a call made without holding the pairing.
    pub fn keys_copy(&self) -> anyhow::Result<sealctl_core::MachineKeys> {
        sealctl_core::MachineKeys::from_bytes(&self.keys.to_bytes())
            .map_err(|e| anyhow::anyhow!("machine keys: {e}"))
    }
}

impl MachineFile {
    /// A new record after a successful pairing.
    pub fn new(keys: &MachineKeys, name: &str, relay: &str, phone: &str, phone_box: &str) -> Result<Self> {
        Ok(MachineFile {
            keys: Zeroizing::new(B64.encode(keys.to_bytes().as_slice())),
            machine: keys.id(),
            tag: sealctl_core::machine::tag(keys.public()),
            name: name.to_string(),
            relay: relay.to_string(),
            phone: phone.to_string(),
            phone_box: phone_box.to_string(),
            previous_phone: None,
            paired: now_ms(),
            msg_seq: 0,
            status_seq: 0,
        })
    }

    /// Takes the message and status counters of `machine.json` on disk when they are higher than
    /// this copy's (the same pairing only). The daemon and a command each hold a copy read at its
    /// start; without this, a command saving its older copy (a words change, a move to a new
    /// phone key) set the daemon's status `seq` back, and the phone, which ignores a `seq` it has
    /// seen, dropped every status until the count caught up.
    pub fn take_disk_counters(&mut self) {
        if let Ok(p) = paths::machine_file() {
            self.take_counters_at(&p);
        }
    }

    /// [`Self::take_disk_counters`] from the file at `p`.
    fn take_counters_at(&mut self, p: &std::path::Path) {
        let Ok(bytes) = std::fs::read(p).map(Zeroizing::new) else {
            return;
        };
        let Ok(disk) = serde_json::from_slice::<MachineFile>(&bytes) else {
            return;
        };
        self.take_counters_of(&disk);
    }

    /// The higher counters of `other` when it is the same pairing.
    fn take_counters_of(&mut self, other: &MachineFile) {
        if other.machine == self.machine && other.paired == self.paired {
            self.status_seq = self.status_seq.max(other.status_seq);
            self.msg_seq = self.msg_seq.max(other.msg_seq);
        }
    }

    /// Saves `machine.json` (0600). The counters never go down: higher ones on disk are kept.
    pub fn save(&mut self) -> Result<()> {
        paths::ensure_private_dir(&paths::config_dir()?)?;
        self.save_at(&paths::machine_file()?)
    }

    /// [`Self::save`] to the file at `p`.
    fn save_at(&mut self, p: &std::path::Path) -> Result<()> {
        self.take_counters_at(p);
        let text = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        paths::write_private(p, &text)
    }
}

/// Unix milliseconds now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Is there a `machine.json`?
pub fn is_paired() -> bool {
    paths::machine_file().map(|p| p.exists()).unwrap_or(false)
}

/// Loads the pairing. Exit 3 when not paired; refuses a file others can read.
pub fn load() -> Result<Paired> {
    let p = paths::machine_file()?;
    let meta = match std::fs::metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(exit::not_paired()),
        Err(e) => return Err(e).context("reading machine.json"),
    };
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(fail(
            exit::ERROR,
            format!(
                "{} is readable by others.\nRun: chmod 600 {}",
                p.display(),
                p.display()
            ),
        ));
    }
    let text = Zeroizing::new(std::fs::read(&p).context("reading machine.json")?);
    let file: MachineFile = serde_json::from_slice(&text).context("machine.json is damaged")?;
    let raw = Zeroizing::new(B64.decode(file.keys.as_bytes()).context("machine.json keys")?);
    let keys = MachineKeys::from_bytes(&raw).map_err(|e| anyhow::anyhow!("machine.json keys: {e}"))?;
    let phone = PhonePublic::from_b64u(&file.phone, &file.phone_box)
        .map_err(|e| anyhow::anyhow!("machine.json phone keys: {e}"))?;
    Ok(Paired { keys, phone, file })
}

/// Loads the pairing and checks the requested relay against the recorded one (exit 2).
pub fn load_for(relay_flag: Option<&str>) -> Result<Paired> {
    let p = load()?;
    if let Some(r) = crate::config::requested_relay(relay_flag)? {
        // compared in normalized form: a pairing recorded before normalization may differ
        // in case or in a default port only
        let recorded = crate::config::validate_origin(&p.file.relay).unwrap_or_else(|_| p.file.relay.clone());
        if r != recorded {
            return Err(fail(
                exit::USAGE,
                format!(
                    "This machine is paired through {}, not {r}. Unset SEALCTL_RELAY, or pair again: sealctl pair --relay {r}",
                    p.file.relay
                ),
            ));
        }
    }
    Ok(p)
}

/// Deletes the pairing.
pub fn forget() -> Result<()> {
    match std::fs::remove_file(paths::machine_file()?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

// ---------- machine facts ----------

fn output(cmd: &str, args: &[&str]) -> Option<String> {
    let out = crate::util::system_cmd(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// `$USER@` plus the full hostname.
pub fn default_name() -> String {
    let user = std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .or_else(|| output("id", &["-un"]))
        .unwrap_or_else(|| "user".into());
    let host = if cfg!(target_os = "macos") {
        output("scutil", &["--get", "HostName"])
            .or_else(|| output("scutil", &["--get", "LocalHostName"]).map(|h| format!("{h}.local")))
            .or_else(|| output("hostname", &[]))
    } else {
        output("hostname", &["-f"]).or_else(|| output("hostname", &[]))
    }
    .unwrap_or_else(|| "localhost".into());
    format!("{user}@{host}")
}

/// OS name and version: `macOS 15.2`, `Ubuntu 24.04`.
pub fn os_name() -> String {
    if cfg!(target_os = "macos") {
        return output("sw_vers", &["-productVersion"])
            .map(|v| format!("macOS {v}"))
            .unwrap_or_else(|| "macOS".into());
    }
    if let Ok(t) = std::fs::read_to_string("/etc/os-release") {
        let get = |k: &str| {
            t.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .map(|v| v.trim_matches('"').to_string())
        };
        if let Some(n) = get("PRETTY_NAME") {
            return n;
        }
        if let (Some(n), Some(v)) = (get("NAME"), get("VERSION_ID")) {
            return format!("{n} {v}");
        }
    }
    std::env::consts::OS.to_string()
}

/// Hardware model: `Mac15,3`, or the DMI product name.
pub fn model() -> Option<String> {
    if cfg!(target_os = "macos") {
        output("sysctl", &["-n", "hw.model"])
    } else {
        std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    .map(|s| s.chars().take(200).collect())
}

/// The hardware hint (protocol.md): from `IOPlatformUUID` or `/etc/machine-id`.
pub fn hint() -> Option<String> {
    let raw = if cfg!(target_os = "macos") {
        let out = output("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
        out.lines().find_map(|l| {
            let l = l.trim();
            l.strip_prefix("\"IOPlatformUUID\" = ")
                .map(|v| v.trim_matches('"').to_string())
        })?
    } else {
        std::fs::read_to_string("/etc/machine-id")
            .ok()?
            .trim()
            .to_string()
    };
    (!raw.is_empty()).then(|| sealctl_core::machine::hardware_hint(&raw))
}

/// Uses ssh-agent-lib-free base64url decoding for 32-byte keys from the wire.
pub fn decode_key32(text: &str) -> Option<[u8; 32]> {
    B64.decode(text).ok()?.try_into().ok()
}

/// base64url without padding.
pub fn b64u(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saving_an_older_copy_keeps_the_counters_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("machine.json");
        let keys = MachineKeys::generate().unwrap();
        let mut daemon = MachineFile::new(&keys, "m", "https://r.test", "p", "x").unwrap();
        let read = |p: &std::path::Path| -> MachineFile {
            serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
        };
        // a command reads the file, the daemon then sends statuses and saves
        daemon.save_at(&p).unwrap();
        let mut command = read(&p);
        daemon.status_seq = 1752;
        daemon.msg_seq = 40;
        daemon.save_at(&p).unwrap();
        // the command saves its older copy (a words change): the counters on disk stay
        command.previous_phone = Some("old".into());
        command.save_at(&p).unwrap();
        let disk = read(&p);
        assert_eq!((disk.status_seq, disk.msg_seq), (1752, 40));
        assert_eq!(disk.previous_phone.as_deref(), Some("old"));
        // and the daemon, counting on from the disk, never repeats a seq
        let mut stale = read(&p);
        stale.status_seq = 5;
        stale.take_counters_at(&p);
        assert_eq!(stale.status_seq, 1752);
    }

    #[test]
    fn counters_never_go_down_and_only_within_one_pairing() {
        let keys = MachineKeys::generate().unwrap();
        let mut daemon = MachineFile::new(&keys, "m", "https://r.test", "p", "x").unwrap();
        daemon.status_seq = 1752;
        daemon.msg_seq = 40;
        let copy = |f: &MachineFile| -> MachineFile {
            serde_json::from_value(serde_json::to_value(f).unwrap()).unwrap()
        };
        // a command that read the file earlier and saves its older copy
        let mut command = copy(&daemon);
        command.status_seq = 90;
        command.msg_seq = 41;
        command.take_counters_of(&daemon);
        assert_eq!((command.status_seq, command.msg_seq), (1752, 41));
        // another pairing's counters are not this one's
        let mut repaired = copy(&daemon);
        repaired.paired += 1;
        repaired.status_seq = 0;
        repaired.take_counters_of(&daemon);
        assert_eq!(repaired.status_seq, 0);
    }
}
