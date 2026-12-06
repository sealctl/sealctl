//! Encrypted volumes (SPEC 13) on derived keys: the passphrase is `hex(volume key)`, where the
//! volume key is `derive(root, "volume:<volume-id>", 16)` handed out by the phone. Passphrases
//! reach the OS tools through stdin only.

pub mod apfs;
pub mod boot;
pub mod luks;
pub mod sparsebundle;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sealctl_core::ids::IdFile;
use sealctl_core::wire::{ObjectFacts, RequestItem};
use sealctl_core::ObjectKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::exit::{self, fail};
use crate::paths;

/// Volume kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// macOS: encrypted APFS volume in an APFS container (default on macOS).
    #[serde(alias = "apfs-volume")]
    #[value(alias = "apfs-volume")]
    Apfs,
    /// macOS: encrypted APFS disk image in a sparse bundle folder (portable).
    Sparsebundle,
    /// Linux: LUKS2 container in a file, ext4 inside (default on Linux).
    Luks,
}

impl Kind {
    /// The default kind here.
    pub fn default_for_os() -> Kind {
        if cfg!(target_os = "macos") {
            Kind::Apfs
        } else {
            Kind::Luks
        }
    }

    /// `apfs`, `sparsebundle`, `luks`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Apfs => "apfs",
            Kind::Sparsebundle => "sparsebundle",
            Kind::Luks => "luks",
        }
    }

    /// `APFS`, `sparse bundle`, `LUKS`.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Apfs => "APFS",
            Kind::Sparsebundle => "sparse bundle",
            Kind::Luks => "LUKS",
        }
    }
}

/// A volume definition in `~/.config/sealctl/volumes/<name>.toml`. No secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: Kind,
    /// Image or container file (sparse bundle, LUKS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Volume id (UUID): input of the key derivation.
    #[serde(default)]
    pub id: String,
    /// Words fingerprint of the words that sealed it.
    #[serde(default)]
    pub words: String,
    /// `check(volume key)`.
    #[serde(default)]
    pub check: String,
    /// Where it is mounted.
    pub mountpoint: PathBuf,
    /// Not mounted when the session opens.
    #[serde(default)]
    pub manual: bool,
    /// A boot volume (SPEC 13.1): unlocked at boot by its system unit, never mounted by a
    /// session open nor closed by a lock.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub boot: bool,
    /// `user:group` given to the mountpoint root after each mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Octal mode given to the mountpoint root after each mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Per-kind operations. Passphrases arrive as bytes and are only written to a tool's stdin.
pub trait Backend {
    /// Creates the volume. `key_for(id)` gives the passphrase for a volume id; the backend
    /// decides the id (generated, or assigned by the OS) and stores it in `v.id`.
    fn create(
        &self,
        v: &mut Volume,
        size: &str,
        key_for: &mut dyn FnMut(&str) -> Result<Zeroizing<String>>,
    ) -> Result<Zeroizing<String>>;
    /// Reads the volume id from the (possibly locked) disk.
    fn read_id(&self, v: &Volume) -> Result<String>;
    /// Mounts with the passphrase.
    fn unlock(&self, v: &Volume, passphrase: &[u8]) -> Result<()>;
    /// Unmounts.
    fn lock(&self, v: &Volume, force: bool) -> Result<()>;
    /// Mounted?
    fn is_unlocked(&self, v: &Volume) -> Result<bool>;
    /// Mounted at its mount point, so its files are there. A sparse bundle or LUKS volume can
    /// be unlocked without that: attached or decrypted but not mounted (yet), or mounted
    /// elsewhere.
    fn is_mounted(&self, v: &Volume) -> Result<bool> {
        self.is_unlocked(v)
    }
    /// Attached (decrypted) with nothing mounted from it anywhere: nothing can be in use through
    /// it. Only a sparse bundle can tell this apart.
    fn is_attached_unmounted(&self, _v: &Volume) -> Result<bool> {
        Ok(false)
    }
    /// Replaces the passphrase.
    fn change_passphrase(&self, v: &Volume, old: &[u8], new: &[u8]) -> Result<()>;
    /// Destroys the encrypted data.
    fn destroy(&self, v: &Volume) -> Result<()>;
}

/// The backend of a kind.
pub fn backend(kind: Kind) -> Box<dyn Backend> {
    match kind {
        Kind::Sparsebundle => Box::new(sparsebundle::Sparsebundle),
        Kind::Apfs => Box::new(apfs::ApfsVolume),
        Kind::Luks => Box::new(luks::Luks),
    }
}

/// Letters, digits, `-` and `_`, at most 40.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 40
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(fail(
            exit::USAGE,
            "Volume names may contain letters, digits, - and _ (at most 40).",
        ));
    }
    Ok(())
}

impl Volume {
    fn config_file_for(name: &str) -> Result<PathBuf> {
        Ok(paths::volumes_dir()?.join(format!("{name}.toml")))
    }

    /// Loads a definition (exit 9 when unknown).
    pub fn load(name: &str) -> Result<Volume> {
        validate_name(name)?;
        let p = Self::config_file_for(name)?;
        let text = fs::read_to_string(&p).map_err(|_| fail(exit::NOT_FOUND, format!("No volume {name}.")))?;
        let v: Volume = toml::from_str(&text).with_context(|| format!("reading {}", p.display()))?;
        if v.words.is_empty() {
            return Err(fail(
                exit::WRONG_KEY,
                format!("{} names no words: not a sealctl volume.", p.display()),
            ));
        }
        Ok(v)
    }

    /// Saves the definition.
    pub fn save(&self) -> Result<()> {
        paths::ensure_private_dir(&paths::volumes_dir()?)?;
        paths::write_private(
            &Self::config_file_for(&self.name)?,
            toml::to_string_pretty(self)?.as_bytes(),
        )
    }

    /// Every 0.7 definition, by name.
    pub fn list() -> Result<Vec<Volume>> {
        let Ok(rd) = fs::read_dir(paths::volumes_dir()?) else {
            return Ok(vec![]);
        };
        let mut v: Vec<Volume> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .filter_map(|p| {
                fs::read_to_string(&p)
                    .ok()
                    .and_then(|t| toml::from_str::<Volume>(&t).ok())
            })
            .filter(|v| !v.words.is_empty())
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }

    /// The [`crate::util::object_lock`] of this volume, held while a long operation changes
    /// its passphrase or copies it.
    pub fn lock(&self) -> Result<crate::util::ObjectLock> {
        lock_target(
            self.kind,
            self.path.as_deref(),
            &self.id,
            &format!("Volume {}", self.name),
        )
    }

    /// [`Volume::lock`], waiting up to `max` for the command that holds it.
    pub fn lock_wait(&self, max: std::time::Duration) -> Result<crate::util::ObjectLock> {
        let name = self.name.clone();
        crate::util::object_lock_wait(
            &target_key(self.kind, self.path.as_deref(), &self.id),
            &format!("Volume {}", self.name),
            max,
            &mut || eprintln!("Waiting for another sealctl command on volume {name}..."),
        )
    }

    /// Mounted when the session opens and closed when it locks: neither `--manual` nor a boot
    /// volume (SPEC 13, 13.1).
    pub fn auto(&self) -> bool {
        !self.manual && !self.boot
    }

    /// Mounted? A state that cannot be read counts as closed; [`Volume::check_open`] says so.
    pub fn is_open(&self) -> bool {
        self.check_open().unwrap_or(false)
    }

    /// Mounted, or an error when the state cannot be read (`hdiutil info` failing).
    pub fn check_open(&self) -> Result<bool> {
        backend(self.kind)
            .is_unlocked(self)
            .with_context(|| format!("Volume {} could not be checked", self.name))
    }

    /// Mounted at its mount point ([`Backend::is_mounted`]).
    pub fn is_mounted(&self) -> bool {
        backend(self.kind).is_mounted(self).unwrap_or(false)
    }

    /// The `keys` item for its key.
    pub fn request_item(&self) -> RequestItem {
        RequestItem {
            purpose: "volume".into(),
            id: self.id.clone(),
            words: Some(self.words.clone()),
            check: Some(self.check.clone()),
            object: Some(self.facts()),
        }
    }

    fn facts(&self) -> ObjectFacts {
        let path = match &self.path {
            Some(p) => paths::tilde(p),
            None => self.id.clone(),
        };
        let size = self.path.as_ref().map(|p| dir_size(p)).unwrap_or(0);
        ObjectFacts {
            kind: "volume".into(),
            path,
            size,
        }
    }

    /// Checks a key against the definition (exit 10).
    pub fn check_key(&self, key: &ObjectKey) -> Result<()> {
        if key.check() != self.check {
            return Err(fail(
                exit::WRONG_KEY,
                format!("The key does not open volume {} (check mismatch).", self.name),
            ));
        }
        Ok(())
    }

    /// The `.id` object for this volume.
    pub fn id_file(&self) -> IdFile {
        IdFile {
            sealctl: 1,
            kind: "volume".into(),
            id: self.id.clone(),
            words: self.words.clone(),
            check: self.check.clone(),
            created: crate::clock::utc_rfc3339(jiff::Timestamp::now()),
            format: None,
            own: None,
            volume: Some(self.kind.as_str().into()),
        }
    }
}

fn dir_size(p: &Path) -> u64 {
    let Ok(m) = fs::metadata(p) else { return 0 };
    if !m.is_dir() {
        return m.len();
    }
    fs::read_dir(p)
        .map(|rd| rd.flatten().map(|e| dir_size(&e.path())).sum())
        .unwrap_or(0)
}

/// What `volume create` needs.
pub struct CreateOpts {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: Kind,
    /// Size, e.g. `50g`.
    pub size: String,
    /// Image path.
    pub path: Option<PathBuf>,
    /// APFS container.
    pub container: Option<String>,
    /// Mount point.
    pub mountpoint: Option<PathBuf>,
    /// `--manual`.
    pub manual: bool,
    /// `--owner user:group` for the mountpoint root.
    pub owner: Option<String>,
    /// `--mode` for the mountpoint root.
    pub mode: Option<String>,
}

fn default_vault_dir() -> Result<PathBuf> {
    Ok(paths::home()?.join("Vaults"))
}

/// The default mount point of a kind.
pub fn default_mountpoint(kind: Kind, name: &str) -> Result<PathBuf> {
    Ok(match kind {
        Kind::Luks => default_vault_dir()?.join(name),
        _ => PathBuf::from("/Volumes").join(name),
    })
}

/// A key handed out for a new object: the key and the words fingerprint that made it.
pub type NewKey<'a> = dyn FnMut(&RequestItem) -> Result<(ObjectKey, String)> + 'a;

/// Creates a volume with a key from `new_key`, then mounts it with that key.
pub fn create(opts: CreateOpts, new_key: &mut NewKey<'_>) -> Result<Volume> {
    validate_name(&opts.name)?;
    let _name = lock_name(&opts.name)?;
    if Volume::config_file_for(&opts.name)?.exists() {
        return Err(fail(exit::USAGE, format!("Volume {} exists already.", opts.name)));
    }
    let path = match opts.kind {
        Kind::Sparsebundle => Some(
            opts.path
                .clone()
                .unwrap_or(default_vault_dir()?.join(format!("{}.sparsebundle", opts.name))),
        ),
        Kind::Luks => Some(
            opts.path
                .clone()
                .unwrap_or(default_vault_dir()?.join(format!("{}.luks", opts.name))),
        ),
        Kind::Apfs => None,
    };
    if let Some(p) = &path {
        if p.exists() {
            return Err(fail(exit::USAGE, format!("{} exists already.", p.display())));
        }
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
    }
    let mountpoint = match opts.mountpoint {
        Some(m) => m,
        None => default_mountpoint(opts.kind, &opts.name)?,
    };
    let mut vol = Volume {
        name: opts.name.clone(),
        kind: opts.kind,
        path,
        id: opts.container.clone().unwrap_or_default(),
        words: String::new(),
        check: String::new(),
        mountpoint,
        manual: opts.manual,
        boot: false,
        owner: opts.owner.clone(),
        mode: opts.mode.clone(),
    };
    let be = backend(vol.kind);
    let mut got: Option<(String, String)> = None;
    let facts_path = vol.path.as_ref().map(|p| paths::tilde(p)).unwrap_or_default();
    let mut key_for = |id: &str| -> Result<Zeroizing<String>> {
        let id = id.to_lowercase();
        let item = RequestItem {
            purpose: "volume".into(),
            id: id.clone(),
            words: None,
            check: None,
            object: Some(ObjectFacts {
                kind: "volume".into(),
                path: if facts_path.is_empty() {
                    id.clone()
                } else {
                    facts_path.clone()
                },
                size: 0,
            }),
        };
        let (key, words) = new_key(&item)?;
        got = Some((words, key.check()));
        Ok(key.hex())
    };
    let pass = be.create(&mut vol, &opts.size, &mut key_for)?;
    let (words, check) = got.context("no key was asked for")?;
    vol.id = vol.id.to_lowercase();
    vol.words = words;
    vol.check = check;
    // the definition first: the volume exists now, and without it a failed marker would leave
    // a volume sealctl does not know (and a rerun would make a second one)
    vol.save()?;
    write_marker(&vol).with_context(|| {
        format!(
            "volume {} was created and saved, but writing its words marker failed",
            vol.name
        )
    })?;
    be.unlock(&vol, pass.as_bytes())
        .context("mounting the new volume with its key")?;
    write_inner_id(&vol);
    Ok(vol)
}

/// The words marker readable while locked: `sealctl.id` in a sparse bundle, the APFS hint, the
/// LUKS2 token.
pub fn write_marker(vol: &Volume) -> Result<()> {
    match vol.kind {
        Kind::Sparsebundle => sparsebundle::write_id(vol, &vol.id_file().to_json()),
        Kind::Apfs => apfs::set_hint(vol, &format!("sealctl {}", vol.words)),
        Kind::Luks => luks::import_token(vol, &vol.id_file()),
    }
}

/// `<mount>/.sealctl/volume.id`, once mounted (best effort: the top folder may be root's).
pub fn write_inner_id(vol: &Volume) {
    let dir = vol.mountpoint.join(".sealctl");
    if fs::create_dir_all(&dir).is_ok() {
        let _ = paths::write_mode(&dir.join("volume.id"), vol.id_file().to_json().as_bytes(), 0o644);
    }
}

/// Mounts a volume with its key (checked against the definition first). `wait`: how long to
/// wait for another command holding the volume (`volume open` waits; the daemon mounting a
/// session's volumes does not, so a session never waits on a long change of one).
pub fn open_with(vol: &Volume, key: &ObjectKey, wait: Option<std::time::Duration>) -> Result<()> {
    vol.check_key(key)?;
    // never while a seal, unseal, rewrap or re-encryption changes it
    let be = backend(vol.kind);
    let _lock = match vol.lock() {
        Ok(l) => l,
        // another open (the daemon mounting the session's volumes) may have it mounted by now;
        // a mount takes seconds, a change of the volume longer. Attached is not enough: the
        // other open may not have mounted it yet
        Err(e) if exit::code_of(&e) == exit::BUSY => {
            if be.is_mounted(vol).unwrap_or(false) {
                return Ok(());
            }
            match wait {
                Some(max) => vol.lock_wait(max)?,
                None => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };
    if be.is_unlocked(vol)? {
        if be.is_mounted(vol)? {
            return Ok(());
        }
        if !be.is_attached_unmounted(vol)? {
            // no open is under way (this command holds the lock): mounted somewhere else, or
            // decrypted but not mounted
            return Err(exit::fail(
                exit::ERROR,
                format!(
                    "Volume {} is open but not mounted at {}. Close it (sealctl volume close {}), then open it again.",
                    vol.name,
                    vol.mountpoint.display(),
                    vol.name
                ),
            ));
        }
        // attached with nothing mounted anywhere (a key check that could not detach, a mount
        // that did not finish): nothing is in use through it, so it is detached and opened as
        // usual
        be.lock(vol, false)?;
    }
    be.unlock(vol, key.hex().as_bytes())?;
    write_inner_id(vol);
    Ok(())
}

/// The process holding files open under a mount point: `(name, pid)`.
pub fn holder(mountpoint: &Path) -> Option<(String, u64)> {
    if cfg!(target_os = "macos") {
        let out = crate::util::system_cmd("lsof")
            .args(["-F", "pcn"])
            .arg(mountpoint)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let pid = text.lines().find_map(|l| l.strip_prefix('p'))?.parse().ok()?;
        let cmd = text.lines().find_map(|l| l.strip_prefix('c'))?.to_string();
        Some((cmd, pid))
    } else {
        let out = crate::util::system_cmd("fuser")
            .arg("-vm")
            .arg(mountpoint)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stderr);
        text.lines().skip(1).find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let pid = f.iter().find_map(|x| x.parse::<u64>().ok())?;
            Some((f.last()?.to_string(), pid))
        })
    }
}

/// How long an unmount refused while no process of the user's has files open on the volume is
/// tried again before the volume counts as busy (SPEC 6.5 step 3). Just after a mount, a write
/// or a backup reading it, macOS services (Spotlight, fseventsd, file scanning) can hold a
/// volume for some seconds, longer than a backend's own quick tries; they let go by themselves,
/// and `lsof` run as the user cannot name them.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(10);

/// Unmounts; a busy volume names the process holding it (exit 11). A refusal that names a
/// process, or after which the volume's state cannot be read, is reported at once; one that
/// names none is tried again for up to `SETTLE`.
/// Callers in the daemon run this off its async threads.
pub fn close(vol: &Volume, force: bool) -> Result<()> {
    let be = backend(vol.kind);
    if !vol.check_open()? {
        return Ok(());
    }
    let until = std::time::Instant::now() + SETTLE;
    let mut pause = std::time::Duration::from_millis(500);
    loop {
        let Err(e) = be.lock(vol, force) else {
            return Ok(());
        };
        if let Some((p, pid)) = holder(&vol.mountpoint) {
            return Err(fail(
                exit::BUSY,
                format!("Volume {} is busy: {p} (pid {pid}) has files open.", vol.name),
            ));
        }
        // a state that cannot be read is reported at once, as before (SPEC 6.5 step 3)
        match be.is_unlocked(vol) {
            Ok(false) => return Ok(()),
            Ok(true) if !force && std::time::Instant::now() + pause <= until => {}
            _ => return Err(fail(exit::BUSY, format!("Volume {} is busy: {e:#}", vol.name))),
        }
        log::info!(
            "{}: unmount refused with no process named, trying again: {e:#}",
            vol.name
        );
        std::thread::sleep(pause);
        pause = (pause * 2).min(std::time::Duration::from_secs(2));
    }
}

/// Forgets a definition; with `delete_data` also destroys the data.
pub fn remove(name: &str, delete_data: bool) -> Result<()> {
    let vol = Volume::load(name)?;
    if vol.is_open() {
        bail!("close {name} first: sealctl volume close {name}");
    }
    if delete_data {
        backend(vol.kind).destroy(&vol)?;
    }
    let _ = fs::remove_file(Volume::config_file_for(name)?);
    Ok(())
}

/// Reads the words marker and id of an existing sealctl volume (for `volume import`).
pub fn read_marker(kind: Kind, target: &str) -> Result<Option<IdFile>> {
    match kind {
        Kind::Sparsebundle => {
            let p = Path::new(target).join("sealctl.id");
            match fs::read_to_string(&p) {
                Ok(t) => match sealctl_core::ids::IdFile::parse(&t) {
                    Ok(f) => Ok(Some(f)),
                    Err(_) => Ok(None),
                },
                Err(_) => Ok(None),
            }
        }
        _ => Ok(None),
    }
}

/// The [`crate::util::object_lock`] of a volume name, held from the check that it is free to the
/// saved definition (`volume create`, `seal volume`).
pub fn lock_name(name: &str) -> Result<crate::util::ObjectLock> {
    crate::util::object_lock(&format!("volume-name:{name}"), &format!("Volume {name}"))
}

/// The [`crate::util::object_lock`] of a volume target: its image or container file, or an APFS
/// volume's UUID.
pub fn lock_target(kind: Kind, path: Option<&Path>, id: &str, what: &str) -> Result<crate::util::ObjectLock> {
    crate::util::object_lock(&target_key(kind, path, id), what)
}

fn target_key(kind: Kind, path: Option<&Path>, id: &str) -> String {
    match path {
        Some(p) if kind != Kind::Apfs => crate::util::path_key(p),
        _ => format!("apfs:{}", id.to_lowercase()),
    }
}

/// Compares paths after resolving symlinks (macOS reports `/private/var/…` for `/var/…`).
pub fn same_path(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    !a.as_os_str().is_empty() && (a == b || canon(a) == canon(b))
}
