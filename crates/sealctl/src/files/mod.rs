//! Secret files (SPEC 28.2): a tool that reads its credential only from a path gets it from a
//! named pipe (FIFO) at that path, which the daemon writes the value into when an allowed program
//! opens it, after approval. This module holds `files.toml`, the catalogue of known paths, the
//! checks on paths and folders, and making the pipe; [`reader`] finds and judges the program that
//! opened a pipe; [`cmd`] is `sealctl file …`. The daemon's side is `daemon::files`.

pub mod cmd;
pub mod reader;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::exit::{self, fail};
use crate::paths;

/// The largest file sealctl seals and serves.
pub const MAX_SIZE: u64 = 64 * 1024;

/// One served path in `files.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The absolute path of the pipe.
    pub path: PathBuf,
    /// The store secret whose value it serves.
    pub secret: String,
    /// Programs that may read it: an executable's name, or a full path (SPEC 28.2).
    #[serde(default)]
    pub readers: Vec<String>,
    /// Any program may read it, outside an agent (`--any-reader`).
    #[serde(default)]
    pub any_reader: bool,
    /// Every read asks the phone (the secret has its own approval).
    #[serde(default)]
    pub every_use: bool,
}

impl Entry {
    /// `every use` or `session`, as `file ls` shows it.
    pub fn approval(&self) -> &'static str {
        if self.every_use {
            "every use"
        } else {
            "session"
        }
    }

    /// The readers as `file ls` shows them.
    pub fn readers_text(&self) -> String {
        let mut r = self.readers.join(", ");
        if self.any_reader {
            if !r.is_empty() {
                r.push_str(", ");
            }
            r.push_str("any program outside an agent");
        }
        r
    }
}

/// `files.toml` (0600, config folder): machine configuration, not part of recovery.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Files {
    #[serde(default, rename = "file")]
    pub files: Vec<Entry>,
}

impl Files {
    /// Reads `files.toml`; missing means no served paths.
    pub fn load() -> Result<Files> {
        let p = paths::files_file()?;
        match std::fs::read_to_string(&p) {
            Ok(t) => toml::from_str(&t).with_context(|| format!("reading {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Files::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    /// Writes `files.toml` (0600).
    pub fn save(&self) -> Result<()> {
        paths::ensure_private_dir(&paths::config_dir()?)?;
        paths::write_private(&paths::files_file()?, toml::to_string_pretty(self)?.as_bytes())
    }

    /// The entry for `path`.
    pub fn get(&self, path: &Path) -> Option<&Entry> {
        self.files.iter().find(|e| e.path == path)
    }

    /// Adds `e`, in place of an entry for the same path.
    pub fn set(&mut self, e: Entry) {
        match self.files.iter_mut().find(|x| x.path == e.path) {
            Some(x) => *x = e,
            None => self.files.push(e),
        }
    }

    /// Removes the entry for `path`.
    pub fn remove(&mut self, path: &Path) -> Option<Entry> {
        let i = self.files.iter().position(|e| e.path == path)?;
        Some(self.files.remove(i))
    }
}

/// What the catalogue (SPEC 28.3) knows about a path: the secret's name, its readers and its
/// default approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub secret: String,
    pub readers: Vec<String>,
    pub every_use: bool,
}

/// The catalogue entry for `path` (absolute), if the path is one sealctl knows: cloudflared's
/// certificate `~/.cloudflared/cert.pem` (every use: it manages the whole account and does not
/// expire) and its tunnel credentials `~/.cloudflared/<tunnel id>.json` (per session).
/// `scan` and `creds` will read the same table.
pub fn catalogue(path: &Path) -> Option<Known> {
    let home = paths::home().ok()?;
    catalogue_in(&home, path)
}

fn catalogue_in(home: &Path, path: &Path) -> Option<Known> {
    let rest = path.strip_prefix(home).ok()?;
    let mut parts = rest.components().map(|c| c.as_os_str().to_str());
    let (Some(Some(".cloudflared")), Some(Some(file)), None) = (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let cloudflared = vec!["cloudflared".to_string()];
    if file == "cert.pem" {
        return Some(Known {
            secret: "cloudflare/cert-pem".into(),
            readers: cloudflared,
            every_use: true,
        });
    }
    let id = file.strip_suffix(".json")?;
    is_uuid(id).then(|| Known {
        secret: format!("cloudflare/tunnel-{}", id.to_ascii_lowercase()),
        readers: cloudflared,
        every_use: false,
    })
}

/// A tunnel id: a UUID in its usual text form.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// The secret a path is sealed as when neither the catalogue nor `--secret` names one:
/// `file/<path under home, / as ->`, leading dots dropped (`~/.netrc` → `file/netrc`); a path
/// outside home counts from `/`.
pub fn default_secret(path: &Path) -> String {
    let home = paths::home().unwrap_or_default();
    default_secret_in(&home, path)
}

fn default_secret_in(home: &Path, path: &Path) -> String {
    let rest = path.strip_prefix(home).unwrap_or(path);
    let parts: Vec<String> = rest
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy()),
            _ => None,
        })
        .map(|s| {
            s.trim_start_matches('.')
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "-_.@+".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .collect();
    format!("file/{}", parts.join("-"))
}

/// `p` as an absolute path: `~` expanded, a relative path taken from the working folder, `.`
/// and `..` resolved by name. Symbolic links are not followed: the path is where the pipe goes.
pub fn absolute(p: &Path) -> Result<PathBuf> {
    let p = paths::expand(&p.to_string_lossy())?;
    let p = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    Ok(out)
}

/// What is at a served path.
#[derive(Debug)]
pub enum Found {
    Missing,
    /// A regular file.
    Plain(std::fs::Metadata),
    /// A pipe owned by this user, 0600: sealctl's (dev, inode).
    Pipe(u64, u64),
    /// Anything else, in words: `a symbolic link`, `a pipe of another user`, ….
    Other(&'static str),
}

/// What is at `path`, without following a symbolic link.
pub fn look(path: &Path) -> Result<Found> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Found::Missing),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let me = nix::unistd::getuid().as_raw();
    let ft = m.file_type();
    Ok(if ft.is_symlink() {
        Found::Other("a symbolic link")
    } else if ft.is_file() {
        Found::Plain(m)
    } else if ft.is_fifo() && m.uid() == me && m.mode() & 0o777 == 0o600 {
        Found::Pipe(m.dev(), m.ino())
    } else if ft.is_fifo() {
        Found::Other("a pipe that is not sealctl's")
    } else if ft.is_dir() {
        Found::Other("a folder")
    } else {
        Found::Other("not a plain file")
    })
}

/// Refuses a path in a folder that others can write (they could put another file or pipe in
/// its place), or one that belongs to another user. Exit 2.
pub fn check_folder(path: &Path) -> Result<()> {
    let dir = path.parent().context("a path without a folder")?;
    let m = std::fs::metadata(dir).map_err(|e| {
        fail(
            exit::USAGE,
            format!("Cannot use the folder {}: {e}", paths::tilde(dir)),
        )
    })?;
    let me = nix::unistd::getuid().as_raw();
    if m.uid() != me && m.uid() != 0 {
        return Err(fail(
            exit::USAGE,
            format!("{} belongs to another user.", paths::tilde(dir)),
        ));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Err(fail(
            exit::USAGE,
            format!(
                "Others can write the folder {}. Use a path in a folder only you can write.",
                paths::tilde(dir)
            ),
        ));
    }
    Ok(())
}

/// Puts sealctl's pipe at `path` (which must not exist): 0600, owned by the user. Returns its
/// (dev, inode).
pub fn make_pipe(path: &Path) -> Result<(u64, u64)> {
    check_folder(path)?;
    nix::unistd::mkfifo(path, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .with_context(|| format!("making the pipe {}", paths::tilde(path)))?;
    // the umask may have taken bits away; never added any
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    match look(path)? {
        Found::Pipe(dev, ino) => Ok((dev, ino)),
        _ => Err(fail(
            exit::ERROR,
            format!("{} changed while sealctl made its pipe.", paths::tilde(path)),
        )),
    }
}

/// Removes sealctl's pipe at `path`, if it is there.
pub fn remove_pipe(path: &Path) -> Result<()> {
    if let Found::Pipe(..) = look(path)? {
        std::fs::remove_file(path).with_context(|| format!("removing {}", paths::tilde(path)))?;
    }
    Ok(())
}

/// Reads a plain file to seal: refuses a symbolic link, a file of another user, and one over
/// [`MAX_SIZE`]. Exit 2.
pub fn read_plain(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let shown = paths::tilde(path);
    match look(path)? {
        Found::Plain(m) => {
            if m.uid() != nix::unistd::getuid().as_raw() {
                return Err(fail(exit::USAGE, format!("{shown} belongs to another user.")));
            }
            if m.len() > MAX_SIZE {
                return Err(too_big(&shown));
            }
        }
        Found::Missing => return Err(fail(exit::NOT_FOUND, format!("{shown} does not exist."))),
        Found::Pipe(..) => return Err(fail(exit::USAGE, format!("{shown} is sealctl's pipe already."))),
        Found::Other(what) => return Err(fail(exit::USAGE, format!("{shown} is {what}."))),
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .with_context(|| format!("reading {shown}"))?;
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    f.take(MAX_SIZE + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SIZE {
        return Err(too_big(&shown));
    }
    Ok(buf)
}

fn too_big(shown: &str) -> anyhow::Error {
    fail(
        exit::USAGE,
        format!("{shown} is over 64 KiB; sealctl serves smaller files only."),
    )
}

/// Overwrites the plain file at `path` with zeros, to its length, then removes it.
/// Overwrites the file with zeros and removes it, only while it still holds `sealed`, the bytes
/// that were sealed: a tool that wrote a newer file meanwhile (during the phone's approval) keeps
/// it.
pub fn zero_and_remove_sealed(path: &Path, sealed: &[u8]) -> Result<()> {
    let now = read_plain(path)?;
    if now.as_slice() != sealed {
        return Err(fail(
            exit::ERROR,
            format!(
                "{} changed while sealctl sealed it; it is left as it is. Run the command again.",
                paths::tilde(path)
            ),
        ));
    }
    zero_and_remove(path)
}

pub fn zero_and_remove(path: &Path) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .with_context(|| format!("overwriting {}", paths::tilde(path)))?;
    let len = f.metadata()?.len();
    let zeros = vec![0u8; 8192];
    let mut left = len;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    f.sync_all()?;
    drop(f);
    std::fs::remove_file(path).with_context(|| format!("removing {}", paths::tilde(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalogue_knows_cloudflared() {
        let home = Path::new("/home/u");
        let cert = catalogue_in(home, Path::new("/home/u/.cloudflared/cert.pem")).unwrap();
        assert_eq!(cert.secret, "cloudflare/cert-pem");
        assert_eq!(cert.readers, ["cloudflared"]);
        assert!(cert.every_use);
        let t = catalogue_in(
            home,
            Path::new("/home/u/.cloudflared/6FF42AE2-765D-4adf-8112-31c55c1551ef.json"),
        )
        .unwrap();
        assert_eq!(t.secret, "cloudflare/tunnel-6ff42ae2-765d-4adf-8112-31c55c1551ef");
        assert!(!t.every_use);
        for other in [
            "/home/u/.cloudflared/config.yml",
            "/home/u/.cloudflared/x.json",
            "/home/u/.cloudflared/sub/cert.pem",
            "/home/v/.cloudflared/cert.pem",
            "/home/u/cert.pem",
        ] {
            assert!(catalogue_in(home, Path::new(other)).is_none(), "{other}");
        }
    }

    #[test]
    fn default_names_come_from_the_path() {
        let home = Path::new("/home/u");
        let n = |p: &str| default_secret_in(home, Path::new(p));
        assert_eq!(n("/home/u/.netrc"), "file/netrc");
        assert_eq!(n("/home/u/.config/acme/key.pem"), "file/config-acme-key.pem");
        assert_eq!(n("/home/u/my keys/a b.json"), "file/my_keys-a_b.json");
        assert_eq!(n("/etc/app/token"), "file/etc-app-token");
        for p in ["/home/u/.netrc", "/home/u/.config/acme/key.pem", "/etc/app/token"] {
            assert!(sealctl_core::sealed::is_valid_name(&n(p)), "{p}");
        }
    }

    #[test]
    fn files_toml_round_trips() {
        let f = Files {
            files: vec![Entry {
                path: "/home/u/.cloudflared/cert.pem".into(),
                secret: "cloudflare/cert-pem".into(),
                readers: vec!["cloudflared".into()],
                any_reader: false,
                every_use: true,
            }],
        };
        let text = toml::to_string_pretty(&f).unwrap();
        assert!(text.contains("[[file]]"), "{text}");
        assert_eq!(toml::from_str::<Files>(&text).unwrap(), f);
        // readers and flags may be left out
        let min: Files = toml::from_str("[[file]]\npath = \"/p\"\nsecret = \"file/p\"\n").unwrap();
        assert!(min.files[0].readers.is_empty() && !min.files[0].any_reader && !min.files[0].every_use);
    }

    #[test]
    fn paths_are_made_absolute_by_name() {
        let a = absolute(Path::new("/a/b/../c/./d")).unwrap();
        assert_eq!(a, Path::new("/a/c/d"));
    }

    #[test]
    fn a_folder_others_can_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            exit::code_of(&check_folder(&open.join("f")).unwrap_err()),
            exit::USAGE
        );
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
        check_folder(&open.join("f")).unwrap();
        // a pipe made there is sealctl's; a second one is refused
        let p = open.join("f");
        let (_, ino) = make_pipe(&p).unwrap();
        assert!(matches!(look(&p).unwrap(), Found::Pipe(_, i) if i == ino));
        assert!(make_pipe(&p).is_err());
        remove_pipe(&p).unwrap();
        assert!(matches!(look(&p).unwrap(), Found::Missing));
        std::os::unix::fs::symlink("/etc/hosts", &p).unwrap();
        assert!(matches!(look(&p).unwrap(), Found::Other(_)));
        assert_eq!(exit::code_of(&read_plain(&p).unwrap_err()), exit::USAGE);
    }

    #[test]
    fn a_plain_file_is_read_then_zeroed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c");
        std::fs::write(&p, b"dummy value").unwrap();
        assert_eq!(read_plain(&p).unwrap().as_slice(), b"dummy value");
        zero_and_remove(&p).unwrap();
        assert!(!p.exists());
        std::fs::write(&p, vec![b'x'; MAX_SIZE as usize + 1]).unwrap();
        assert_eq!(exit::code_of(&read_plain(&p).unwrap_err()), exit::USAGE);
    }
}
