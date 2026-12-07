//! The program that opened a served pipe (SPEC 28.2): the user's processes that hold it open for
//! reading or writing (macOS `proc_listpids`, `PROC_PIDLISTFDS` and `PROC_PIDFDVNODEPATHINFO`; Linux
//! `/proc/<pid>/fd`), whether one of them is a reader on the path's list, judged by the
//! executable as in SPEC 10.6, and the trimmed text the card, the notification and the usage log
//! show for it.
//!
//! Like the helpers' parent-process check, this is a check on the process list, not a boundary
//! against code running as the user (docs/threat-model.md).

use std::path::Path;

use crate::caller::Proc;

/// A process that holds a file open: whether any of its descriptors reads it, and any writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    pub pid: i32,
    pub reads: bool,
    pub writes: bool,
}

/// The pids of this user's processes, other than `except`, that hold the pipe `(dev, ino)` open
/// for reading.
pub fn holders(dev: u64, ino: u64, except: i32) -> Vec<i32> {
    holding(dev, ino, except)
        .into_iter()
        .filter(|h| h.reads)
        .map(|h| h.pid)
        .collect()
}

/// The pids of this user's processes, other than `except`, that hold the pipe `(dev, ino)` open
/// for writing only (a program writing to it, not a reader).
pub fn writers(dev: u64, ino: u64, except: i32) -> Vec<i32> {
    holding(dev, ino, except)
        .into_iter()
        .filter(|h| h.writes && !h.reads)
        .map(|h| h.pid)
        .collect()
}

/// This user's processes, other than `except`, that hold the file `(dev, ino)` open, and how.
#[cfg(target_os = "linux")]
pub fn holding(dev: u64, ino: u64, except: i32) -> Vec<Holder> {
    use std::os::unix::fs::MetadataExt;
    let me = nix::unistd::getuid().as_raw();
    let mut out = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return out;
    };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if pid == except || !p.metadata().is_ok_and(|m| m.uid() == me) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        let mut h = Holder {
            pid,
            reads: false,
            writes: false,
        };
        for fd in fds.flatten() {
            // the link's target: the file itself
            if !std::fs::metadata(fd.path()).is_ok_and(|m| m.dev() == dev && m.ino() == ino) {
                continue;
            }
            // `flags:` in octal: 0 read-only, 1 write-only, 2 both; unknown counts as a reader
            let info =
                std::fs::read_to_string(p.path().join("fdinfo").join(fd.file_name())).unwrap_or_default();
            let flags = info
                .lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|f| u32::from_str_radix(f.trim(), 8).ok());
            h.reads |= flags.is_none_or(|f| f & 0o3 != 0o1);
            h.writes |= flags.is_some_and(|f| f & 0o3 != 0o0);
        }
        if h.reads || h.writes {
            out.push(h);
        }
    }
    out
}

/// `sys/proc_info.h` `struct proc_fileinfo`.
#[cfg(target_os = "macos")]
#[repr(C)]
#[allow(dead_code)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

/// `sys/proc_info.h` `struct vnode_fdinfowithpath`.
#[cfg(target_os = "macos")]
#[repr(C)]
struct VnodeFdInfoWithPath {
    pfi: ProcFileInfo,
    pvip: libc::vnode_info_path,
}

/// This user's processes, other than `except`, that hold the file `(dev, ino)` open, and how.
#[cfg(target_os = "macos")]
pub fn holding(dev: u64, ino: u64, except: i32) -> Vec<Holder> {
    use std::ffi::c_void;
    use std::mem::{size_of, MaybeUninit};
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDVNODEPATHINFO: i32 = 2;
    const FREAD: u32 = 1;
    const FWRITE: u32 = 2;
    let uid = nix::unistd::getuid().as_raw();
    // SAFETY: a null buffer asks for the size only.
    let need = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return Vec::new();
    }
    // room for processes started meanwhile
    let mut pids = vec![0i32; need as usize / size_of::<i32>() + 64];
    // SAFETY: `pids` holds the given number of bytes.
    let n = unsafe {
        libc::proc_listpids(
            PROC_UID_ONLY,
            uid,
            pids.as_mut_ptr() as *mut c_void,
            (pids.len() * size_of::<i32>()) as i32,
        )
    };
    if n <= 0 {
        return Vec::new();
    }
    pids.truncate(n as usize / size_of::<i32>());
    let mut out = Vec::new();
    for pid in pids.into_iter().filter(|p| *p > 0 && *p != except) {
        // SAFETY: a null buffer asks for the size only.
        let need = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if need <= 0 {
            continue;
        }
        let mut fds: Vec<libc::proc_fdinfo> = (0..need as usize / size_of::<libc::proc_fdinfo>() + 16)
            .map(|_| libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            })
            .collect();
        // SAFETY: `fds` holds the given number of bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut c_void,
                (fds.len() * size_of::<libc::proc_fdinfo>()) as i32,
            )
        };
        if n <= 0 {
            continue;
        }
        fds.truncate(n as usize / size_of::<libc::proc_fdinfo>());
        let mut h = Holder {
            pid,
            reads: false,
            writes: false,
        };
        for f in fds
            .iter()
            .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_VNODE as u32)
        {
            let flags = {
                let mut info = MaybeUninit::<VnodeFdInfoWithPath>::zeroed();
                let size = size_of::<VnodeFdInfoWithPath>() as i32;
                // SAFETY: the buffer is a zeroed vnode_fdinfowithpath of exactly `size` bytes.
                let r = unsafe {
                    libc::proc_pidfdinfo(
                        pid,
                        f.proc_fd,
                        PROC_PIDFDVNODEPATHINFO,
                        info.as_mut_ptr() as *mut c_void,
                        size,
                    )
                };
                if r != size {
                    continue;
                }
                // SAFETY: proc_pidfdinfo filled all `size` bytes.
                let info = unsafe { info.assume_init() };
                let st = &info.pvip.vip_vi.vi_stat;
                // `st_dev` is a 32-bit dev_t on macOS
                if st.vst_dev != dev as u32 || st.vst_ino != ino {
                    continue;
                }
                info.pfi.fi_openflags
            };
            h.reads |= flags & FREAD != 0;
            h.writes |= flags & FWRITE != 0;
        }
        if h.reads || h.writes {
            out.push(h);
        }
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn holding(_dev: u64, _ino: u64, _except: i32) -> Vec<Holder> {
    Vec::new()
}

/// Programs that run a script named by their first argument: the reader is then the script
/// (`python3 /usr/local/bin/twine upload`), as for AWS CLI v1 in SPEC 10.6.
pub(crate) fn is_interpreter(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let n = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        n,
        "python"
            | "pypy"
            | "node"
            | "nodejs"
            | "ruby"
            | "perl"
            | "php"
            | "bun"
            | "deno"
            | "sh"
            | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "mksh"
            | "ash"
    )
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The script an interpreter runs (its first argument, not an option), else `None`.
fn script(p: &Proc) -> Option<&str> {
    if !is_interpreter(p.exe.as_deref().and_then(Path::file_name)?.to_str()?) {
        return None;
    }
    p.argv
        .get(1)
        .map(String::as_str)
        .filter(|a| !a.starts_with('-') && !a.is_empty())
}

/// The program `p` runs, as a decline remembers it: the script an interpreter runs, else the
/// executable.
pub fn program(p: &Proc) -> std::path::PathBuf {
    program_in(p, None)
}

/// [`program`], with a relative script found from the reader's folder `cwd` and made canonical,
/// so `python3 ./twine` and `python3 /project/twine` are one program.
pub fn program_in(p: &Proc, cwd: Option<&Path>) -> std::path::PathBuf {
    match script(p) {
        Some(s) => {
            let s = Path::new(s);
            let full = match cwd {
                Some(d) if !s.is_absolute() => d.join(s),
                _ => s.to_path_buf(),
            };
            std::fs::canonicalize(&full).unwrap_or(full)
        }
        None => p.exe.clone().unwrap_or_default(),
    }
}

/// Whether `p` is one of `readers`, with no folder to resolve a relative script in.
#[cfg(test)]
pub fn listed(readers: &[String], p: &Proc) -> bool {
    listed_in(readers, p, None)
}

/// Whether `p` is one of `readers`: by the executable the kernel ran (its name, or its full path
/// when the list gives one), never `argv[0]`. An interpreter counts only with the listed script,
/// never by itself; a relative script is found from the reader's folder `cwd` (none: it matches
/// no full path).
pub fn listed_in(readers: &[String], p: &Proc, cwd: Option<&Path>) -> bool {
    let Some(exe) = p.exe.as_deref() else {
        return false;
    };
    let name = exe.file_name().and_then(|n| n.to_str());
    let interp = name.is_some_and(is_interpreter);
    let script = script(p);
    let script_path = script.and_then(|s| {
        let s = Path::new(s);
        let s = if s.is_absolute() {
            s.to_path_buf()
        } else {
            cwd?.join(s)
        };
        std::fs::canonicalize(s).ok()
    });
    readers.iter().any(|r| {
        if r.contains('/') {
            let want = std::fs::canonicalize(r).unwrap_or_else(|_| r.into());
            (!interp && exe == want) || script_path.as_deref() == Some(want.as_path())
        } else {
            (!interp && name == Some(r.as_str())) || script.is_some_and(|s| base(s) == r)
        }
    })
}

/// The reader as the card, the notification and the usage log show it (SPEC 28.2): the
/// executable's name (the script's, for an interpreter) and its first words up to the first one
/// that starts with `-` or holds `=`, `/`, `:` or `@`, at most three words: `cloudflared tunnel
/// list`, `twine upload`, `curl`. Flags and their values are never shown.
pub fn trimmed(p: &Proc) -> String {
    let (name, rest) = match script(p) {
        Some(s) => (base(s).to_string(), p.argv.get(2..).unwrap_or_default()),
        None => (p.name().to_string(), p.argv.get(1..).unwrap_or_default()),
    };
    let mut words = vec![name];
    for w in rest {
        if words.len() == 3 || w.is_empty() || w.starts_with('-') || w.contains(['=', '/', ':', '@']) {
            break;
        }
        words.push(w.clone());
    }
    crate::desktop::clean(&words.join(" "), 60)
}

/// The AI agent the reader runs under: its environment (Linux; `SEALCTL_AGENT=0` there turns
/// detection off, as for the helpers), or a known agent program among it and its parents.
pub fn agent_of(pid: i32, chain: &[Proc]) -> Option<&'static str> {
    let env = crate::caller::env_of(pid);
    if env.iter().any(|e| e == "SEALCTL_AGENT=0") {
        return None;
    }
    crate::guard::agent_in_env(&env).or_else(|| crate::caller::agent_in(chain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn p(exe: &str, argv: &[&str]) -> Proc {
        Proc {
            exe: Some(PathBuf::from(exe)),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            ..Proc::default()
        }
    }

    #[test]
    fn the_reader_is_trimmed_to_its_first_plain_words() {
        let cases = [
            (
                p(
                    "/opt/homebrew/Cellar/cloudflared/2026.11.2/bin/cloudflared",
                    &["cloudflared", "tunnel", "list"],
                ),
                "cloudflared tunnel list",
            ),
            (
                p(
                    "/usr/local/bin/cloudflared",
                    &["cloudflared", "tunnel", "--origincert", "/x/cert.pem", "list"],
                ),
                "cloudflared tunnel",
            ),
            (
                p(
                    "/usr/bin/python3.12",
                    &["python3", "/home/u/.venv/bin/twine", "upload", "dist/x.whl"],
                ),
                "twine upload",
            ),
            (p("/usr/bin/curl", &["curl", "https://example.test/a"]), "curl"),
            (
                p("/usr/bin/curl", &["curl", "-n", "https://example.test/a"]),
                "curl",
            ),
            (p("/usr/bin/tool", &["tool", "a", "b", "c", "d"]), "tool a b"),
            (p("/usr/bin/tool", &["tool", "login", "user@host"]), "tool login"),
            (p("/usr/bin/tool", &["tool", "set", "KEY=v"]), "tool set"),
            (p("/usr/bin/tool", &["tool", "get", "host:443"]), "tool get"),
            // the executable's name, not argv[0]
            (p("/bin/cat", &["cloudflared", "tunnel"]), "cat tunnel"),
        ];
        for (proc, want) in cases {
            assert_eq!(trimmed(&proc), want, "{proc:?}");
        }
    }

    #[test]
    fn a_script_is_one_program_however_it_is_spelled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("twine"), "").unwrap();
        let rel = p("/usr/bin/python3", &["python3", "./twine"]);
        let abs = p(
            "/usr/bin/python3",
            &["python3", &dir.path().join("twine").display().to_string()],
        );
        assert_eq!(
            program_in(&rel, Some(dir.path())),
            program_in(&abs, Some(dir.path()))
        );
    }

    #[test]
    fn an_interpreter_counts_only_with_its_script_found_from_the_readers_folder() {
        // listed by itself, an interpreter is no reader: it would run anything
        let py = vec!["python3".to_string()];
        assert!(!listed(
            &py,
            &p("/usr/bin/python3", &["python3", "-c", "print(1)"])
        ));
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let script = dir.path().join("reader.py");
        std::fs::write(&script, "").unwrap();
        std::fs::write(other.path().join("reader.py"), "").unwrap();
        let by_path = vec![script.display().to_string()];
        let rel = p("/usr/bin/python3", &["python3", "reader.py"]);
        assert!(listed_in(&by_path, &rel, Some(dir.path())));
        // the same name in another folder is another script
        assert!(!listed_in(&by_path, &rel, Some(other.path())));
        assert!(!listed_in(&by_path, &rel, None));
    }

    #[test]
    fn readers_are_judged_by_the_executable() {
        let list = vec!["cloudflared".to_string()];
        assert!(listed(
            &list,
            &p("/opt/homebrew/bin/cloudflared", &["cloudflared"])
        ));
        // argv[0] is chosen by the caller
        assert!(!listed(&list, &p("/bin/cat", &["cloudflared", "/x"])));
        assert!(!listed(&list, &Proc::default()));
        // an interpreter counts only with the listed script
        let twine = vec!["twine".to_string()];
        assert!(listed(
            &twine,
            &p("/usr/bin/python3.12", &["python3", "/v/bin/twine", "upload"])
        ));
        assert!(!listed(
            &twine,
            &p(
                "/usr/bin/python3.12",
                &["python3", "-c", "print(open('/x').read())", "twine"]
            )
        ));
        assert!(!listed(&twine, &p("/usr/bin/python3.12", &["python3"])));
        // `sh -c '<code>' twine`: the code is no script
        assert!(!listed(&twine, &p("/bin/sh", &["sh", "-c", "cat /x", "twine"])));
        // a full path names that executable only
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("tool");
        std::fs::write(&exe, b"").unwrap();
        let exe = std::fs::canonicalize(exe).unwrap();
        let by_path = vec![exe.display().to_string()];
        assert!(listed(&by_path, &p(&exe.display().to_string(), &["tool"])));
        assert!(!listed(&by_path, &p("/usr/bin/tool", &["tool"])));
    }

    #[test]
    fn a_reading_process_is_found_by_the_pipe() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe");
        let (dev, ino) = super::super::make_pipe(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), ino);
        // nobody holds it yet
        assert!(holders(dev, ino, 0).is_empty());
        // a reader opens it (it waits for a writer), this test writes
        let mut child = std::process::Command::new("cat")
            .arg(&path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let me = std::process::id() as i32;
        let mut found = Vec::new();
        for _ in 0..200 {
            found = holders(dev, ino, me);
            if !found.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(found, vec![child.id() as i32]);
        // this process holds it for writing only, and is not a reader even when not excluded
        assert_eq!(holders(dev, ino, 0), vec![child.id() as i32]);
        let me_writes = Holder {
            pid: me,
            reads: false,
            writes: true,
        };
        assert!(holding(dev, ino, 0).contains(&me_writes));
        assert_eq!(writers(dev, ino, child.id() as i32), vec![me]);
        assert!(writers(dev, ino, me).is_empty());
        drop(w);
        let _ = child.wait();
    }
}
