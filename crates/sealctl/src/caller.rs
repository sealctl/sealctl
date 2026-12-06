//! Who started this process: the chain of parent processes (executable path and arguments, read
//! from the kernel: `/proc` on Linux, `proc_pidinfo`/`proc_pidpath`/`KERN_PROCARGS2` on macOS),
//! and the checks the credential helpers make with it (SPEC 10.6, 11).
//!
//! `sealctl git credential` and `sealctl aws credentials` print a credential, by design, to the
//! program that runs them. Inside an AI agent they answer only when that program is git or the
//! AWS CLI: an agent that runs `git push` or `aws` gets the tool to use the key, while an agent
//! that runs the helper itself (from its shell, `sh -c`, `git credential fill`, …) is refused.
//!
//! This is a check on the process tree, not a security boundary against code running as the same
//! user: such code can name a copy of a shell `git-remote-https`. The agent hooks and deny rules
//! (section 11) are the other layer; every value given out is still a use of the secret, approved
//! and logged.

use std::path::{Path, PathBuf};

/// One process above this one.
#[derive(Debug, Clone, Default)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    /// The executable the kernel ran (not `argv[0]`, which the caller chooses).
    pub exe: Option<PathBuf>,
    pub argv: Vec<String>,
}

impl Proc {
    /// The executable's file name (`git`, `bash`, `python3.12`), or `argv[0]`'s if unknown.
    pub fn name(&self) -> &str {
        self.exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .or_else(|| self.argv.first().map(|a| base(a)))
            .unwrap_or("")
    }
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The processes above this one, parent first, at most `max`. Stops at pid 1 or at the first
/// process it can't read.
pub fn ancestors(max: usize) -> Vec<Proc> {
    chain(std::os::unix::process::parent_id() as i32, max)
}

/// Process `pid` and the processes above it, at most `max`.
pub fn chain(mut pid: i32, max: usize) -> Vec<Proc> {
    let mut out = Vec::new();
    while pid > 1 && out.len() < max {
        let Some(p) = info(pid) else { break };
        pid = p.ppid;
        out.push(p);
    }
    out
}

#[cfg(target_os = "linux")]
fn info(pid: i32) -> Option<Proc> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (comm) state ppid …`: comm may hold spaces and parentheses
    let rest = &stat[stat.rfind(')')? + 1..];
    let ppid = rest.split_whitespace().nth(1)?.parse().ok()?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let argv = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| split_nul(&b))
        .unwrap_or_default();
    Some(Proc { pid, ppid, exe, argv })
}

#[cfg(target_os = "macos")]
fn info(pid: i32) -> Option<Proc> {
    use std::ffi::c_void;
    use std::mem::{size_of, MaybeUninit};

    let mut bsd = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: the buffer is a zeroed proc_bsdinfo of exactly `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            bsd.as_mut_ptr() as *mut c_void,
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled all `size` bytes.
    let ppid = unsafe { bsd.assume_init() }.pbi_ppid as i32;

    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer holds PROC_PIDPATHINFO_MAXSIZE bytes.
    let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr() as *mut c_void, path.len() as u32) };
    let exe = (n > 0).then(|| {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(&path[..n as usize]))
    });

    Some(Proc {
        pid,
        ppid,
        exe,
        argv: procargs(pid).unwrap_or_default(),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn info(_pid: i32) -> Option<Proc> {
    None
}

/// `KERN_PROCARGS2`: `argc` (a native int), the executable path, NUL padding, then the
/// arguments, each ending in NUL (then the environment, not read here).
#[cfg(target_os = "macos")]
fn procargs(pid: i32) -> Option<Vec<String>> {
    use std::ffi::c_void;

    let mut argmax: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `argmax` is a c_int and `size` its size.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            &mut argmax as *mut libc::c_int as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 || argmax <= 0 {
        return None;
    }
    let mut buf = vec![0u8; argmax as usize];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: `buf` holds `size` bytes; the kernel writes at most that and updates `size`.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 {
        return None;
    }
    parse_procargs(&buf[..size.min(buf.len())])
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_procargs(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let mut rest = &buf[4..];
    // the executable path, then NUL padding
    let end = rest.iter().position(|&b| b == 0)?;
    rest = &rest[end..];
    let start = rest.iter().position(|&b| b != 0)?;
    rest = &rest[start..];
    let mut argv = split_nul(rest);
    argv.truncate(usize::try_from(argc).ok()?);
    Some(argv)
}

fn split_nul(b: &[u8]) -> Vec<String> {
    let b = b.strip_suffix(&[0]).unwrap_or(b);
    if b.is_empty() {
        return Vec::new();
    }
    b.split(|&c| c == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// The working folder of process `pid` (of this user).
#[cfg(target_os = "linux")]
pub fn cwd_of(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

/// The working folder of process `pid` (of this user).
#[cfg(target_os = "macos")]
pub fn cwd_of(pid: i32) -> Option<PathBuf> {
    use std::ffi::c_void;
    use std::mem::{size_of, MaybeUninit};

    let mut info = MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
    let size = size_of::<libc::proc_vnodepathinfo>() as i32;
    // SAFETY: the buffer is a zeroed proc_vnodepathinfo of exactly `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr() as *mut c_void,
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled all `size` bytes.
    let info = unsafe { info.assume_init() };
    // `vip_path` is MAXPATHLEN bytes, NUL-terminated
    let raw: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .iter()
        .flatten()
        .map(|&c| c as u8)
        .collect();
    let end = raw.iter().position(|&b| b == 0)?;
    use std::os::unix::ffi::OsStrExt;
    (end > 0).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(&raw[..end])))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn cwd_of(_pid: i32) -> Option<PathBuf> {
    None
}

/// The environment of process `pid` (of this user), as `NAME=value` strings.
#[cfg(target_os = "linux")]
pub fn env_of(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/environ"))
        .map(|b| split_nul(&b))
        .unwrap_or_default()
}

/// The environment of process `pid`: empty where the system does not show it (macOS shows
/// another process's environment to root only).
#[cfg(not(target_os = "linux"))]
pub fn env_of(_pid: i32) -> Vec<String> {
    Vec::new()
}

/// When process `pid` started, in the kernel's own units (clock ticks since boot on Linux,
/// microseconds since the epoch on macOS): with the pid it names one process, as a pid alone
/// can be reused once that process ends.
#[cfg(target_os = "linux")]
pub fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (comm) state ppid …`: field 22 is `starttime`, the 20th after the comm
    stat[stat.rfind(')')? + 1..]
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// When process `pid` started, in the kernel's own units (clock ticks since boot on Linux,
/// microseconds since the epoch on macOS): with the pid it names one process, as a pid alone
/// can be reused once that process ends.
#[cfg(target_os = "macos")]
pub fn start_time(pid: i32) -> Option<u64> {
    use std::ffi::c_void;
    use std::mem::{size_of, MaybeUninit};
    let mut bsd = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: the buffer is a zeroed proc_bsdinfo of exactly `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            bsd.as_mut_ptr() as *mut c_void,
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled all `size` bytes.
    let bsd = unsafe { bsd.assume_init() };
    Some(bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn start_time(_pid: i32) -> Option<u64> {
    None
}

/// Whether process `pid`, started at `start` ([`start_time`]), still runs.
pub fn alive(pid: i32, start: u64) -> bool {
    start_time(pid) == Some(start) && !ended(pid)
}

/// Linux keeps a process that ended until its parent reaps it (state `Z`, or `X` while it goes),
/// with the same start time: it is not alive.
#[cfg(target_os = "linux")]
fn ended(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.get(s.rfind(')')? + 1..)?
                .split_whitespace()
                .next()
                .map(str::to_owned)
        })
        .is_some_and(|state| state == "Z" || state == "X")
}

#[cfg(not(target_os = "linux"))]
fn ended(_pid: i32) -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod ended_tests {
    use super::*;

    #[test]
    fn an_unreaped_child_is_not_alive() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id() as i32;
        let start = start_time(pid).unwrap();
        // not reaped yet: its stat stays, state Z
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ended(pid) {
            assert!(std::time::Instant::now() < deadline, "the child never ended");
            std::thread::yield_now();
        }
        assert_eq!(start_time(pid), Some(start));
        assert!(!alive(pid, start));
        child.wait().unwrap();
    }
}

/// The program a credential helper serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Git,
    Aws,
}

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox"];

fn is_shell(p: &Proc) -> bool {
    SHELLS.contains(&p.name())
}

fn is_git(p: &Proc) -> bool {
    let n = p.name();
    n == "git" || n.starts_with("git-")
}

/// The programs of git's that ask a credential helper for their own use: the HTTP and FTP
/// transports and the other programs built on git's HTTP code, and Git LFS (which asks through
/// `git credential fill`). Matched by the executable the kernel ran.
const GIT_ASKERS: &[&str] = &[
    "git-remote-http",
    "git-remote-https",
    "git-remote-ftp",
    "git-remote-ftps",
    "git-http-fetch",
    "git-http-push",
    "git-imap-send",
    "git-lfs",
];

/// Whether a git process asks for a credential for its own use (`Some(true)`) or only passes on
/// what it is given (`Some(false)`); `None` when it is not git.
///
/// Only the programs in [`GIT_ASKERS`] ask for their own use. The `git` program itself never
/// runs a credential helper for `push`, `fetch` or `clone` (its transports do, as child
/// processes), so a helper whose nearest git is `git` was started for whoever ran that git:
/// `git credential fill`, an alias (from `-c`, `--config-env`, `GIT_CONFIG_*` or a config file,
/// in any case), a pager, a hook or any other command git runs from its configuration. Such a
/// git is a relay whatever its arguments say, and counts only if an asker started it in turn.
/// The same holds for `git-credential` and any other `git-*` program not in the list.
fn git_asks(p: &Proc) -> Option<bool> {
    is_git(p).then(|| GIT_ASKERS.contains(&p.name()))
}

fn is_aws(p: &Proc) -> bool {
    let n = p.name();
    // AWS CLI v1: `python3 /usr/local/bin/aws …`; a macOS framework build runs as `Python`
    let aws = n == "aws"
        || (n.to_ascii_lowercase().starts_with("python") && p.argv.get(1).is_some_and(|a| base(a) == "aws"));
    // `aws configure export-credentials` prints what the helper gives it
    aws && !p.argv.iter().any(|a| a == "export-credentials")
}

/// Whether `chain` (parent first) shows the helper started by `tool` itself: one of git's
/// programs that asks for its own use ([`git_asks`]) or the AWS CLI, with at most one shell in
/// between (git runs `!` helpers through `sh -c`). A git process that only relays the answer
/// (`git credential fill`, the `git` program) counts only if an asker started it in turn, as
/// git-lfs does.
pub fn started_by(tool: Tool, chain: &[Proc]) -> bool {
    let mut i = 0;
    // up to 4 relays (git credential fill run by git-lfs run by git …)
    for _ in 0..4 {
        if chain.get(i).is_some_and(is_shell) {
            i += 1;
        }
        let Some(p) = chain.get(i) else { return false };
        match tool {
            Tool::Aws => return is_aws(p),
            Tool::Git => match git_asks(p) {
                None => return false,
                Some(true) => return true,
                Some(false) => i += 1,
            },
        }
    }
    false
}

/// Agents recognised by their process when their environment variables were removed (or, on
/// macOS, cannot be read from another process): program name, npm package, agent.
const AGENT_PROGRAMS: &[(&str, &str, &str)] = &[
    ("claude", "@anthropic-ai/claude-code", "Claude Code"),
    ("codex", "@openai/codex", "Codex"),
    ("gemini", "@google/gemini-cli", "Gemini CLI"),
    ("qwen", "@qwen-code/qwen-code", "Qwen Code"),
    ("opencode", "opencode-ai", "OpenCode"),
    ("cursor-agent", "", "Cursor"),
    ("copilot", "@github/copilot", "Copilot CLI"),
];

/// The first process in `chain` that is a known AI agent's command line program, by name.
pub fn agent_in(chain: &[Proc]) -> Option<&'static str> {
    chain.iter().find_map(|p| {
        let names = [Some(p.name()), p.argv.first().map(|a| base(a))];
        let by_name = || {
            AGENT_PROGRAMS
                .iter()
                .find(|(prog, _, _)| names.iter().flatten().any(|n| n == prog))
        };
        let by_package = || {
            AGENT_PROGRAMS
                .iter()
                .find(|(_, pkg, _)| !pkg.is_empty() && p.argv.iter().take(2).any(|a| a.contains(*pkg)))
        };
        by_name().or_else(by_package).map(|(_, _, agent)| *agent)
    })
}

/// The rule for `sealctl git credential get` and `sealctl aws credentials`: inside an agent
/// (its variables, or an agent process above this one), only `tool` itself may run the helper.
/// `SEALCTL_AGENT=0` turns agent detection off, as everywhere.
pub fn check_helper(tool: Tool, what: &str) -> anyhow::Result<()> {
    if crate::guard::detection_off() {
        return Ok(());
    }
    let chain = ancestors(32);
    let agent = crate::guard::ai_agent().or_else(|| agent_in(&chain));
    if agent.is_none() || started_by(tool, &chain) {
        return Ok(());
    }
    let program = match tool {
        Tool::Git => "git",
        Tool::Aws => "the AWS CLI",
    };
    Err(crate::exit::fail(
        crate::exit::REFUSED,
        format!(
            "Not inside an AI agent: {what} answers {program} only. Run {} itself, or use sealctl run -- <command>.",
            match tool {
                Tool::Git => "git push / git fetch",
                Tool::Aws => "aws",
            }
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(exe: &str, argv: &[&str]) -> Proc {
        Proc {
            exe: Some(PathBuf::from(exe)),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            ..Proc::default()
        }
    }

    /// `[sh -c helper, <git>, agent shell, agent]`
    fn via(git: Proc) -> Vec<Proc> {
        vec![
            p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
            git,
            agent_shell(),
            agent(),
        ]
    }

    fn git(argv: &[&str]) -> Proc {
        p("/usr/bin/git", argv)
    }

    fn agent() -> Proc {
        p(
            "/opt/homebrew/bin/node",
            &["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
        )
    }
    fn agent_shell() -> Proc {
        p(
            "/bin/zsh",
            &["/bin/zsh", "-c", "-l", "eval 'sealctl git credential get'"],
        )
    }

    #[test]
    fn git_itself_may_ask() {
        // git push → git-remote-https → sh -c '<sealctl> git credential get'
        let chain = [
            p(
                "/bin/sh",
                &["/bin/sh", "-c", "'/usr/local/bin/sealctl' git credential get"],
            ),
            p(
                "/usr/libexec/git-core/git-remote-https",
                &["git-remote-https", "origin", "https://github.com/a/b"],
            ),
            p("/usr/bin/git", &["git", "push"]),
            agent_shell(),
            agent(),
        ];
        assert!(started_by(Tool::Git, &chain));
        // without the shell (a helper configured without `!`)
        assert!(started_by(Tool::Git, &chain[1..]));
        // arguments that only mention credentials: git itself still asks
        let clone = [
            p(
                "/usr/libexec/git-core/git-remote-https",
                &[
                    "git-remote-https",
                    "origin",
                    "https://github.com/o/git-credential-manager",
                ],
            ),
            p(
                "/usr/bin/git",
                &[
                    "git",
                    "-c",
                    "credential.useHttpPath=true",
                    "clone",
                    "https://github.com/o/git-credential-manager",
                ],
            ),
            agent_shell(),
            agent(),
        ];
        assert!(started_by(Tool::Git, &clone));
        // git-lfs runs `git credential fill`, which runs the helper
        let lfs = [
            p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
            p("/usr/bin/git", &["git", "credential", "fill"]),
            p("/opt/homebrew/bin/git-lfs", &["git-lfs", "pre-push", "origin"]),
            p("/bin/sh", &["sh", "-c", "git lfs pre-push \"$@\""]),
            p("/usr/bin/git", &["git", "push"]),
            agent(),
        ];
        assert!(started_by(Tool::Git, &lfs));
        // as seen with Homebrew git 2.52: `git ls-remote` runs `git remote-http`, which runs the
        // transport (a symlink resolved to its target)
        let homebrew = [
            p("/bin/sh", &["/bin/sh", "/opt/sealctl-helper", "get"]),
            p(
                "/opt/homebrew/Cellar/git/2.52.0_1/libexec/git-core/git-remote-http",
                &[
                    "/opt/homebrew/opt/git/libexec/git-core/git-remote-http",
                    "http://h/r.git",
                    "http://h/r.git",
                ],
            ),
            p(
                "/opt/homebrew/Cellar/git/2.52.0_1/bin/git",
                &[
                    "/opt/homebrew/opt/git/libexec/git-core/git",
                    "remote-http",
                    "http://h/r.git",
                ],
            ),
            p(
                "/opt/homebrew/Cellar/git/2.52.0_1/bin/git",
                &["git", "ls-remote", "http://h/r.git"],
            ),
            agent_shell(),
            agent(),
        ];
        assert!(started_by(Tool::Git, &homebrew));
        // command-line settings and a branch that only mention credentials
        let push = [
            p(
                "/usr/libexec/git-core/git-remote-https",
                &["git-remote-https", "origin", "https://github.com/a/b"],
            ),
            git(&[
                "git",
                "-c",
                "credential.helper=x",
                "push",
                "origin",
                "credential-fix",
            ]),
            agent(),
        ];
        assert!(started_by(Tool::Git, &push));
    }

    #[test]
    fn an_agent_may_not_ask_directly() {
        for chain in [
            // the agent's shell runs the helper
            vec![agent_shell(), agent()],
            // the agent itself execs it
            vec![agent()],
            // through sh -c
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                agent_shell(),
                agent(),
            ],
            // through `git credential fill`, run by the agent
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p("/usr/bin/git", &["git", "credential", "fill"]),
                agent_shell(),
                agent(),
            ],
            // through a git alias that runs `git credential fill`
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p("/usr/bin/git", &["git", "credential", "fill"]),
                p("/bin/sh", &["sh", "-c", "git credential fill"]),
                p(
                    "/usr/bin/git",
                    &["git", "-c", "alias.x=!git credential fill", "x"],
                ),
                agent_shell(),
                agent(),
            ],
            // with options before the subcommand
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p(
                    "/usr/bin/git",
                    &["git", "-C", "/tmp", "-c", "a.b=c", "credential", "fill"],
                ),
                agent_shell(),
                agent(),
            ],
            // an option whose value comes as the next argument
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p(
                    "/usr/bin/git",
                    &["git", "--shallow-file", "/dev/null", "credential", "fill"],
                ),
                agent_shell(),
                agent(),
            ],
            // an option git may add later, not in the list
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p(
                    "/usr/bin/git",
                    &["git", "--some-new-option", "v", "credential", "fill"],
                ),
                agent_shell(),
                agent(),
            ],
            // an alias given through the environment
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                p(
                    "/usr/bin/git",
                    &["git", "--config-env=alias.x=CREDENTIAL_CMD", "x"],
                ),
                agent_shell(),
                agent(),
            ],
            // aliases given on the command line, in any case and with quotes git removes
            via(git(&["git", "-c", "ALIAS.x=credential fill", "x"])),
            via(git(&["git", "-c", "alias.x=cre\"d\"ential fill", "x"])),
            via(git(&["git", "--config-env=ALIAS.x=VAR", "x"])),
            via(git(&["git", "--config-env", "alias.x=VAR", "x"])),
            via(git(&["git", "-c", "include.path=/tmp/c", "x"])),
            // an alias from GIT_CONFIG_COUNT/KEY/VALUE, GIT_CONFIG_PARAMETERS or a config file
            // leaves no trace in the arguments
            via(git(&["git", "x"])),
            // a command git runs from its configuration: a pager, a hook
            via(git(&[
                "git",
                "-c",
                "core.pager=sealctl git credential get",
                "log",
            ])),
            vec![
                p(
                    "/bin/sh",
                    &["/bin/sh", "/tmp/hooks/pre-push", "origin", "https://h/r"],
                ),
                git(&["git", "push"]),
                agent(),
            ],
            // `credential` in another case; the dashed form of the git program
            via(git(&["git", "Credential", "fill"])),
            via(p(
                "/opt/homebrew/Cellar/git/2.52.0_1/bin/git",
                &["git-credential", "fill"],
            )),
            // a relay above a relay, with no asker
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl git credential get"]),
                git(&["git", "credential", "fill"]),
                git(&["git", "x"]),
                agent(),
            ],
            // a git-* program that is not one of git's askers
            via(p("/usr/local/bin/git-foo", &["git-foo"])),
            // two shells deep
            vec![
                p("/bin/sh", &["sh", "-c", "x"]),
                p("/bin/bash", &["bash", "-c", "x"]),
                p("/usr/bin/git", &["git", "push"]),
            ],
            // a program that only calls itself git (argv[0]); the executable is bash
            vec![p("/bin/bash", &["git", "push"]), agent()],
            vec![],
        ] {
            assert!(!started_by(Tool::Git, &chain), "{chain:?}");
        }
    }

    #[test]
    fn aws_cli_itself_may_ask() {
        assert!(started_by(
            Tool::Aws,
            &[p("/usr/local/aws-cli/aws", &["aws", "s3", "ls"]), agent()]
        ));
        assert!(started_by(
            Tool::Aws,
            &[p(
                "/usr/bin/python3.12",
                &["python3", "/usr/local/bin/aws", "s3", "ls"]
            )]
        ));
        // a macOS framework Python (Homebrew, python.org) runs as `Python`
        assert!(started_by(
            Tool::Aws,
            &[p(
                "/opt/homebrew/Cellar/python@3.12/3.12.7/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python",
                &["/opt/homebrew/opt/python@3.12/bin/python3.12", "/opt/homebrew/bin/aws", "s3", "ls"]
            )]
        ));
        for chain in [
            vec![agent_shell(), agent()],
            // prints the credentials it resolves
            vec![
                p(
                    "/usr/local/aws-cli/aws",
                    &["aws", "configure", "export-credentials", "--profile", "p"],
                ),
                agent_shell(),
                agent(),
            ],
            vec![
                p("/usr/bin/python3.12", &["python3", "-c", "import subprocess"]),
                agent(),
            ],
            vec![
                p("/bin/sh", &["sh", "-c", "sealctl aws credentials"]),
                agent_shell(),
            ],
            vec![p("/usr/bin/git", &["git", "push"])],
            vec![p("/bin/bash", &["aws"])],
        ] {
            assert!(!started_by(Tool::Aws, &chain), "{chain:?}");
        }
    }

    #[test]
    fn agents_by_process() {
        assert!(agent_in(&[agent_shell(), agent()]).is_some());
        assert_eq!(
            agent_in(&[p("/Users/u/.local/share/claude/versions/2.1.0", &["claude"])]),
            Some("Claude Code")
        );
        assert_eq!(
            agent_in(&[p("/opt/homebrew/bin/codex", &["codex", "exec"])]),
            Some("Codex")
        );
        assert!(agent_in(&[
            p("/bin/zsh", &["-zsh"]),
            p("/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ])
        .is_none());
        // a package name further down the arguments is not the program
        assert!(agent_in(&[p(
            "/usr/bin/npm",
            &["npm", "view", "x", "@anthropic-ai/claude-code"]
        )])
        .is_none());
    }

    #[test]
    fn procargs_layout() {
        let mut b = 3i32.to_ne_bytes().to_vec();
        b.extend_from_slice(b"/usr/bin/git\0\0\0\0git\0push\0origin\0HOME=/x\0");
        assert_eq!(parse_procargs(&b).unwrap(), ["git", "push", "origin"]);
        assert!(parse_procargs(b"\x01").is_none());
    }

    #[test]
    fn this_process_has_a_parent() {
        let chain = ancestors(4);
        let me = std::os::unix::process::parent_id() as i32;
        assert_eq!(chain.first().map(|p| p.pid), Some(me));
        assert!(chain[0].exe.is_some(), "{:?}", chain[0]);
        assert!(!chain[0].argv.is_empty(), "{:?}", chain[0]);
    }

    #[test]
    fn another_process_has_a_folder_and_an_environment() {
        let dir = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        // a clean environment, only PATH to find `sleep` (the Nix build has no /bin/sleep)
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .current_dir(&dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("SEALCTL_CALLER_TEST", "yes")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let wanted = |env: &[String]| env.iter().any(|e| e == "SEALCTL_CALLER_TEST=yes");
        // Linux: until the child runs `sleep`, its environment is still this process's; macOS
        // shows another process's environment to root only
        let mut env = env_of(pid);
        for _ in 0..100 {
            if !cfg!(target_os = "linux") || wanted(&env) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            env = env_of(pid);
        }
        let cwd = cwd_of(pid);
        let _ = child.kill();
        let _ = child.wait();
        if cfg!(target_os = "linux") {
            assert!(wanted(&env), "the child's environment was not read");
        }
        assert_eq!(cwd.and_then(|c| std::fs::canonicalize(c).ok()), Some(dir));
    }

    #[test]
    fn a_process_is_named_by_its_pid_and_start_time() {
        let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
        let pid = child.id() as i32;
        let start = start_time(pid).expect("the child's start time");
        assert!(alive(pid, start));
        assert!(!alive(pid, start + 1), "another process with the same pid");
        let _ = child.kill();
        let _ = child.wait();
        assert!(!alive(pid, start));
    }
}
