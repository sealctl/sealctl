//! `sealctl file import | serve | ls | stop | renew` (SPEC 28.2).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use super::{Entry, Files, Found};
use crate::daemon::client;
use crate::exit::{self, fail};
use crate::store::Store;
use crate::{paths, term, util};

/// What `file import` and `file serve` are given.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub path: PathBuf,
    pub secret: Option<String>,
    pub readers: Vec<String>,
    pub any_reader: bool,
    pub every_use: bool,
}

/// The path, the catalogue's word on it, and the readers it gets.
struct Target {
    path: PathBuf,
    shown: String,
    known: Option<super::Known>,
    readers: Vec<String>,
}

/// Secret files are served by the daemon: not with `SEALCTL_NO_DAEMON`.
fn need_daemon() -> Result<()> {
    if client::no_daemon() {
        return Err(fail(
            exit::USAGE,
            "Secret files are served by the sealctl daemon; unset SEALCTL_NO_DAEMON.",
        ));
    }
    Ok(())
}

fn target(o: &Opts, what: &str) -> Result<Target> {
    need_daemon()?;
    // only the user lets any program read a path (SPEC 28.2, Agents)
    if o.any_reader {
        term::refuse_agent(&format!("sealctl file {what} --any-reader"))?;
    }
    let path = super::absolute(&o.path)?;
    let shown = paths::tilde(&path);
    let known = super::catalogue(&path);
    let readers = if o.readers.is_empty() {
        known.as_ref().map(|k| k.readers.clone()).unwrap_or_default()
    } else {
        o.readers.clone()
    };
    if readers.iter().any(|r| r.trim().is_empty()) {
        return Err(fail(exit::USAGE, "A reader is a program's name or path."));
    }
    // a reader given as a relative path is judged by its full path (the daemon runs elsewhere)
    let here = std::env::current_dir().ok();
    let readers: Vec<String> = readers
        .into_iter()
        .map(|r| match &here {
            Some(d) if r.contains('/') && !Path::new(&r).is_absolute() => {
                let full = d.join(&r);
                std::fs::canonicalize(&full).unwrap_or(full).display().to_string()
            }
            _ => r,
        })
        .collect();
    if let Some(r) = readers
        .iter()
        .find(|r| super::reader::is_interpreter(r.rsplit('/').next().unwrap_or(r)))
    {
        return Err(fail(
            exit::USAGE,
            format!("{r} runs any script. Name the script that reads the file: --reader <script>"),
        ));
    }
    if readers.is_empty() && !o.any_reader {
        return Err(fail(
            exit::USAGE,
            format!("Say which program reads {shown}: --reader <program>, or --any-reader."),
        ));
    }
    Ok(Target {
        path,
        shown,
        known,
        readers,
    })
}

/// Without a login service the daemon a command starts stays while it serves a file, but after
/// a reboot a served path waits until a sealctl command starts it again (SPEC 28).
fn service_note() {
    if !crate::service::is_installed(crate::service::DAEMON_LABEL) {
        eprintln!(
            "No sealctl login service is installed: after a reboot this path waits until a sealctl command starts the daemon. Run: sealctl pair (it installs the service) or start one with: sealctl status"
        );
    }
}

fn readers_line(e: &Entry) -> String {
    e.readers_text()
}

fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    util::sha256_hex(a) == util::sha256_hex(b)
}

/// Seals `value` as `secret` and checks that it reads back the same.
fn seal(secret: &str, value: &[u8], own: bool, shown: &str) -> Result<()> {
    client::store_set(secret, value, own, true)?;
    let back = client::values(&[secret.to_string()], None)?;
    if back.len() != 1 || !same_bytes(&back[0].1, value) {
        return Err(fail(
            exit::ERROR,
            format!("{secret} did not read back the same; {shown} is kept."),
        ));
    }
    Ok(())
}

/// `sealctl file import <path>`: seals the file's bytes, reads them back, overwrites the file with
/// zeros, removes it and serves the path.
pub fn import(o: Opts) -> Result<()> {
    let t = target(&o, "import")?;
    let secret = o
        .secret
        .clone()
        .or_else(|| t.known.as_ref().map(|k| k.secret.clone()))
        .unwrap_or_else(|| super::default_secret(&t.path));
    crate::store::check_name(&secret)?;
    let every_use = o.every_use || t.known.as_ref().is_some_and(|k| k.every_use);
    super::check_folder(&t.path)?;
    let value = super::read_plain(&t.path)?;
    let list = Files::load()?;
    // The name the catalogue or the path gives is this path's credential, and a secret this path
    // served before is replaced (a tool wrote a new file there); another secret named with
    // --secret is the user's.
    let ours = o.secret.is_none() || list.get(&t.path).is_some_and(|e| e.secret == secret);
    let exists = Store::configured()?.exists(&secret);
    if exists && !ours {
        return Err(fail(
            exit::USAGE,
            format!("{secret} exists already. Name another one: --secret <name>"),
        ));
    }
    // inside an agent, import seals only the bytes of this file: it never points readers at a
    // secret already stored (SPEC 28.2, Agents)
    if exists && o.secret.is_some() {
        term::refuse_agent(&format!("sealctl file import --secret {secret}"))?;
    }
    // two paths can give the same default name (~/.config/a/b, ~/.config/a-b)
    if let Some(other) = list.files.iter().find(|e| e.secret == secret && e.path != t.path) {
        return Err(fail(
            exit::USAGE,
            format!(
                "{secret} is the secret of {} already. Name another one: --secret <name>",
                paths::tilde(&other.path)
            ),
        ));
    }
    seal(&secret, &value, every_use, &t.shown)?;
    super::zero_and_remove_sealed(&t.path, &value)?;
    super::make_pipe(&t.path)?;
    let e = Entry {
        path: t.path.clone(),
        secret: secret.clone(),
        readers: t.readers,
        any_reader: o.any_reader,
        every_use,
    };
    let said = format!(
        "Sealed {} as {secret}. sealctl serves it to {} ({}).",
        t.shown,
        readers_line(&e),
        approval_words(&e)
    );
    // read again: another file command may have changed it while the phone was asked
    if let Err(err) = Files::load().and_then(|mut list| {
        list.set(e);
        list.save()
    }) {
        // not registered, so nothing would serve the pipe: the file comes back as it was
        undo_pipe(&t.path, &value);
        return Err(err.context(format!("{} is kept as a plain file", t.shown)));
    }
    client::files_reload()?;
    eprintln!("{said}");
    service_note();
    Ok(())
}

/// Puts `value` back as the plain file at `path` in place of the pipe made for it, when the
/// pipe is still what is there (a file a tool wrote meanwhile is left alone).
fn undo_pipe(path: &Path, value: &[u8]) {
    if matches!(super::look(path), Ok(Found::Pipe(..))) {
        let _ = paths::write_private(path, value);
    }
}

fn approval_words(e: &Entry) -> &'static str {
    if e.every_use {
        "asks your phone on every read"
    } else {
        "once per session"
    }
}

/// `sealctl file serve <path> --secret <name>`: serves a stored secret at a path where nothing
/// is (or sealctl's pipe already is).
pub fn serve(o: Opts) -> Result<()> {
    // it points a path, with its readers, at a secret already stored: only the person does
    term::refuse_agent("sealctl file serve")?;
    let t = target(&o, "serve")?;
    let secret = o.secret.clone().context("--secret is needed")?;
    crate::store::check_name(&secret)?;
    let store = Store::configured()?;
    if !store.exists(&secret) {
        return Err(fail(exit::NOT_FOUND, format!("No secret {secret}.")));
    }
    // approval follows the secret: an own-approval secret asks on every use
    let own = store.header(&secret)?.mode == sealctl_core::sealed::Mode::OwnApproval;
    if o.every_use && !own {
        return Err(fail(
            exit::USAGE,
            format!(
                "{secret} is approved once per session. To ask on every read, store it with its own approval: sealctl secret set {secret} --force --own-approval"
            ),
        ));
    }
    super::check_folder(&t.path)?;
    match super::look(&t.path)? {
        Found::Missing => {
            super::make_pipe(&t.path)?;
        }
        Found::Pipe(..) => {}
        Found::Plain(_) => {
            return Err(fail(
                exit::USAGE,
                format!(
                    "There is a file at {}. Seal it instead: sealctl file import {}",
                    t.shown, t.shown
                ),
            ))
        }
        Found::Other(what) => return Err(fail(exit::USAGE, format!("{} is {what}.", t.shown))),
    }
    let e = Entry {
        path: t.path.clone(),
        secret: secret.clone(),
        readers: t.readers,
        any_reader: o.any_reader,
        every_use: own,
    };
    let said = format!(
        "Serving {secret} at {} to {} ({}).",
        t.shown,
        readers_line(&e),
        approval_words(&e)
    );
    let mut list = Files::load()?;
    list.set(e);
    list.save()?;
    client::files_reload()?;
    eprintln!("{said}");
    service_note();
    Ok(())
}

/// How each served path is served now: the daemon's word, or `daemon not running`.
fn states(list: &Files) -> Vec<(Entry, Value)> {
    let daemon = client::status_if_running();
    list.files
        .iter()
        .map(|e| {
            let shown = paths::tilde(&e.path);
            let st = match &daemon {
                None => json!({"state": "daemon not running"}),
                Some(d) => d["files"]
                    .as_array()
                    .and_then(|a| a.iter().find(|f| f["path"] == shown.as_str()))
                    .cloned()
                    .unwrap_or_else(|| json!({"state": "not served"})),
            };
            (e.clone(), st)
        })
        .collect()
}

/// `2026-12-05 14:03` from an RFC 3339 time.
fn short_time(t: &str) -> String {
    match (t.get(..10), t.get(11..16)) {
        (Some(d), Some(h)) => format!("{d} {h}"),
        _ => t.to_string(),
    }
}

/// `sealctl file ls [--json]`.
pub fn ls(json_out: bool) -> Result<()> {
    let list = Files::load()?;
    let rows = states(&list);
    if json_out {
        let files: Vec<Value> = rows
            .iter()
            .map(|(e, st)| {
                json!({
                    "path": paths::tilde(&e.path),
                    "secret": e.secret,
                    "readers": e.readers,
                    "anyReader": e.any_reader,
                    "approval": if e.every_use { "every use" } else { "session" },
                    "state": st["state"],
                    "lastRead": st["lastRead"],
                    "lastBy": st["lastBy"],
                    "lastRefused": st["lastRefused"],
                    "lastSealed": st["lastSealed"],
                })
            })
            .collect();
        println!("{}", json!({ "files": files }));
        return Ok(());
    }
    if rows.is_empty() {
        eprintln!("No secret files. Seal one: sealctl file import <path>");
        return Ok(());
    }
    for (e, st) in &rows {
        let mut line = format!(
            "{} · {} · read by {} · {} · {}",
            paths::tilde(&e.path),
            e.secret,
            e.readers_text(),
            e.approval(),
            st["state"].as_str().unwrap_or("")
        );
        if let (Some(t), Some(by)) = (st["lastRead"].as_str(), st["lastBy"].as_str()) {
            line.push_str(&format!(" · last read {} by {by}", short_time(t)));
        }
        if let Some(s) = st["lastSealed"].as_object() {
            line.push_str(&format!(
                " · new file sealed {} from {}",
                short_time(s.get("at").and_then(Value::as_str).unwrap_or("")),
                s.get("by").and_then(Value::as_str).unwrap_or("")
            ));
        }
        if let Some(r) = st["lastRefused"].as_object() {
            let at = r.get("at").and_then(Value::as_str).unwrap_or("");
            let newer = st["lastRead"].as_str().is_none_or(|l| at > l);
            if newer {
                let by = r.get("by").and_then(Value::as_str).unwrap_or("");
                let by = if by.is_empty() {
                    String::new()
                } else {
                    format!(" to {by}")
                };
                line.push_str(&format!(
                    " · not given{by} {}: {}",
                    short_time(at),
                    r.get("reason").and_then(Value::as_str).unwrap_or("")
                ));
            }
        }
        println!("{line}");
    }
    eprintln!(
        "A tool that writes one of these paths has its new file sealed in place of the old one once your phone approves it."
    );
    Ok(())
}

/// `sealctl status`: served paths that are not served, with why (SPEC 28.10).
pub fn not_served() -> Vec<(String, String)> {
    let Ok(list) = Files::load() else {
        return Vec::new();
    };
    states(&list)
        .into_iter()
        .filter_map(|(e, st)| {
            let why = match st["state"].as_str().unwrap_or("") {
                "serving" => return None,
                "replaced" => "replaced by a plain file".to_string(),
                other => other.strip_prefix("not served: ").unwrap_or(other).to_string(),
            };
            Some((paths::tilde(&e.path), why))
        })
        .collect()
}

fn served(path: &Path) -> Result<(Files, Entry)> {
    let list = Files::load()?;
    let e = list.get(path).cloned().ok_or_else(|| {
        fail(
            exit::NOT_FOUND,
            format!("sealctl does not serve {}.", paths::tilde(path)),
        )
    })?;
    Ok((list, e))
}

/// `sealctl file stop <path> [--keep-secret]`: stops serving, removes the pipe and, unless
/// `--keep-secret`, writes the value back as a regular 0600 file (a use of the secret, approved
/// as any other).
pub fn stop(path: &Path, keep: bool) -> Result<()> {
    term::refuse_agent("sealctl file stop")?;
    let path = super::absolute(path)?;
    let shown = paths::tilde(&path);
    let (_, e) = served(&path)?;
    let found = super::look(&path)?;
    let back = !keep && matches!(found, Found::Pipe(..) | Found::Missing);
    // which sealed value the phone is asked for: the daemon may seal a newer one meanwhile
    let sealed = || {
        Store::configured()
            .and_then(|s| s.header(&e.secret))
            .map(|h| h.nonce)
            .ok()
    };
    let asked = sealed();
    let value = if back {
        super::check_folder(&path)?;
        let mut v = client::values(std::slice::from_ref(&e.secret), None)?;
        Some(v.remove(0).1)
    } else {
        None
    };
    // Not served any more before the path is looked at again: the reload ends the path's thread
    // in the daemon, which may be taking in a plain file a tool wrote during the approval.
    // Looked at before that, the file could still be taken in (sealed, the pipe made again)
    // after this command left it, which left a pipe nobody serves. The list is read again after
    // the phone's approval: another file command may have changed it.
    let mut list = Files::load()?;
    list.remove(&path);
    list.save()?;
    client::files_reload_if_running()?;
    // a tool may have written a plain file meanwhile, which is left as it is
    let found = super::look(&path)?;
    // the daemon took a tool's new file in during the approval and sealed it: the value asked
    // for is the old one, so nothing is written, and the path is served again with the new one
    if back && matches!(found, Found::Pipe(..) | Found::Missing) && sealed() != asked {
        let mut list = Files::load()?;
        list.set(e.clone());
        list.save()?;
        client::files_reload_if_running()?;
        return Err(fail(
            exit::ERROR,
            format!(
                "A program wrote a new {shown} while your phone was asked; sealctl sealed it as {} and serves it. Run the command again.",
                e.secret
            ),
        ));
    }
    match (found, value) {
        (Found::Pipe(..) | Found::Missing, Some(v)) => {
            // in place of the pipe at once: written beside it and renamed over it
            if let Err(err) = paths::write_private(&path, &v) {
                // the tool is not left with an unserved pipe: the path is served again
                let mut list = Files::load()?;
                list.set(e.clone());
                list.save()?;
                client::files_reload_if_running()?;
                return Err(err.context(format!("{shown} is still served")));
            }
            crate::status::count_given_out();
            eprintln!(
                "Stopped serving {shown}; it is a plain file again (0600). {} stays in the store.",
                e.secret
            );
        }
        (Found::Pipe(..), None) => {
            super::remove_pipe(&path)?;
            eprintln!(
                "Stopped serving {shown} and removed the pipe; the tool has no file there now. {} stays in the store.",
                e.secret
            );
        }
        (Found::Plain(_), _) => {
            eprintln!("Stopped serving {shown}; the plain file there is left as it is.")
        }
        _ => eprintln!("Stopped serving {shown}."),
    }
    Ok(())
}

/// `sealctl file renew <path> -- <command>`: for a tool that writes its credential file. Stops
/// serving, runs the command, seals what it wrote in place of the secret, removes it and serves
/// the path again; when it writes nothing, the old secret is served again. Returns the
/// command's exit code.
pub fn renew(path: &Path, command: &[String]) -> Result<i32> {
    term::refuse_agent("sealctl file renew")?;
    need_daemon()?;
    let path = super::absolute(path)?;
    let shown = paths::tilde(&path);
    let (prog, args) = command
        .split_first()
        .ok_or_else(|| fail(exit::USAGE, "Say which command writes the file: -- <command>"))?;
    let (mut list, e) = served(&path)?;
    list.remove(&path);
    list.save()?;
    client::files_reload_if_running()?;
    super::remove_pipe(&path)?;
    let code = run_child(prog, args);
    // whatever happened, the path is served again, with the new value when there is one
    let mut sealed: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    let renewed = (|| -> Result<bool> {
        match super::look(&path)? {
            Found::Plain(_) => {
                let value = super::read_plain(&path)?;
                let own =
                    Store::configured()?.header(&e.secret)?.mode == sealctl_core::sealed::Mode::OwnApproval;
                seal(&e.secret, &value, own, &shown)?;
                super::zero_and_remove_sealed(&path, &value)?;
                super::make_pipe(&path)?;
                sealed = Some(value);
                Ok(true)
            }
            Found::Missing => {
                super::make_pipe(&path)?;
                Ok(false)
            }
            Found::Pipe(..) => Ok(false),
            Found::Other(what) => Err(fail(
                exit::ERROR,
                format!("{shown} is {what} now; left as it is."),
            )),
        }
    })();
    // read again: the command ran on this terminal for as long as it took
    if let Err(err) = Files::load().and_then(|mut list| {
        list.set(e.clone());
        list.save()
    }) {
        // not registered, so nothing would serve the pipe: the new file comes back
        if let Some(v) = &sealed {
            undo_pipe(&path, v);
        }
        return Err(err.context(format!("{shown} is not served")));
    }
    client::files_reload()?;
    match renewed? {
        true => eprintln!("Sealed the new {shown} as {}; serving it again.", e.secret),
        false => eprintln!("{prog} wrote no new {shown}; serving {} again.", e.secret),
    }
    let code = code?;
    Ok(code)
}

/// Runs the tool on this terminal and returns its exit code (128 + signal when killed). Ctrl-C
/// reaches the tool, which is in the same foreground group; sealctl waits for it and serves the
/// path again.
fn run_child(prog: &str, args: &[String]) -> Result<i32> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    let mut child = std::process::Command::new(prog)
        .args(args)
        .spawn()
        .map_err(|e| fail(127, format!("Cannot start {prog}: {e}")))?;
    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    let signals = signal_hook::iterator::Signals::new([SIGINT, SIGQUIT, SIGTERM, SIGHUP]);
    let handle = signals.as_ref().ok().map(|s| s.handle());
    if let Ok(mut signals) = signals {
        std::thread::spawn(move || {
            for sig in signals.forever() {
                if sig == SIGTERM {
                    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
                }
            }
        });
    }
    let status = child.wait().with_context(|| format!("waiting for {prog}"));
    if let Some(h) = handle {
        h.close();
    }
    use std::os::unix::process::ExitStatusExt;
    let status = status?;
    Ok(match status.signal() {
        Some(sig) => 128 + sig,
        None => status.code().unwrap_or(1),
    })
}
