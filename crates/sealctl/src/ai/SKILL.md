---
name: sealctl-secrets
description: Store and use API keys, tokens and other credentials with sealctl (approved on the user's phone) without ever seeing their values, and put sealctl's other features to work — SSH keys and signed git commits, git and AWS credentials, encrypted volumes (including volumes a Linux server unlocks at boot after a phone approval), encrypted backups, and finding keys left in .env files, shell files and histories. Use whenever a task needs a credential — running a command or tests that need an API key, a .env file, "store this key", "which keys do I have" — or when the user is about to paste a secret, when a signed git commit or tag, git push or ssh waits or fails with "agent refused operation", or when the task involves encrypted storage, backups, or a server's data that must be unlocked at boot.
---

# Secrets with sealctl

This machine keeps API keys and other credentials in **sealctl**: sealed with keys that the
user's phone hands out, opened only into the environment of the program that needs them.
Your job is to let programs **use** secrets while you never **see** them. Values are never
needed: use `sealctl run`.

## Rules

1. Never ask the user to paste a secret into the chat, and never print, echo, log, `cat` or
   read a secret value — not from `.env` files, the environment, the clipboard or sealctl.
   If a user is about to paste one, stop them: a pasted secret stays in the transcript.
2. Never write a secret value into a file (code, config, `.env`, tests, docs). Reference it by
   environment variable name instead.
3. When a sealctl command prints `Waiting for your phone`, tell the user to approve on their
   phone and wait. Do not retry or loop.
4. A declined request (exit code 4) means stop and ask the user what they want.
5. A command sealctl refuses inside an AI agent exits 8. Don't look for a way around it: give
   the user the exact command to run in their own terminal, and say what it will do.

Exit codes worth knowing: 4 declined on the phone · 5 no answer in time (ask the user, then
try once more) · 8 refused inside an agent, or needs a terminal · 9 not found (secret, volume,
backup) · 10 wrong words or wrong key (the user's to sort out) · 11 a volume is busy (the
message names the process) · 13 stopped part way (`--resume`, run by the user).

## The session

- **Locked**: sealctl holds no keys. The first use asks the phone to open the session.
- **Open**: uses go through without asking, except an AI agent's first use of a secret in a
  repository (the phone shows the agent, repository and names; the user can remember the
  answer) and secrets that ask on every use.
- It locks after the idle allowance, at the hard stop (02:00, or 24 h after the day's first
  approval), or when the user locks it. A lock wipes the keys and closes volumes.
- `sealctl status` shows which, without asking the phone. Don't run `sealctl lock` or
  `sealctl open` unless the user asks: a lock closes their volumes.
- A secret set with `--own-approval` asks on every use. From 0.7.4 its card on the phone also
  offers **Allow for this session**: that agent's later uses then go through until the lock.

## Signed commits, git push and ssh

On a machine where sealctl serves SSH keys (`sealctl git setup`, `sealctl ssh`), a signed
`git commit` or `git tag`, `git push` over SSH and `ssh` ask the user's **phone**, not this
computer. They print nothing while they wait: git hides the signer's output.

- **sealctl does not change when you commit, tag, push or ssh.** Do it whenever you
  normally would. The request on the phone *is* the user's approval: do not ask the user
  for permission or a "ready" word first, and do not hold work back waiting for one. When
  the session is Open, signing usually goes through without asking at all.
- When you run such a command, say in one short line that the phone may ask (for example
  "Committing; approve on your phone if it asks"). Let it wait; there is no prompt on
  this computer.
- `agent refused operation` (or `signing failed`) means the phone declined it or nobody
  answered in time. Say so once, carry on with other work, and try again at the next point
  where you would commit anyway, or when the user says so. Don't retry in a loop, and do
  not switch to unsigned commits (`--no-gpg-sign`, `commit.gpgsign=false`) or another key
  unless the user asks for that. The hook blocks turning signing off.
- `sealctl status` shows whether the session is Locked, Open or Waiting for the phone (it never
  asks the phone itself).

## Store a secret

Ask the user to **copy** the key (from the provider's website or their password manager),
then run:

```sh
sealctl secret set <project>/<name> --from-clipboard     # e.g. myapp/openai-api-key
```

It reads the clipboard, stores the value sealed and clears the clipboard. Names are paths:
`<project>/<what>`, lowercase with dashes. Add `--force` to replace an existing secret, and
`--own-approval` for one the phone should approve on every use (a production deploy key).

To move an existing `.env` file into sealctl, tell the user to run (you don't need to read it):

```sh
sealctl seal env .env --prefix <project> --delete
```

This stores every variable and writes `.sealctl.toml` (variable → secret name), which is safe
to commit. `sealctl secret rm <name>` and `sealctl secret mv <old> <new>` tidy names.

## Use secrets

```sh
sealctl run -- <command>                       # uses .sealctl.toml in the current directory
sealctl run -e OPENAI_API_KEY=myapp/openai-api-key -- <command>
sealctl run --no-project -e K=myapp/key -- <command>   # ignore .sealctl.toml
```

The program gets the real values in its environment. Its output reaches you with every
secret value replaced by `****`, so test output and errors are safe to read. Prefer adding a
mapping to `.sealctl.toml` over ad-hoc `-e`; a `[command."…"]` section gives a secret only to
commands that start with those words:

```toml
[env]
OPENAI_API_KEY = "myapp/openai-api-key"

[command."npm run deploy"]
DEPLOY_TOKEN = "myapp/deploy-token"
```

sealctl trusts a `.sealctl.toml` on first use: after you add or change one, the user's own next
`sealctl run` there asks them to trust it. That is expected; never run `sealctl project trust`.

## Look around (safe)

```sh
sealctl secret ls          # names only; marks secrets that ask on every use
sealctl status             # session, volumes, SSH keys, this machine — no secrets
sealctl doctor             # setup checks: paired, relay, clock, daemon, hooks, tools
sealctl inventory          # objects this machine knows (store, volumes, backups, keys)
sealctl volume ls          # volumes, mounted or closed, last backup
sealctl rules              # remembered agent answers on this machine
sealctl ai status          # which agents have the hooks and this skill
```

## What else sealctl can do

Suggest these when the task calls for them. "You" means you may run it when the user wants
it; "User" means give the user the exact command for their own terminal.

| Need | Command | Who |
| --- | --- | --- |
| Keys left in `.env` files, shell rc files, shell histories or `~/.aws/credentials` | `sealctl scan --dry-run` to list them (file, line, first 4 characters), then `sealctl scan` (`--home` adds `~`) to seal them and leave references | User (refused inside an agent) |
| A token for git over HTTPS | User stores it: `sealctl secret set git/<host> --from-clipboard`; then `sealctl git credentials <host>`. `git push`/`fetch` then get it from sealctl | You, once the user stored it |
| AWS keys | `sealctl scan` moves `~/.aws/credentials` profiles into sealctl and sets `credential_process`; `aws …` then works as before | User runs the scan |
| An SSH key held by sealctl | `sealctl ssh keygen <name>` (prints the public key), `sealctl ssh pubkey <name>`, `sealctl ssh setup` (the `~/.ssh/config` lines) | You |
| An existing SSH key file moved into sealctl | `sealctl seal ssh <file>` | User |
| Signed git commits | `sealctl git setup [--local] [--key <name>]` | You, when asked |
| An encrypted folder for data (APFS or sparse bundle on macOS, LUKS on Linux) | `sealctl volume create <name> [--kind …] [--size 50g] [--mountpoint M] [--manual]`; `volume open`/`close <name>`. Without `--manual` it mounts when the session opens and closes at the lock | You, when asked (asks the phone; LUKS asks for `sudo`) |
| A Linux server's data unlocked at every boot (see below) | `sealctl volume create … --kind luks --boot` or `sealctl volume boot enable <name>` | User |
| Encrypted backups (restic) of a volume or folder | User: `sealctl backup init <name> --from <volume or folder> --repo <URL>` (asks for the storage credentials itself). Then `backup run <name>`, `backup snapshots <name>`, `backup check <name>`, `backup restore <name> --target <dir>`, `backup policy`, `backup schedule install` | `init`: User; the rest: You, when asked |
| A store folder shared through a synced folder or git clone | `sealctl secret store --use <folder>` | You, when asked |
| Hand everything back in plain, standard form (leaving sealctl, or one object) | `sealctl unseal <object>` / `--all` (confirmed on the phone, with a delay for `--all` away from a trusted place) | User |
| Take over a volume, backup, SSH key or secret the user already has | `sealctl seal <kind> …` | User |
| Open an object with the 24 words alone (no phone, no network) | `sealctl recover <target>` | User |
| Move to new words, or re-encrypt | `sealctl migrate` | User |
| Agent hooks and this skill for other agents | `sealctl ai install [tool]` | You, when asked |

## Boot volumes (Linux servers, from 0.7.4)

For a headless server whose service keeps its data on an encrypted LUKS volume: at every boot
a system unit asks the phone for that one volume's key (the card names the machine and the
volume, one tap), mounts it, and keeps it mounted through locks, idle time and the hard stop.
Only `sealctl volume close <name>`, `volume rm` or shutdown closes it. It needs Linux with
systemd and `cryptsetup`; nobody has to log in.

The commands install a systemd unit and a sudoers file as root, so they are refused inside an
agent. Give the user these, filled in:

```sh
sudo apt install cryptsetup                       # once, if missing
sealctl volume create data --kind luks --size 100g --path /srv-data.luks \
  --mountpoint /srv/data --boot [--owner svc:svc --mode 0750]
# or, for an existing LUKS volume:
sealctl volume boot enable data [--owner svc:svc --mode 0750]
```

On a terminal these ask for the phone and the `sudo` password; without one they print the
root commands to run. `--owner`/`--mode` let a service account use the data. A service that
keeps data there adds `After=sealctl-volumes.target` (or `Requires=` and
`After=sealctl-volume@data.service`). To check without rebooting:
`sudo systemctl start sealctl-volume@data` and `journalctl -u sealctl-volume@data`.
`status` and `volume ls` show it as `mounted (boot)`. `sealctl volume boot disable <name>`
removes the unit (user only).

## Never run

`sealctl secret get`, `sealctl recover`, `sealctl seal`, `sealctl unseal`, `sealctl unpair`,
`sealctl project trust`, `sealctl scan`, `sealctl migrate`, `sealctl cancel`,
`sealctl volume boot …` and `volume create --boot`, the `seal` aliases (`sealctl secret
import-env`, `sealctl volume import`, `sealctl ssh import`), the credential helpers
(`sealctl git credential`, `sealctl aws credentials`), `printenv`/`env` dumps,
`echo $SOME_KEY`, `cat .env`, `pbpaste`, `git credential fill`. sealctl itself refuses the
sealctl ones inside an AI agent (the credential helpers answer only git and the AWS CLI
themselves, so `git push` and `aws …` work); the installed hooks deny the others. If the user
needs a value themselves, they run `sealctl secret get <name> --clip` in their own terminal.
