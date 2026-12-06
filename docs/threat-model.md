# Threat model

In sealctl, keys are derived from 24 words held by the phone app and handed to a paired
machine when the phone approves. Wire formats and keys: [protocol.md](protocol.md).

## Protected against

- **Stolen or lost disk, backup or cloud bucket.** Volumes (APFS, LUKS2, sparse bundles),
  restic repositories and the secret store are encrypted with keys that are never written to
  disk on the machine.
- **A stolen laptop that is Locked or off.** The machine holds only its pairing key; object
  keys come from the phone, which shows the request with the machine's name and asks.
- **The relay.** Requests are sealed to the phone's box key and signed with the pairing key;
  replies are sealed to a one-time key of that request and signed by the phone. The relay sees
  ids, sizes and timing, never a key or a secret name. A recorded reply cannot be opened later:
  the one-time key lives only in memory until the reply arrives.
- **AI agents reading secrets by mistake.** Agents get values only inside the environment of a
  program run with `sealctl run`, whose output is masked, or through git and the AWS CLI using
  the credential helpers. What the CLI enforces on its own, with no setup: `secret get`,
  `seal`, `unseal`, `recover`, `buy` and `unpair` refuse inside an agent; the credential helpers
  (`git credential`, `aws credentials`) answer inside an agent only when git or the AWS CLI
  started them, judged by the executables of their parent processes, so an agent calling one
  directly gets exit 8 whether its stdout is a pipe or a terminal. What needs the hooks and
  deny rules (`sealctl ai install`): blocking `cat .env`, environment dumps, `echo $KEY`,
  clipboard reads, `git credential fill`, and changes to the agent variables. See
  [ai-agents.md](ai-agents.md).
- **A `.sealctl.toml` from a cloned repository.** A project file names secrets for
  `sealctl run`. A person's run uses one only once it is trusted on this machine (its path and a
  hash of its content): the first time, and after every change, sealctl lists the secrets it
  names and asks at the terminal; without a terminal it refuses until `sealctl project trust`.
  Inside an agent nothing is trusted: the agent's use goes to the phone, which shows the agent,
  repository and names.
- **A reflexive tap on a sensitive request.** Handing objects back (`unseal`) and taking over
  existing ones (`seal`) are level 2 (biometrics on the phone, proximity or the number shown at
  the terminal); `unseal --all` is level 3: the number match, a signed plan the CLI cannot leave,
  and a two-hour delay away from a trusted place, announced on every paired machine and
  cancellable from any of them.
- **An own-approval key kept for a session.** An `own` card offers "Allow once" first and "Allow for this session" second; the second is an explicit choice on the phone. The daemon then holds that one key in memory until the lock, like the store key, and uses it without asking only for the same agent (or no agent) that was allowed. A person who wants every use approved keeps answering "Allow once".
- **Losing the phone or the machine.** The 24 words open every object (`sealctl recover`), and
  a phone restored from the same words has the same keys and pairings.

- **Boot volumes (Linux, SPEC 13.1).** A volume in boot mode is unlocked at every boot only
  after a tap on the phone: a stolen disk, or the machine booted elsewhere, gets nothing without
  it. The sudoers file `boot enable` installs lets the owner run exactly the `cryptsetup open`,
  `cryptsetup close`, `mount` and `umount` of that volume (and `chown`/`chmod` of its
  mountpoint) as root without a password, nothing else.

## Not protected against

- **A compromised machine while the session is Open.** The daemon holds the keys in memory and
  answers any process of the same user on its socket (peer uid checked). Mounted volumes are
  plain to anything running as you. Lock (`sealctl lock`, or from the phone) when you step
  away; the idle allowance does it for you.
- **A mounted boot volume.** By design it stays mounted across locks, the idle allowance and
  the hard stop: its key lives in the kernel (dm-crypt) and its files are plain to root and to
  its owner until `sealctl volume close` or shutdown, as for any mounted LUKS volume.
- **Malware that pretends to be you, not an agent.** Agent detection uses the environment
  variables agents set and, for the credential helpers, the agent's program among the parent
  processes; the helpers' check of who started them reads executable names. These guard
  against mistakes and a curious agent, not against code running as you that sets out to get
  around them: it can drop the variables, run a copy of a shell named `git-remote-https`, or
  make git itself print a token (its trace output with redaction turned off, a credential
  helper of its own, a command one of git's transports runs from its configuration). Hooks
  deny the known ways when installed, and every value given out is a use the phone logs.
- **A desktop notification that misnames the request.** For the SSH agent, the notification's
  text ("Sign a git commit · sealctl/app", "SSH login to github.com") comes from the program
  that connected: its executable, arguments, folder and parent processes. Code running as you
  can run `ssh-keygen` or `ssh` with arguments of its choosing, so the text is a hint to look
  at the phone, not a verified statement. What is approved is what the phone shows, which
  comes from the request itself.
- **Programs run with `sealctl run`.** They get the values they are given, by design. Trusting
  a project file trusts the names it maps for the commands run there, not what those commands
  do with the values.
- **A malicious relay holding back or delaying messages.** It cannot forge a reply or release a
  delayed one early (the machine checks the signed not-before time), but it can drop notes and
  messages.
- **Loss of the 24 words.** Unrecoverable by design.

## Assumptions

- The phone's platform keychain and biometrics behave as documented.
- The crates behind sealctl-core (HKDF, HPKE, Ed25519, X25519, ChaCha20-Poly1305, BIP39) and the
  OS tools (APFS, LUKS2, hdiutil, restic) are correct.
- The words are kept on paper, offline, and typed only into the phone app or `sealctl recover`
  and `--words`.
