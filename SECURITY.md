# Security

Keyhandoff stores your most sensitive data, so here is exactly what it does and does not protect against.
It has **not** been independently audited.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** (Security → Report a vulnerability) instead of a public issue.
You should get a reply within a week.

## Design

| Part | How it works |
|---|---|
| Vault file | `~/.svyazka/vault.json`, mode `0600`, directory `0700`. One JSON object: format header + AES-256-GCM ciphertext. |
| Key | PBKDF2-SHA256, 600 000 iterations, 16-byte random salt, from your master password. Files with fewer than 100 000 iterations are rejected. |
| Integrity | Format v2 binds the header (`app`, `v`, `kdf`, `iter`, `salt`) as GCM additional data — tampering with parameters makes decryption fail. Fresh 12-byte IV on every save. |
| Agent | Started on demand; one per vault folder (`agent.lock` with its pid — a second agent exits, a stale lock is taken over), holds the derived key in memory. macOS/Linux: Unix socket (`0600`). Windows: `127.0.0.1` on a random port; a random token in `~\.svyazka\agent.json` (your profile) must accompany every request, others are dropped. Locks after 30 min idle and after 8 h in any case. Never writes plaintext to disk. |
| Unlock | Touch ID / Windows Hello if quick unlock is on (default), otherwise a system dialog for the master password (macOS `osascript`, Windows Forms, Linux `zenity`). Without a GUI session (SSH) — the master password in the terminal of the calling command. |
| Quick unlock | After a successful password unlock the derived **vault key** (not the password) is stored: macOS — login Keychain item created by the `svyazka-touchid` helper, which reads it only after Touch ID (other programs get a macOS access prompt); Windows — a file encrypted with DPAPI for your user, decrypted only after Windows Hello. The gate is enforced by Keyhandoff's helper, not by hardware: a process running as you on Windows could decrypt the DPAPI file without Hello. Changing the master password changes the salt, so an old stored key no longer matches and is deleted. `svyazka config quick-unlock off` deletes it. |
| Reveal / copy / delete | macOS: Touch ID (`LocalAuthentication`, falls back to the login password). Windows: Windows Hello (`UserConsentVerifier`: fingerprint, face or PIN). Where neither is available — a confirmation dialog (weaker: any process of yours could click it). Without a GUI — the master password in the terminal. |
| `run` | Secrets are passed as environment variables to the child process. Output is scanned (`cli/redact.mjs`) and known secret values are replaced with `•••`: as is and line by line (lines ≥ 8 chars; `.env` values with and without quotes), URL-encoded (several flavours, upper- and lowercase hex), JSON-escaped, hex, and base64 — any base64-looking run in the output is decoded and hidden if it contains a secret, which also covers `Authorization: Basic` with any login. The tail of the output (as long as the longest encoded form) is held back until the next chunk, so a secret printed in halves with a pause is joined before it is checked; after 300 ms of silence everything that cannot be the beginning of a secret is shown. The command runs in its own process group (a process tree on Windows); if the client disappears — Ctrl+C, a closed terminal, a stopped MCP client — the whole group is terminated (SIGTERM, then SIGKILL after 3 s). Hidden notes and 2FA secrets are never passed to commands (`--env X=hidden` is refused). For programs that don't read environment variables the skill and the MCP description prescribe, in order: an env var the program reads itself, stdin, a bash process substitution `<(…)` (no file on disk), and only last a command-line argument via the shell — the value then stays out of the chat but is visible in the local process list while the command runs. |
| `ssh` | The private key is piped to `ssh-add -t 900 -` — it lives in your ssh-agent for 15 minutes and never touches disk. On Windows, if the OpenSSH agent rejects the lifetime, the key is added without it and removed by Keyhandoff after 15 minutes. |
| Secrets as arguments | Refused (`--password hunter2` fails): they would end up in shell history and agent logs. Use `gen`, `@file`, `-` or `ask`. |
| Desktop UI | Served by the agent on `127.0.0.1` only, a random per-session token is required for the vault API (and for `/api/unlock`, which hands the page the vault key after Touch ID / Windows Hello or the master password), the `Host` header is checked (DNS-rebinding), only a fixed allowlist of static files is served. The page decrypts the vault itself with your master password. CSP: no external connections. |
| Installation | The one-line installer downloads the release zip from GitHub and checks it against the release's `SHA256SUMS.txt`. The macOS Touch ID helper and `Связка.app` in the zip are compiled from the tagged source by GitHub Actions (`release.yml`, universal arm64 + x86_64) and ad-hoc signed — not notarized by Apple, so the installer removes the download quarantine flag from just these two; a git clone compiles them locally instead. The helper is replaced only when its bytes change, because macOS ties the Keychain item to the helper's signature and asks once (“Always Allow”) after it changes. If Node.js 20+ is missing, the current Node LTS is downloaded from `nodejs.org` over HTTPS into `~/.svyazka/node` and checked against `SHASUMS256.txt` of the same Node release (this catches corrupted or tampered downloads from a mirror, not a compromise of nodejs.org itself; PGP signatures are not checked). Nothing else is downloaded; no `sudo`. |
| MCP server | `svyazka mcp` speaks MCP over stdin/stdout of the process the client starts, and calls the same agent as the CLI. Tools: list / find / show (no secret values), run and ssh (output redacted as in `run`), add (secret fields only as `gen`, `ask` or `@file` — plain values are refused), payments. There is deliberately no tool to reveal, copy or delete a value. The client's name from MCP `initialize` (sanitized) is shown in dialogs and the audit log as `MCP: <name>` — it is self-declared, like the Claude/Codex label. |
| Other managers | Import (`importers.js`) runs locally on the decrypted export; notes, hidden/concealed fields and 2FA secrets from the source go into secret fields (`hidden`, `totp`) that agents never see — `note`/`text` fields stay visible to agents by design. Export (`svyazka export`, Settings → Export) writes an **unencrypted** file: the CLI requires Touch ID / Windows Hello, refuses to overwrite, writes mode `0600` and logs it; the app (already unlocked by you) warns before downloading. There is no MCP tool for export. |
| Menu bar (macOS) | The key icon reads only `~/.svyazka/audit.log` (item names, never values) to blink on agent actions. Closing the window unloads the page, so the decrypted vault does not stay in memory; reopening asks for Touch ID again. Login start (`~/Library/LaunchAgents/local.svyazka.menubar.plist`, toggle in the icon's menu) shows only the icon — no window, no Touch ID prompt. |
| Updates | `svyazka update` downloads `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` from the latest GitHub release and verifies the Ed25519 signature with the public key shipped in the installation (`cli/release-key.pub`); only then the zip is downloaded, checked against the signed checksum and installed. The private key lives only in the author's Keyhandoff vault and the repository's Actions secret, so a tampered release on GitHub without the key is refused. Nothing is installed without the user's command; the menu bar checks once a day (`svyazka config update-check off` disables it — it is a request to github.com). The very first install (`curl … | sh`) still trusts GitHub over HTTPS plus the checksum. |
| Command approval | `run` / `ssh` by an agent (Claude, Codex, an MCP client, or any call without a terminal) asks the user with Touch ID / Windows Hello the first time a program runs with an item's secrets: the dialog names the caller, the item and the command text (variable names, not values). The answer is remembered per item + program (`sh -c '…'` is looked into: the programs inside the script count). Approvals and the mode live inside the encrypted vault, so an agent cannot forge them; weakening the mode (`always` → `new` → `off`) needs Touch ID. A person in their own terminal (TTY) is not asked. Revoke: `keyhandoff approvals revoke`, or Settings in the app. Limits: the caller is identified by environment and parent processes; a program deliberately detaching from the agent and faking a TTY would be treated as a person — that is malware-level behaviour, see the threat model. |
| Past values | `set` (and editing in the app) keeps the previous value of each secret field — the last 3 per field, for 90 days — inside the item, encrypted like everything else. They are shown only in the app; `get`, `copy`, `run --env`, `show` and MCP never return them. They are still scrubbed from `run` output. |
| Audit log | `~/.svyazka/audit.log`: time, caller (terminal / Claude / Codex), operation, item. Never values. |

## Threat model

On Windows the vault file relies on the default ACL of your user profile (`%USERPROFILE%`) instead of Unix modes.

**Keyhandoff protects against:**
- secrets leaking into AI agent conversations, terminal scrollback, logs, commits, and project files;
- a copied or stolen vault file or backup (an offline attacker has to brute-force PBKDF2 — use a strong passphrase);
- someone at your unlocked Mac revealing or copying a value without your fingerprint;
- an agent accidentally printing a secret it uses.

**Keyhandoff does not protect against:**
- **sandbox escape through `run`.** The command given to `run` / `ssh` is executed by the Keyhandoff agent, outside
  the calling agent's sandbox (e.g. Codex). Allowing `keyhandoff` / `svyazka` permanently in Codex therefore means
  allowing any command started through `run` — with the agent's own permissions, not the sandbox's. Since 2.3.0 a program
  the user hasn't approved for that item is not started without Touch ID / Windows Hello, so a permanent allow in Codex
  no longer means “any program”; approved programs still run outside the sandbox. The audit log shows every run.
- **malware running as your user while the vault is unlocked.** Like `ssh-agent` or a browser's password store, any
  process of yours can connect to the agent socket and ask it to run a command with secrets. Lock the vault
  (`svyazka lock`, ⌘L) when you don't need it.
- **a program deliberately exfiltrating a secret it was given** via `run`: reversing it (`rev`), splitting it across
  lines, encrypting it, writing it to a file and reading the file in a later command, or sending it over the network.
  Redaction catches the value and its common encodings (base64, URL, JSON, hex) printed by accident, not a program
  that hides it on purpose. It is a safety net, not a sandbox. Every `run` is in the audit log — review it.
- a compromised macOS, keyloggers, or someone who knows your master password;
- loss of the master password — there is no recovery. Keep a backup of the vault (`svyazka sync`) *and* remember the password.

## Test mode

The test suite answers dialogs through environment variables. This only works when **both** `SVYAZKA_TEST=1` is set
**and** the vault directory is inside a fixed system temp directory (`/private/tmp`, `/private/var/folders` on macOS;
`/tmp`, `/var/tmp` on Linux; `AppData\Local\Temp` and `%SystemRoot%\Temp` on Windows). The roots are not taken from
`TMPDIR`/`TEMP`, and paths are compared after `realpath`, so a trailing slash, `/.`, a symlink or `TMPDIR=$HOME` cannot
turn it on for the real `~/.svyazka`. (Before 2.2.0, `TMPDIR=$HOME SVYAZKA_HOME=~/.svyazka/` passed the check: if the
agent was not running yet, a command started with these variables ran it in test mode, and after the user typed the
master password values could be revealed without Touch ID. Reported by @sfrangulov.)
