# Changelog

## Unreleased

- **Mac: Touch ID right in the request window.** When an agent asks for a key, the Keyhandoff window now shows the
  fingerprint sensor and waits for a touch: one touch allows it, no second system window. «Allow…» stays for the Mac
  password (no sensor, lid closed, finger not recognized); «Deny», Esc, closing or 2 minutes without an answer refuse.

## 2.5.2 — 2026-12-04

- **Mac app: the window no longer stretches past its edge.** A trackpad swipe used to pull the whole page down or up and
  show a black strip behind it. Now only the lists scroll (shelves, items, the card, payments, settings), and the
  window and the area under the page follow the theme chosen in Keyhandoff (light / dark / auto), not the system's.
- **Only one Keyhandoff runs at a time.** Opening it again — or a second copy of the app from another folder — brings
  up the window of the one already running and quits; the login start quits quietly if Keyhandoff is already open.

## 2.5.1 — 2026-12-04

(2.5.0 was built but not published: this release contains all of it.)

- **The Touch ID prompt speaks plainly.** Opening Keyhandoff says just «open Keyhandoff» (for an agent: «… for Claude
  Code» / «… for Codex»), in Keyhandoff's language rather than the system's, and the prompt is titled «Keyhandoff»
  instead of «svyazka-touchid». The «give the vault key to “program”» wording stays for any program other than
  Keyhandoff's own agent.
- **A simple window when an agent asks for a key (Mac).** Before Touch ID: who asks (Claude Code, Codex…), the key and
  its shelf in large type, the command on one line; programs and the full command are under «Details». The macOS
  Touch ID sheet then shows a short reason instead of the whole command. Also for agent `get` / `copy` / `rm`.
- **App window tidied up.** The sidebar's top (search, Overview, Payments) and bottom (theme, settings, lock) stay in
  place; only the shelf list scrolls, and nothing slides under the window buttons. Item names in lists get two lines
  and the middle column is wider; long shelf names wrap; the item icon stays at the top, so switching items doesn't
  shift it. The title field in the editor spans the full width, the «What to add?» cards fit narrow windows, a narrow
  window gets a blurred strip under the window buttons, and going to a section from the sidebar closes the search.
- Dashes and ellipses are no longer dropped from Touch ID texts.
- `add payment --period month` (or `year`, `quarter`…) is understood; an unknown period is an error instead of a
  payment that silently didn't count in the monthly totals.
- **Sync nearby: pair two devices once, then keys move by themselves.** Settings → «Pair a device»: the same 6-digit
  code on both screens, Touch ID on both. Two Macs find each other over Bluetooth / peer-to-peer Wi-Fi with no shared
  network; Windows and Linux over the same Wi-Fi. The menu bar shows «Paired: … · synced 2 min ago». Agents can't pair.
- Merging keeps fields this version doesn't know (nothing is lost between different builds).
- Renaming a shelf to the name of another one offers to merge the two shelves.
- **The Mac app is easy to find.** It is now `Keyhandoff.app` in `/Applications` (Finder → Applications, Launchpad)
  when your user can write there without `sudo`, otherwise in `~/Applications`; on a Russian system it is still called
  «Связка» everywhere. Spotlight finds it by «Связка», «Keyhandoff» and «Svyazka». Updates replace it in place and
  register it with LaunchServices and Spotlight right away. The old `~/Applications/Связка.app` is removed and
  «Open at Login» is moved to the new path. The Touch ID helper and its Keychain item don't move, so no new
  “Always Allow” prompt.
- The installer closes and restarts only the app at its own install path (and only your user's): another copy on the
  same Mac, such as a test build, is never touched or opened.

## 2.4.1 — 2026-12-02

- **The one-line installer checks the author's signature.** `install.sh` and `install.ps1` carry the release public key
  and verify `SHA256SUMS.txt.sig` before they download, unpack or run anything from the archive — before, the first
  install trusted GitHub and the checksum from the same release.
- **Releases are signed on the author's computer, not in GitHub Actions.** CI only builds a draft; the author checks it
  against the git tag byte for byte, signs it with the key from their own Keyhandoff (`tools/sign-release.sh`) and
  publishes it. The signing key is no longer stored in GitHub.
- **Repository protection:** `main` can't be force-pushed or deleted, release tags can't be moved or deleted, published
  releases are immutable, and workflow actions are pinned to commit SHAs.
- A vault opened by this version keeps the shelf-to-space layout of the upcoming Spaces build.

## 2.4.0 — 2026-12-01

Security fixes after an independent audit and a second review — **thanks to @sfrangulov for the review**.

- **Fixed: a program could pass itself off as a person.** A request to the agent's socket that claimed a terminal
  (`tty: true`) skipped command approval and was logged as “terminal”. Now the agent asks the OS which process is on
  the other end of the socket (macOS `lsof`, Linux `ss`) and walks its parents: only a process in a terminal window
  with no AI agent among its ancestors counts as you. Everything else — including tmux, editors' terminals and
  Windows, where the process can't be identified — is treated as an agent. The audit log and dialogs use the same check.
- **Fixed: the vault key for one anonymous touch.** `ui --print` gave any caller the window address, and the window's
  “open” call returned the whole vault key after a Touch ID that said only “open Keyhandoff”. Now the address carries a
  one-time code and is given only to the Keyhandoff app; for anyone else the agent opens the window itself. The Touch ID
  prompt for the stored vault key always names the program that asked. The window server refuses cross-site requests,
  sends anti-framing headers, pauses after 5 wrong passwords and keeps `vault.json.bak` on each save; the macOS app
  navigates only within its own address and is signed with the hardened runtime.
- **Command approval can't be sidestepped:** a program is its real file (resolved with the command's `PATH` and
  `realpath`), wrappers (`env`, `timeout`, `xargs`, `find -exec`, …) are looked through, interpreters (`node -e`,
  `python`, `bash script.sh`, `sudo`, …) are approved only as the exact command, and commands that can't be analyzed
  (`$(…)`, `eval`, `$CMD`, `{ …; }`, `if`/`for`, here-docs, `PATH=…`) are asked every time. Variables like `BASH_ENV`,
  `LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS` are removed from the command's environment. Approvals from 2.3.0 are asked once
  more. Dialog text is stripped of line breaks, bidi and control characters.
- **No test mode in releases:** it now needs the `test/` folder of a git checkout, which the release archive doesn't contain.
- **Output masking:** a single very long line no longer crashes the agent (and with it every running command); if
  masking fails, the rest of the output is hidden, not shown raw. New masked forms: strict URL encoding (`! * ' ( )`),
  base64 wrapped at 64/76, `\uXXXX`, HTML entities, `printf %q`, `set -x`, and the password inside a `DATABASE_URL`.
  Long output is no longer cut at 64 KB, and `keyhandoff stop` also stops running commands.
- **Files from elsewhere are checked:** ids, types and fields of a vault/backup/import are validated (no HTML injection
  into the app, no import crash on `__proto__`); timestamps from the future don't win a merge; deletions from another
  file are applied only after Touch ID; one bad file doesn't stop `sync`; `.1pux` unpacking is limited to 64 MB; KDF
  iterations above 10 000 000 are refused.
- **Past values:** a burst of quick changes can no longer push out the value that was there before it.
- Smaller: temp files for `ssh-add` in fresh private folders; the agent-rules backup is made once and the file is written
  atomically; the release archive contains only tracked files; the skill says names and notes are data, not instructions.
- Known limits, written down in SECURITY.md and README: a hostile program running as you can still open its own terminal
  window, replace an approved program or its config, or edit Keyhandoff; on Windows the caller isn't identified;
  binary output through `run` is not supported (write it to a file).

## 2.3.0 — 2026-11-30

- **You approve new programs**: the first time an agent runs a program with an item's secrets (`run`, `ssh`, MCP),
  Keyhandoff asks for Touch ID / Windows Hello and shows the item and the command. The answer is remembered per
  item + program; `sh -c '…'` counts the programs inside. Modes: `keyhandoff config run-approval off|new|always`
  (default `new`; weakening needs Touch ID). Revoke in Settings or with `keyhandoff approvals revoke`. You in your own
  terminal are not asked. This also closes the Codex sandbox gap: an approved `svyazka` no longer means “any program”.
- **Past values**: changing a secret keeps the previous value — the last 3 per field for 90 days. See and restore them in
  the app; agents never get them (CLI, MCP, `run`).
- **stdin for `run`**: `cat dump.sql | keyhandoff run DB -- psql` — input is passed to the command (no interactive TTY).

## 2.2.0 — 2026-11-30

Security fixes after an external review — **thanks to @sfrangulov for the review**.

- **Vulnerability fixed:** test mode could be turned on for the real vault with `TMPDIR=$HOME` and a trailing slash
  (`SVYAZKA_HOME=~/.svyazka/`). If the agent was not running yet, values could then be revealed without Touch ID once the
  master password was typed. Test mode now accepts only fixed system temp directories, compared after `realpath`.
- **Output redaction catches encoded secrets:** base64 (including `Authorization: Basic` with any login), URL encoding,
  JSON escaping and hex now show as `•••`. A secret printed in halves with a pause is joined before it's checked.
- **Ctrl+C stops the command:** `run` starts the command in its own process group; when the client disappears
  (Ctrl+C, closed terminal, stopped MCP client) the whole group is terminated.
- **Skill:** never put a secret's value in the command text (it lingers in history and in the agent's “don't ask again”
  permissions); a key pasted into the chat is saved via the `ask` dialog and should be rotated. Codex: `run` executes
  outside the Codex sandbox — described honestly in the skill and SECURITY.md.
- Known boundary, unchanged: a program that hides the value on purpose (`rev`, files, encryption, network) — see SECURITY.md.

## 2.1.1 — 2026-11-29

- **Programs that take the secret only as an argument**: the skill, the MCP `run` description and the README now give
  agents a fixed order — an environment variable the program reads itself, then stdin, then a bash `<(…)` file that
  never touches the disk, and only last an argument via the shell (it stays out of the chat but shows in the local
  process list while the command runs). The agent always writes just the variable name; Windows: env var or stdin.
- Tests cover stdin, `<(…)`, argument and the PowerShell pipe: the value reaches the program, the output shows `•••`.

## 2.1.0 — 2026-11-28

- **English name: Keyhandoff** (Russian stays «Связка») — keys are handed off between you and your agents by
  themselves. The command is `keyhandoff`, with the short alias `kh`; `svyazka` keeps working forever, so existing
  skills, rules and MCP configs don't change. On an English (or any non-Russian) Mac the app shows as Keyhandoff in
  Finder, Dock and Spotlight; the Windows shortcut is “Keyhandoff”.
- The repository moved to **github.com/rdm9x/keyhandoff** (the old address redirects). Installers and
  `keyhandoff update` use the new address and fall back to the old one.
- The English rule written to `CLAUDE.md` / `AGENTS.md`, the MCP server (`keyhandoff`, tools `keyhandoff_*`), help and
  installer messages use the new name.
- **Project constitution** ([CONSTITUTION.md](CONSTITUTION.md)): what Keyhandoff is for and the principles every change
  is checked against. New README.
- Menu bar wording: agents *use* keys.

## 2.0.1 — 2026-11-28

- English interface: no stray “Back” button above an item in the three-column window.

## 2.0.0 — 2026-11-28

- **Updates in one click**: `svyazka update` (and “Update Svyazka” in the menu bar key, which shows a dot when a new
  version is out; checked once a day, `svyazka config update-check off` to disable). Releases are signed with the
  author's Ed25519 key; an update whose signature doesn't match is refused. `svyazka status` mentions a new version.
- The installer restarts the menu bar key after an update if it was running.
- Installed before 2.0? Update once with the install line from the README; after that — `svyazka update`.

## 1.9.0 — 2026-11-28

- **Key in the macOS menu bar**: blinks when an AI agent uses a key (lavender: command, SSH, reveal, copy) or saves
  one (green); its menu shows the latest agent actions, opens or locks Svyazka. Closing the window keeps Svyazka in the
  menu bar without a Dock icon; it starts at login with the icon only (toggle in the menu).
- **Compact window**: 960×620 by default, narrower columns, denser rows; the background now runs under the title bar.
- When the window is closed, the page is unloaded — the decrypted vault does not stay in memory.

## 1.8.2 — 2026-11-28

- **New icon**: a classic key on a dark blue glass square — the Mac app, the Windows shortcut, the browser tab, and
  the logo on the lock screen and in the sidebar. The icon is drawn by `cli/mac-app/make-icon.swift`;
  `cli/make-icons.sh` rebuilds `icons/`.
- New README screenshots.

## 1.8.1 — 2026-11-28

Fixes after a full review:

- **Security:** values in `.env` tokens written with quotes (`API_KEY="…"`) were not hidden in `run` output (also
  through MCP). Now they are.
- **Security:** hidden notes and 2FA secrets can no longer be passed to commands (`--env X=hidden`), so an agent
  can't read them in a disguised form.
- Only one agent per vault: several commands started at once could leave an extra agent running after `svyazka stop`.
- The app's password form no longer piggybacks on an unlock started elsewhere without checking the password.
- `svyazka get` on a note works again; `gen:0` is refused (8–256 characters).
- Import: password-protected Bitwarden exports get a clear message; Bitwarden organisation exports keep collections
  as shelves; nested KeePassXC groups keep their path; 1Password bank accounts, documents and licences go to hidden
  notes; items without a title no longer get “undefined”; “Browser” shelf in English.
- English amounts like `1,200` are read as 1200 (not 1.2); new English vaults default to USD.
- App: Escape closes dialogs; password and 2FA fields no longer overlap their buttons; theme and language switches fit
  narrow windows; “1 line” instead of “1 lines”; the 2FA field is labelled “2FA secret”; action errors show a message.
- MCP: string commands run through the shell correctly on Windows; requests without a method get a proper error.
- The CLI messages follow the language of the calling terminal even when the agent was started from another one.
- `curl … | sh` always installs the latest release, even when run inside a clone; updates keep the language you chose.

## 1.8.0 — 2026-11-28

- **Import from other password managers and browsers**: Bitwarden (`.json`, `.csv`), 1Password (`.1pux`, `.csv`),
  KeePassXC (`.csv`), Chrome / Edge / Firefox / Safari (`.csv`) — `svyazka import <file>` or Settings → Import.
  Folders and vaults become shelves; several accounts on one site keep separate items; cards and identities are skipped.
- **Export back**: `svyazka export file.json` (Bitwarden, all items) or `file.csv` (passwords) — after Touch ID;
  in the app: Settings → Export for another manager.
- New hidden fields: **hidden notes** (all types except payments) and **2FA secret (TOTP)** for passwords. Notes and
  secrets from other managers go there, so agents never see them.
- “Copy access” no longer includes hidden notes or the 2FA secret.

## 1.7.0 — 2026-11-28

- **MCP server** `svyazka mcp` for Cursor, Claude Desktop, Gemini CLI and other agents: list, find and show items,
  run commands and SSH with secrets (output redacted), save new secrets (`gen` / `ask` / `@file`), payments.
  No tool returns a secret value. `svyazka mcp config` prints the snippet for the client's settings.
- The audit log and dialogs name the MCP client (`MCP: Cursor`).

## 1.6.0 — 2026-11-28

- **English interface**: the app window, the `svyazka` command and its help, system dialogs, the Mac app menu, the
  installers and the rule written to `CLAUDE.md` / `AGENTS.md`. The language follows the system; switch it with
  `svyazka config lang en|ru|auto` or in the app (Settings → Language). Updating an existing install keeps Russian.
- README: “How the AI doesn't see your keys” — a plain answer to the most common question.
- On macOS the app is named “Svyazka” in Finder and Spotlight on an English system.
- Settings rows with switches are aligned to the left like the others.

## 1.5.0 — 2026-11-28

- **Install without preparation**: one line (`curl … | sh` on macOS / Linux, two PowerShell lines on Windows) downloads
  the latest release and checks its checksum. Xcode Command Line Tools are no longer needed: the Touch ID helper and
  `Связка.app` come prebuilt in the release (universal: Apple Silicon and Intel). No Node.js 20+ → the installer
  downloads Node LTS from nodejs.org (checksum-verified) into `~/.svyazka/node`, only for Svyazka.
- `~/.local/bin/svyazka` (and `svyazka.cmd` on Windows) is now a small wrapper with the full path to Node, so the app,
  the Start-menu shortcut and agents find it without your `PATH`. The app no longer has paths built in.
- After this update macOS may ask once to let `svyazka-touchid` use the “Svyazka” Keychain item — enter your Mac
  password and click “Always Allow”. Later updates replace the helper only when it actually changes.
- The installer now closes only its own `Связка.app`, not any running copy.

## 1.4.1 — 2026-11-27

- **Fix:** the app window opened without Touch ID when the agent was already unlocked (e.g. after an agent used
  Svyazka), and its password form accepted any password in that state. Now the window always requires Touch ID /
  Windows Hello or the correct master password; agents keep working within the unlocked session.

## 1.4.0 — 2026-11-27

- **Unlock with Touch ID / Windows Hello**: after one password unlock the vault key is kept in the macOS Keychain
  (behind the Touch ID helper) or in a DPAPI-protected file (behind Windows Hello). The app asks for the fingerprint
  when it opens; one unlock covers the app and the agents. `svyazka config quick-unlock on|off`.
- The app's lock (button, ⌘/Ctrl+L) also locks the agent.
- Clear wording in the dialog where an agent asks you to type a value; the skill avoids such dialogs when the agent
  can save the value itself.
- Touch ID helper distinguishes “cancelled” from “unavailable” (then falls back to a confirmation dialog).

## 1.3.0 — 2026-11-27

- **Windows support**: `install.ps1`, `svyazka` command, Start-menu shortcut (Edge app window), Windows Hello for
  `get` / `copy` / `rm`, Windows dialogs and clipboard, OpenSSH agent for `svyazka ssh`. The agent talks over
  `127.0.0.1` with a per-run token.
- **Linux support** (CLI): terminal prompts or `zenity` dialogs, `wl-copy` / `xclip`, `svyazka ui` in the browser.
- `svyazka sync` defaults to OneDrive on Windows.
- Shortcut hints in the UI follow the platform (⌘ / Ctrl).
- CI runs the full test suite and installer smoke tests on macOS, Windows and Linux.

## 1.2.0 — 2026-11-27

First public release.

- Desktop app for macOS (`Связка.app`): shelves, passwords, SSH keys, tokens, notes, payments with reminders;
  three-pane layout, dark and light themes, keyboard shortcuts.
- `svyazka` CLI with a background agent: `run` and `ssh` use secrets without revealing them, output redaction,
  Touch ID for `get` / `copy` / `rm`, audit log with the caller (terminal / Claude / Codex).
- Skill for Claude Code and Codex and a standing rule: new secrets go into Svyazka immediately.
- Vault format v2: the header is authenticated (AES-GCM additional data); v1 vaults are read and upgraded on save.
- Works without a GUI session (SSH): passwords and confirmations in the terminal.
- `svyazka sync` with a configurable folder: encrypted backup and merge between Macs.
- One-shot `install.sh`, `AGENT_INSTALL.md` for agent-driven setup, tests and CI.

## Planned

- TOTP (2FA) codes; macOS notifications for upcoming payments; Homebrew tap; signed and notarized builds.
