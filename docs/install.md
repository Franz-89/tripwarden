# Installing Tripwarden as a Windows service

Run every command from a console started as administrator. `install`, `uninstall`, `start` and `stop` change the PC.

## Commands

| Command | What it does |
|---|---|
| `tripwarden install [--start]` | Installs, or installs over an earlier version. Run it from the folder that holds `tripwarden.exe` and `tripwarden-scan.exe`. |
| `tripwarden start`, `tripwarden stop` | Starts or stops the service and waits for it. Only administrators can. |
| `tripwarden uninstall` | Removes the service and the programs. Data and quarantine stay. |
| `tripwarden uninstall --delete-data` | Also deletes the data folder. Refused while there are files in quarantine. |
| `tripwarden uninstall --delete-data --delete-quarantine-too` | Also deletes the quarantine. Those files cannot be restored. |
| `tripwarden service` | Only for the service control manager. |

`tripwarden run --data <folder>` is unchanged and is for development.

### Commands on the running service

`show`, `history`, `quarantine` and `ignored` only read; the others need the administrator console.

| Command | What it does |
|---|---|
| `tripwarden show <finding>` | Everything about a finding: clues, programs, files, proposed actions with their numbers, revision. |
| `tripwarden act <finding> <action>... \| --all` | Runs the chosen actions. Refused while the service only observes. |
| `tripwarden dismiss <finding>` | Closes the finding without running anything. |
| `tripwarden ignore <finding> <clue> [--folder]` | Stops reporting what the clue is about. `ignored` lists, `unignore <item>` removes. |
| `tripwarden history`, `tripwarden undo <run> <step>... \| --all` | Lists what was run, and undoes it. |
| `tripwarden quarantine`, `tripwarden restore <item>`, `tripwarden delete <item>` | Lists the quarantined files, puts one back, or deletes one permanently. |
| `tripwarden set <observe-only\|full-script-logging\|hash-lists\|yara-rules> <on\|off>` | Changes a setting. |

`act`, `dismiss`, `ignore`, `undo`, `restore` and `delete` show what they will do and wait for `yes`. In a script, pass `--yes`; on a finding also `--revision <n>`, as printed by `show`, so that nothing unseen is approved. All accept `--pipe <name>`.

For scripts (JSON, exit codes) see [command-line.md](command-line.md).

## What is installed where

- `%ProgramFiles%\Tripwarden`: the two programs. Users may read and run them; only the system and administrators may change them.
- `%ProgramData%\Tripwarden`: data, log and quarantine, for the system and administrators only. The compiled YARA rules in it, `rules\yara-rules-*.compiled` or `rules.bin`, can also be read by the analyzer's container.
- Service `Tripwarden`: LocalSystem, automatic delayed start, restarted after 5 s, 30 s and 120 s when it fails, then left stopped. The count starts over after a day. It only observes.

The service does not reduce its privileges yet: which ones it needs has to be established on a running service first.

## Things to know

- **The programs are not signed.** `install` copies whatever is in its folder, and cannot tell a tampered program from a good one. It refuses links, keeps each program closed to writers while it copies it, checks the copy, and prints its SHA-256: compare that with the published one.
- Both programs load libraries from System32 only, so a file named like a library beside them, as in Downloads, is not loaded. They carry their C runtime and need nothing but Windows. A release build fails when a `RUSTFLAGS` variable drops that: add `-C target-feature=+crt-static` to it, or unset it.
- A folder that another account made, or that others may write in, is renamed to `<name>.set-aside-<number>` and nothing in it is used. Look into it, then delete it.
- Once a day, while the setting for the YARA rules is on, the service downloads the core package of [YARA Forge](https://github.com/YARAHQ/yara-forge) from GitHub, compiles it in the sandbox and uses it at once. The first look is two minutes after the start. The log says what came of each attempt. `tripwarden run` downloads only with `--update-rules`.
- `rules.bin`, compiled by hand, is used only while there are no downloaded rules. After replacing it, restart the service (`tripwarden stop`, `tripwarden start`): until then the analyzer cannot read the new file and the YARA rules are not applied.
- Only one `install` or `uninstall` runs at a time.
- `tripwarden stop` leaves the service stopped even when it did not end cleanly; the log says so.
- An upgrade that fails stops the new version and puts the old programs back. If the new one cannot be stopped, it is left in place: run `install` again.
- Each program is replaced in one step, so it is never missing. While they are replaced the service is disabled: after a power cut in that moment, run `install` again.
- A program that is running during an upgrade or uninstall is renamed, and Windows deletes it at its next start.
- Errors that keep the service from starting are in `%ProgramData%\Tripwarden\service.log` and in the Application event log, source `Tripwarden`. A service-specific exit code 1 means that it never started, 2 that it failed later.

## Trying it in a virtual machine

Never on a PC you use. Take a snapshot first.

1. Build: `cargo build --release -p tripwarden -p tripwarden-scan`.
2. Copy `tripwarden.exe` and `tripwarden-scan.exe` from `target\release` to a new folder in the machine.
3. `.\tripwarden.exe install`, then check with `sc qc Tripwarden`, `sc qfailure Tripwarden`, `sc qsidtype Tripwarden`, `sc sdshow Tripwarden` and `icacls` on both folders.
4. `tripwarden start`, `tripwarden status`; then, as an ordinary user, `sc stop Tripwarden` must be refused.
5. Wait for the log to say that the YARA rules are installed, then start an unsigned program from Downloads: the analyzer, started by the system, must load the rules.
6. Restart Windows: the service starts about two minutes later. Shut down and check in the log that it stopped in order.
7. Install again from a newer build while it runs; then uninstall from `%ProgramFiles%\Tripwarden` and restart.
8. As an ordinary user, before installing: make `C:\ProgramData\Tripwarden` with a file in it; `install` must set it aside.
9. The automatic test installs, starts, upgrades, stops and uninstalls. In an elevated PowerShell in a copy of the repository inside the machine:

```powershell
$env:TRIPWARDEN_VIRTUAL_MACHINE = '1'   # set only in the virtual machine
$env:TRIPWARDEN_VM_PROGRAMS = 'C:\tripwarden-build'   # the folder of step 2
cargo test -p tripwarden-win --lib -- --ignored install::machine
```

It deletes the data and the quarantine of the machine. The other ignored tests, for the actions, are in `crates/tripwarden-win/src/actions/tests/machine.rs`.
