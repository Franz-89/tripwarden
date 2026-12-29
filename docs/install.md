# Installing Tripwarden as a Windows service

Run every command from a console started as administrator. `install`, `uninstall`, `start` and `stop` change the PC.

## Commands

| Command | What it does |
|---|---|
| `tripwarden install [--start]` | Installs, or installs over an earlier version. Run it from the folder that holds `tripwarden.exe`, `tripwarden-scan.exe` and `tripwarden-ui.exe`: when one is missing nothing is changed. |
| `tripwarden start`, `tripwarden stop` | Starts or stops the service and waits for it. Only administrators can. |
| `tripwarden uninstall` | Closes the window and the icon of every user, then removes the service, the programs and what Windows shows of them. Data and quarantine stay. |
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

- `%ProgramFiles%\Tripwarden`: the three programs. Users may read and run them; only the system and administrators may change them.
- `%ProgramData%\Tripwarden`: data, log and quarantine, for the system and administrators only. The compiled YARA rules in it, `rules\yara-rules-*.compiled` or `rules.bin`, can also be read by the analyzer's container.
- Service `Tripwarden`: LocalSystem, automatic delayed start, restarted after 5 s, 30 s and 120 s when it fails, then left stopped. The count starts over after a day. It only observes.
- The icon beside the clock, for every user: the value `Tripwarden` in `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, with the full path in quotes and `--tray`. It is written last and removed first.
- The window, for every user: `Tripwarden.lnk` in the Start menu, `%ProgramData%\Microsoft\Windows\Start Menu\Programs`. Users cannot change it.
- The event source: the key `Tripwarden` in `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application`. Its message file is `EventCreate.exe` of Windows, whose messages are the text they are given: Event Viewer shows ours without a warning, and never loads or holds a file of ours.

The service does not reduce its privileges yet: which ones it needs has to be established on a running service first.

## Things to know

- **The programs are not signed.** `install` copies whatever is in its folder, and cannot tell a tampered program from a good one. It refuses links, keeps each program closed to writers while it copies it, checks the copy, and prints its SHA-256: compare that with the published one.
- The programs load libraries from System32 only, so a file named like a library beside them, as in Downloads, is not loaded. They carry their C runtime and need nothing but Windows. A release build fails when a `RUSTFLAGS` variable drops that: add `-C target-feature=+crt-static` to it, or unset it.
- A folder that another account made, or that others may write in, is renamed to `<name>.set-aside-<number>` and nothing in it is used. Look into it, then delete it.
- Once a day, while the setting for the YARA rules is on, the service downloads the core package of [YARA Forge](https://github.com/YARAHQ/yara-forge) from GitHub, compiles it in the sandbox and uses it at once. The first look is two minutes after the start. The log says what came of each attempt. `tripwarden run` downloads only with `--update-rules`.
- `rules.bin`, compiled by hand, is used only while there are no downloaded rules. After replacing it, restart the service (`tripwarden stop`, `tripwarden start`): until then the analyzer cannot read the new file and the YARA rules are not applied.
- Only one `install` or `uninstall` runs at a time: `Tripwarden.lock` in `%ProgramFiles%` says so. One that was left by a power cut keeps nobody out and goes with the next run.
- **`install` does not start the icon.** From the administrator console it would run with those rights. It starts for each user at the next sign in; until then, open Tripwarden from the Start menu.
- An upgrade or uninstall closes the window and the icon of every user. Those in the session of the console are asked to close, the others are ended: Windows does not let a message pass between sessions. Only programs that run from `%ProgramFiles%\Tripwarden` are closed, whatever others are called. One that cannot be closed is named with the number of its process, and both go on: after an upgrade it is the old version until the next sign in, when the icon of the others comes back too.
- A file or folder that another program holds up is waited for 15 seconds at each request, then given up; one that is merely not shared, for 2 seconds. While the programs are copied or replaced this ends the installation and the old version stays. For the shortcut it is a warning: run `install` again. An `uninstall` that cannot remove a program says so, with the service already removed: run it again.
- The shortcut is written as `Tripwarden.lnk.new` and then renamed. One left by a power cut is removed by the next `install` or `uninstall`.
- A value, shortcut or event source of the same name that is not exactly what `install` writes is never overwritten or removed. `install` and `uninstall` name it and go on without it: look into it, delete it, then run `install` again.
- The service grants nothing to its own entries. They are not reported because only an administrator can write in the folder they lead to; an entry with the same name that leads elsewhere is judged as any other.
- `tripwarden stop` leaves the service stopped even when it did not end cleanly; the log says so.
- An upgrade that fails stops the new version and puts the old programs back. If the new one cannot be stopped, or another program holds one of its files, all of it is left in place: run `install --start` again. An `uninstall` that gives up while the service is still stopping cannot start it: use `tripwarden start` later.
- The three programs are replaced together, so that they are always of one version: first the old ones are renamed to `<name>.old-<number>`, then the copies, `<name>.new-<number>`, get the names of the programs as second names. In between the programs are missing: for an instant, or for as long as another program holds up a rename, at most some 15 seconds for each. Whoever holds a file open can refuse a rename, and then the old programs get their names back, which nobody can refuse. The way back works in the same way. A single rename that replaces could be held up for ever by any user. What is left of these files goes with the end of the installation, the next run or the next start of Windows.
- While the programs are replaced the service is disabled. After a power cut in that moment run `install --start` again: without `--start` the service stays stopped. That run first puts back a program that is missing, so it is there even if the run then fails. When that cannot be done, because another program holds the folder, it stops and says so. A service that an administrator has disabled is enabled by `install`, and started only with `--start`.
- A program that is running during an upgrade or uninstall is renamed, and Windows deletes it at its next start.
- Errors that keep the service from starting are in `%ProgramData%\Tripwarden\service.log` and in the Application event log, source `Tripwarden`. A service-specific exit code 1 means that it never started, 2 that it failed later.

## Trying it in a virtual machine

Never on a PC you use. Take a snapshot first.

1. Build: `cargo build --release -p tripwarden -p tripwarden-scan -p tripwarden-ui`.
2. Copy `tripwarden.exe`, `tripwarden-scan.exe` and `tripwarden-ui.exe` from `target\release` to a new folder in the machine.
3. `.\tripwarden.exe install`, then check with `sc qc Tripwarden`, `sc qfailure Tripwarden`, `sc qsidtype Tripwarden`, `sc sdshow Tripwarden` and `icacls` on both folders.
4. `tripwarden start`, `tripwarden status`; then, as an ordinary user, `sc stop Tripwarden` must be refused.
5. Wait for the log to say that the YARA rules are installed, then start an unsigned program from Downloads: the analyzer, started by the system, must load the rules.
6. Restart Windows: the service starts about two minutes later. Shut down and check in the log that it stopped in order.
7. Install again from a newer build while it runs, also while an ordinary user holds `tripwarden.exe` or the folder open without sharing: it says so, and the old version runs on. Cut the power while it installs, then `install --start`. Then uninstall from `%ProgramFiles%\Tripwarden` and restart.
8. As an ordinary user, before installing: make `C:\ProgramData\Tripwarden` with a file in it; `install` must set it aside.
9. The window and the icon:
   1. After `install` no icon is there. Sign out and in, also as a second user: each has one icon, without administrator rights, and Tripwarden is in the Start menu.
   2. `tripwarden status` and the window show no finding about Tripwarden itself.
   3. With both users signed in and the window open, `install` again: both icons close and come back at the next sign in. Then `uninstall`: icons, Start menu entry, value and event source are gone.
   4. In PowerShell, `Write-EventLog -LogName Application -Source Tripwarden -EventId 1 -EntryType Warning -Message 'a test: 100%'`: Event Viewer shows this text and no line about a missing description.
   5. Before `install`, make a value `Tripwarden` in the `Run` key, and in another try a `Tripwarden.lnk` in the Start menu, that lead to another program: `install` names them and leaves them, and so does `uninstall`.
   6. As an ordinary user, run a copy of `tripwarden-ui.exe` from Downloads: `install` and `uninstall` leave it running.
   7. Over an installation of an earlier version without the window: `install` adds everything.
10. The automatic tests install, start, upgrade, stop and uninstall, and close an icon. In an elevated PowerShell in a copy of the repository inside the machine:

```powershell
$env:TRIPWARDEN_VIRTUAL_MACHINE = '1'   # set only in the virtual machine
$env:TRIPWARDEN_VM_PROGRAMS = 'C:\tripwarden-build'   # the folder of step 2
cargo test -p tripwarden-win --lib -- --ignored install::machine
```

It deletes the data and the quarantine of the machine. The other ignored tests, for the actions, are in `crates/tripwarden-win/src/actions/tests/machine.rs`.
