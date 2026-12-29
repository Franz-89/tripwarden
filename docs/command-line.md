# Using Tripwarden from a terminal or a script

`tripwarden help` lists the commands; `tripwarden help <command>` (or `<command> --help`) says
what one does, its options, examples and how it can end. After `--` everything is a name, also
what begins with `-`: `tripwarden scan -- -odd-name.exe`.

## Exit codes

The same with and without `--json`.

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | failed, or not everything asked for was done |
| 2 | needs a terminal started as administrator |
| 3 | the command line makes no sense |
| 4 | the service is not running, or cannot be reached |
| 5 | refused as things stand: changed meanwhile, busy, only observing, nothing with that number |
| 6 | something was found; only with `--fail-on` or `--until-finding` |
| 7 | a check or a scan did not examine everything, or a list could not be read to its end: not all clear |

- `findings --fail-on review|high` and `check --fail-on review|high` end with 6 when an open
  finding (also one set aside for lack of room) is at that level or above.
- `check` ends with 7 when the check did not complete. With `--fail-on` it ends with 7 also when
  items could not be examined or files still wait to be analyzed: nothing found is not yet all
  clear. On a real PC some items are often left unread.
- A `check` interrupted with Ctrl+C ends with 1.
- `undo` of a run that is not in a history that could not be read to its end ends with 7
  (`history_cut`): it is not said that there is no such run.
- A list that the service does not give to its end ends with 7, with or without `--fail-on`.
  With `--json` it also says `"truncated":true`.
- Something found weighs more than what failed afterwards: with `--fail-on`, when the error
  comes after it, the error is told and the code is 6.
- `findings` tells what the service has recorded. Whether it is still watching the PC is told by
  `status` (`protecting`).

## Scanning files and folders

`tripwarden scan <path>...` has the service read files now. It needs a terminal started as
administrator, because the service can read what you cannot.

```powershell
tripwarden scan setup.exe
tripwarden scan C:\Users\me\Downloads --recursive --fail-on found
```

- A folder without `--recursive` gives only the files in it.
- What you type is followed to where it really leads, with your rights, and short names
  (`PROGRA~1`) are written out; a link that you name itself is not followed. The service follows
  none: a path that has become a junction or a symbolic link on the way is not read, and neither
  is one that is not on a disk of this PC. A disk mounted in a folder counts as a junction: what
  is on it is read by its drive letter, not through the folder.
- Before a folder is opened and before each of its files is read, it and the folders that lead to
  it from the one you named are looked at again: one replaced by a link meanwhile is left out.
- While a folder is being listed it cannot be renamed or deleted (with more than 100000 names,
  until its files are done), and one that another program holds is told as not listed. While a
  file is being read, neither it nor the folders that lead to it can be renamed or deleted. A file
  that is written or replaced meanwhile has no verdict: the report says that it changed.
- For each file with something in it: what, by whom, and `tripwarden show <n>` when there is a
  finding about it. At the end, what was examined, what was not and why, and which sources were
  used for the files that were examined. **"Nothing found" does not mean that the files are
  safe**: only that none of them matched the sources that were used, and Microsoft Defender named
  no threat.
- `--all` writes also the files in which nothing was found.
- `--limit <n>` stops after `n` files (10000 when not given), and says so. A scan also stops
  after entering 100000 folders, and does not enter a folder more than 256 below the one named.
- Symbolic links and junctions are not followed; they are counted. Other folders that Windows
  marks as reparse points, as those of cloud drives (OneDrive), are **not listed** either, and
  count as not examined.
- Files on the network and names that cannot be represented are not sent; they are counted as
  not examined. Hidden streams of a file (`file:stream`) are not looked at.
- Without `--json`, at most 20 files and folders that were not examined are named.
- Ctrl+C ends at once, with the counts so far, also while a file waits its turn. The service
  drops the request and frees its place for others; it does the same when the command is killed.
  A file it has begun to read is read to the end, and what is found in it is still reported.

`--fail-on found` asks for a verdict. The exit code is then 6 when something was found in a file,
also if the scan failed afterwards; otherwise 7 when something could not be examined or listed, a
limit was reached, no list and no rule was used, or no file at all was examined; otherwise 0. While
the YARA rules are off the service counts every file as not examined in full, so the verdict is
7. An interrupted scan ends with 1 (6 if something had been found).

Without `--fail-on`:

- 1 when a file or a folder you named could not be examined, or when the service met an error
  with some file (the scan goes on with the others);
- otherwise 7 when a limit of files or folders was reached: the rest was not looked at;
- otherwise 0. What is missed inside a folder does not change the code.

How long it takes is an estimate, not measured from end to end: for 1,000 small files on a PC
with nothing else to do, about 1 to 5 minutes. The service asks Defender about each file (some
65 ms) and compares it with the YARA rules (6 ms for half of the files, over 200 ms for one in a
hundred, about 40 MB a second for large ones). A file can wait up to 30 minutes for its turn and
then 5 minutes while it is read.

## JSON

`--json` works with every command that asks the service something. Format version: 1.

```json
{"format":1,"command":"status","data":{"protecting":true,"check_running":false,"open_review":0,"open_high":1,"set_aside":0,"lost_events":0,"failed_parts":[],"settings":{"observe_only":true,"full_script_logging":false,"hash_lists":true,"yara_rules":true}}}
{"format":1,"command":"show","error":{"code":"not_found","message":"the service knows nothing with that number"}}
```

- One document on one line for each command. `check`, `watch` and `scan` write one on each line.
- `analyses_waiting` of a check is a lower limit: at least that many files were still to be
  analyzed.
- Either `data` or `error`. `error.code` is a stable word; `error.message` is for people and may
  change. Errors go to standard output too, and nothing goes to standard error.
- Only ASCII is written; anything else is escaped as `\uXXXX`.
- Times are `{"utc":"2026-01-31T12:00:00.000Z","ms":1769860800000}`, UTC; `utc` is `null` for a
  time that has no date.
- Paths are `{"text":...,"lossy":false}`; `lossy` means the name holds characters that could not
  be represented.
- Lists are `{"items":[...],"truncated":false}`. Nothing is cut without saying so.
- `null` means unknown, never "no".
- Numbers of clues, actions and steps start at 1, as `ignore`, `act` and `undo` take them.
- Nothing is ever asked: `dismiss`, `act`, `ignore` need `--yes --revision <n>` (the `revision`
  of `show --json`); `undo`, `restore`, `delete` need `--yes`.
- An action of `show` or a step of `act` with `"breaks_proxy":true` ends, moves away or stops
  from starting the program that serves a proxy: the browser will not reach the internet (for
  `remove_autostart`, from the next start of Windows) until that proxy setting is removed by hand (Settings > Network & internet > Proxy).
- `not_examined` in the facts of a file says why it cannot be read: `too_large`, `held` or
  `unreadable`. Next to both a `sha256` and a `signature` it means that the file was read before
  and cannot be read now (`unreadable` also when it was not found, while its program runs): every
  other fact, `real_path` too, is from the last reading. A
  `quarantine` that goes by such facts has the same `not_examined` next to its `sha256`; the file
  is moved only if its content is still that one.
- `act` and `undo` can run only in part: `all_done` is `false` and the exit code 1. When the
  answer to a change is lost, `error.code` is `outcome_unknown`: look with `history` and `show`.

New fields, events and error codes can be added without changing `format`: ignore what you do
not know. A field that changes meaning or disappears changes `format`.

### Lines of `scan --json`

| `event` | |
|---|---|
| `file` | a file with something found or not examined (all of them with `--all`): `path`, `read_path` (the path the service read it by, when it is another one; otherwise `null`), `sha256`, `signature`, `known` (`name`, `source`: `defender` or `hash_list`), `yara` (`rule`, `weight`, `author`), `not_examined` (`why`, `reason`), `finding` |
| `folder` | a folder that was not listed: `path`, `why` |
| `ended` | the counts: `examined` (in full), `found`, `not_examined`, `reasons`, `folders_not_listed`, `folders_not_entered` (without `--recursive`), `links_not_followed`, `limit`, `stopped_by` (`limit`, `interrupted`, `error` or `null`), `sources` (whether `hash_lists` and `yara_rules` were used for every examined file; `null` when no file was examined) |

A file can be in `found` and in `not_examined`. When the scan fails part way, the `ended` line is
followed by an `error` line.

### Lines of `check --json`

`data.event` is `started` (`number`, `yours`), `progress` (`done`, `total`), then `ended`
(`check`, the open `findings`, `truncated`), or `left_running` when Ctrl+C leaves the check of
someone else under way.

### Lines of `watch --json`

| `event` | |
|---|---|
| `status` | at the start, and when protection, settings or working parts change |
| `finding` | an open finding, then the changes of one already told: at once what is new about it, and at most once a minute more of the same, as another process of the same program. A command line never seen is new, up to 16 for each finding, then one more for each minute without any; whoever starts programs can use those 16 up on purpose with harmless lines: then the one that matters waits like the rest, up to a minute, and if the service is cut off in that minute it is lost. `show` always gives the finding as it is now, with what waits |
| `listed` | the end of a list: the first, or the one after a reconnection |
| `check_ended` | a check ended |
| `connection_lost`, `reconnected` | the service went away; the wait grows from 1 to 30 seconds |
| `left_out` | how much was not written because too many came at once: findings of each level (`high`, `review`, `info`), each counted once until it is written, however often it changes, and `other` lines |

At most 50 lines of each level are written every 10 seconds. A high finding over that number is
not left out: it is written as soon as there is room, once, as it was last heard of, before what
comes after; also when the command ends. At most 20,000 wait: the first ones stay, and
`left_out` counts the others.

`watch` needs the service when it starts (else 4). Ending while the connection is lost also gives
4: what happened meanwhile is not known. Without `--json` it writes the same lines as `findings`.
When standard output is closed, or cannot be written, it ends at the next line it tries to
write. It ends with 7 when some list it asked for was cut and nothing else tells how it ended.

### Which revision still holds

`dismiss`, `act` and `ignore` with `--yes --revision <n>` are about what was shown at that
revision. The number can be an older one when what there was to read is the same: a program that
starts again and again gives its finding a new revision all the time. The service decides, and
answers `changed` when it is not sure.

- The same: other times, and another run of the same program, when its file, the content, the
  command line, and what started it are known and equal. More runs of it, or fewer, make no
  difference to `dismiss`.
- For `act` the actions must be the same, one by one and in the same order, because they are
  chosen by number. What is ended is the process that runs now, not the one that was shown.
- For `ignore` the number must mean the same clue.
- Anything else is a change: a new clue, command line, content, file, entry or action, a proxy
  that nobody was warned about, a finding that was closed or opened since.
- Only revisions that were asked for with `show` count, not those that `findings` or `watch` only
  name. The last 32 of a finding are remembered at most, fewer when very many are shown, and none
  after it is closed or opened, or after the service starts again.
- Run `show` as administrator too: any program can ask for a finding, so what a normal user reads
  is not remembered, and its number is good only until the finding changes again.

### Files behind a link

In `show --json`, the `facts` of a file have a `real_path` when a folder on the way is a link to
another: it is where the file is. The path of a `quarantine` action is that one.
In words, `show` writes it as `really at:`, and the quarantine action of `show` and `act` adds
`seen as` with the path through the link.

### Long command lines

A command line over 2,048 bytes is kept as its beginning and its end, with ` … ` between them and
spaces counted once; a shorter one can be cut to 256 when memory is short. In `show --json` each
program has `command_omitted`, the characters of the whole line that are not in `command_line`:
`0` when it is all there, `null` when the line is not known. The text says it on a line under the
command. Look at the number and not at the ` … `: whoever starts a program can write that too.
Findings saved by versions that did not count them have `0`.

## Personal data

The output holds paths, command lines and names from your PC. The technical part of a finding
(`show`: the `user.id` of a clue) holds the identifier Windows gives to a user; registry
locations may hold it too. Look before you share any of it.

## PowerShell

```powershell
tripwarden findings --json --fail-on high | Out-Null
if ($LASTEXITCODE -eq 6) { "something serious is open" }
elseif ($LASTEXITCODE -ne 0) { "could not tell: exit $LASTEXITCODE" }

$status = (tripwarden status --json | ConvertFrom-Json).data
$status.protecting

$finding = (tripwarden show 12 --json | ConvertFrom-Json).data
$finding.actions | Format-Table number, type

# In a terminal started as administrator, after reading what will be done.
tripwarden act 12 --all --yes --revision $finding.revision --json

tripwarden watch --json --level review | ForEach-Object {
    $line = $_ | ConvertFrom-Json
    if ($line.data.event -eq "finding") { "finding $($line.data.finding.id)" }
}
```
