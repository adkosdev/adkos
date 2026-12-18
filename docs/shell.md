# The adkos shell

This document explains why the adkos command line looks the way it does and how
it must be built and extended. It is the contract for every future command: a
new feature adds an object, a field or an action, never a new common verb.

## Goals

- **Few words, learned once.** Ten common verbs, ten kinds of object, twelve
  actions and six filters cover files, disks, processes, services, devices,
  the network, users and updates.
- **One shape.** Every command is `verb object [field=value ...] [--option ...]`,
  with the verb first for files and for system objects alike.
- **Guessable.** The words people already type (`ls`, `cd`, `cp`, `rm`,
  `grep`, `ping`, `install`, `update`, `restart`) mean what they expect, and a
  habit from another shell that adkos spells differently gets a hint, not a
  bare error.
- **Structured data.** Commands exchange records, not text to be cut apart with
  regular expressions.
- **Safe by default.** The shell never holds more rights than the user gave it,
  it can hand a program even fewer, a secret is never typed on the
  command line, and what cannot be undone asks for more than a yes.
- **Discoverable.** `help` on any object tells what it holds and what can be
  done with it, and completion offers only what fits.

## What we take and what we leave

| Source | Taken | Left out |
| --- | --- | --- |
| Unix shells | short names, pipes, file paths, `cd`, `cp`, `grep`, `*` in a file name, `>` to save output, programs started by name, optional aliases (`cat`, `ps`, `kill`) | text as the only data type, hundreds of tools each with its own flags and output format, quoting and word-splitting traps |
| PowerShell | objects in pipes, consistent verb set, common options such as `-WhatIf` | `Verb-Noun` explosion, long names, a large runtime |
| Nushell | tables as the native data, `where` and `sort` on fields | a separate language for every task |
| fish | suggestions from history, completion with descriptions, readable errors that say what to type | features that only matter for interactive styling |
| Plan 9 | everything is a named object, per-process namespaces | file-only interface that forces text parsing of control files |
| kubectl, apt | `verb kind name`, `install` and `update` as words people already know | a tool per subsystem |
| NixOS | every change of the system's configuration is a generation that can be rolled back | a configuration language of its own |

## Grammar

```
verb object [word] [field=value ...] [--option ...] [with object, ...] [| filter ...] [> file]
```

The first word of a line is a verb, an action, one of the shell's own
commands (`help`, `grep`, `edit`), a script keyword, or else the name of an
installed program ([below](#programs-by-name)). After a verb or an action
comes the object, which is one of two things. If the word is one of the ten
kinds below, or its long word, the object is a system object; any other
word is a file. An action of a single kind written without its kind
([below](#actions)) takes its argument instead.

- **A file**: a path, as in any system. `/srv/www` starts at the root,
  `web.conf` and `../logs` start at the current directory, `~` is the
  session user's home. The slash means files and nothing else.
- **A system object**: a kind and, below it, names separated by spaces:
  `svc web`, `proc 42`, `net if eth0`. The shell descends while a word names a
  child of the object it has reached.

The ten kinds are reserved words. Each also accepts its whole English word,
which the shell reads as the short one; completion and `help` show the short
one with the long one beside it.

| Kind | Long word | Holds |
| --- | --- | --- |
| `proc` | `process` | processes and threads |
| `svc` | `service` | supervised services, drivers and scheduled tasks |
| `net` | `network` | interfaces (`if`), wireless networks (`wifi`), routes (`route`), connections (`conn`), names (`dns`) and firewall rules (`rule`) |
| `disk` | `disk` | disks, their partitions and volumes, and snapshots |
| `dev` | `device` | the rest of the hardware: `cpu`, `gpu`, `usb`, `disp`, `input`, `audio` |
| `user` | `user` | accounts and owners; their files are files (`~`) |
| `cap` | `capability` | rights and grants: which program or service may reach which object |
| `pkg` | `package` | the base, the installed and available packages, their sources and updates |
| `log` | `log` | the system log, one child per source (`log web`), and the audit log (`log audit`) |
| `sys` | `system` | `mem`, `power`, `temp`, `time`, `boot`, `mode`, `phrase` and the changes of the configuration (`change`) |

A file in the current directory whose name is a kind or a long word is
written `./disk` or `./process`, as in Unix a file named `-x` is written
`./-x`.

After the object come, in this order: at most one more bare word, then
`field=value` arguments, then options. The bare word is the name of the object
being created (`new user ana`, `install pkg nginx`), the field to read
(`get sys mem free`), the target of `cp` and `mv` (`mv a.txt b.txt`), or the
main argument an action declares (`ping 9.9.9.9`).
Without a name, `new` numbers the new object. Every other argument is
`field=value` (`set proc 42 prio=high`,
`new net route default via=192.0.2.1`), so there is one way to pass them. A
value with spaces or commas is written in double quotes (`text="disk full"`).

**Values carry units.** Sizes are `10M` or `2G` (powers of 1024), durations
`30s`, `15m`, `2h`, `7d` or `2w`, and a date is `2026-12-01` or
`2026-12-01T14:30`, in local time.

**Patterns.** A `*` in a file object is a pattern the shell resolves to the
files it matches, as `ls <dir> | where name like <pattern>` would: `rm *.log`.
It is never expanded anywhere else, so in `where name like *.conf` it is
the filter's own pattern. `cp` and `mv` with a pattern need a directory as
their target. Names
are records, never text split on spaces, so a name with spaces or a leading
dash is one file. A destructive verb on a pattern shows how many files match,
and which, before it asks. A pattern that matches nothing is an error.

**Saving output.** `> file` at the end writes what the command gives to a
file: a table as text, or JSON with `--json`; `--append` adds to the file
instead of replacing it. It is the only redirection. The shell writes the
file itself, so a program never gets it, and replacing a file that exists
is a destructive step.

**Secrets never go on the command line.** A password, a recovery key or any
other secret is asked for at a prompt after the command, without echo, and a
new password is asked for twice.

## Common verbs

| Verb | Meaning | Example |
| --- | --- | --- |
| `ls` | list the children of an object as records; on a file, its record | `ls proc` |
| `get` | read one object, or one of its fields; on a file, its contents | `get sys mem free` |
| `set` | change fields | `set net if eth0 addr=192.0.2.10/24` |
| `new` | create an object | `new user ana` |
| `rm` | remove an object | `rm old.log` |
| `mv` | move or rename | `mv a.txt b.txt` |
| `cp` | copy | `cp web.conf web.conf.bak` |
| `cd` | change the current directory | `cd /srv/www` |
| `run` | start a program, a script or a program file | `run ./backup.ash with /srv/data` |
| `watch` | stream changes of an object or a list | `watch log web` |

Ten verbs is the full set. They map to the generic operations every object
supports through its handle: enumerate, read, write, create, destroy, rename,
copy, start and wait for events (`cd` only changes the shell's own state).
`ls` always gives a list, and `get` gives one record, or one value when a
field is named. A file is the exception that matches every other system:
`ls web.conf` gives a list of one record (size, dates, owner), as `ls -l` does, and
`get web.conf` gives its contents, as `cat` does.

## Programs by name

An installed program starts when its name is written in the verb's place,
as in every shell: `notes`, `remote 192.0.2.10`; `run notes` is the same.
It gets what its manifest and the profile allow and nothing else
([capsules](capsules.md#capsules)); an argument is only text, so a path
written on its line grants nothing. `with` lends it more: `notes with
todo.txt`. `run` is needed for a script or a program file named by its path
(`run ./clean.ash`), which starts only if its signature verifies, as
[scripts](#scripts) and signed programs do.

The shell's own words always win: verbs, actions, kinds and their long
words, filters, script keywords, `help`, `grep` and `edit`, the optional
aliases and the habits from other shells that get a hint
([below](#help-completion-and-errors)). Installing a package whose short
name is one of them is refused, so no package can stand in for `ls` or
`sudo`. If a base update reserves a word that an installed package already
uses, the package keeps working as `run <name>` and the shell says so once.

## Actions

An operation that is not one of the common verbs is an **action** that the
object declares, written in the verb's place. Actions with the same meaning
share a name across kinds, and the list is closed: a new action is added only
by changing this document.

| Action | Meaning | Kinds |
| --- | --- | --- |
| `start`, `stop`, `restart` | start, stop, restart | `svc`, `proc`, `sys` |
| `install`, `update`, `rollback` | put software in place, bring it up to date, go back | `pkg`, `disk`, `sys` |
| `search` | find what can be installed | `pkg` |
| `lock`, `unlock` | close or open with a secret | `user`, `disk` |
| `erase` | destroy the key, so that everything under it is unreadable | `disk`, `sys` |
| `ping` | check that something answers | `net` |
| `check` | verify without changing anything | `disk`, `pkg`, `sys` |

```
restart svc web
stop proc 4242
install pkg nginx
install disk nvme0
update pkg
rollback pkg base
erase disk usb1
unlock user ana
```

**An action of a single kind may leave the kind out**: `ping 9.9.9.9` is
`ping net 9.9.9.9` and `search editor` is `search pkg editor`. Today that is
`ping` and `search`. Every other action names its kind, which keeps
`install nvme0` from meaning anything. If an action later reaches a second
kind, the short form keeps meaning the first, so scripts do not change
meaning.

`help <object>` lists its actions with their arguments, the rights they need
and their level of danger. An unknown word in the verb's place is an error
that names the actions of that object. An action exists only on the kinds
where its meaning is described in their `help`; the table above is the
list of names, not a promise that every pair exists.

## Levels of danger

Every verb and action declares, for each kind, one of three levels in the
object's description, so `help` shows it and the shell cannot forget it
(`rm` on a file is destructive, `rm user` irreversible).

| Level | Examples | Confirmation | `--force` | In a script |
| --- | --- | --- | --- | --- |
| Normal | `ls`, `get`, `restart svc web` | none | not needed | yes |
| Destructive | `rm`, `stop proc 42`, `rollback pkg base` | yes or no, after the list of what it touches | skips it, and is written to `log audit` | only with `--force` |
| Irreversible | `install disk`, `erase disk`, `rm user`, `erase sys` | the person types back what names the object for good, on the trusted path: the end of a disk's serial number, or the account's name | does not skip it | never |

Every destructive or irreversible step supports `--dry`.

**Owner steps.** There is no root: a change to accounts, owners, grants
(`cap`), firewall rules, sources, services or the base needs, besides its
level, an owner's confirmation on the trusted path with their PIN or
fingerprint, which gives the shell a handle narrowed to that one action
for a few minutes ([authority](authority.md#owners)). A script gets none,
so it makes such changes only through the profile, whose new generation an
owner signs. `rm user` follows the account removal of
[authority](authority.md#owners): the account stays locked for the waiting
period, and its user cancels by logging in. `erase sys` resets the machine
as an owner action; erasing by destroying a key held in the TPM is not
built yet ([Known debt](debt.md#known-debt)).

## Disks

Disks are named by their bus and order: `nvme0`, `sata0`, `usb0`,
`virtio0`, the same on x86-64 and, once it is built, AArch64. The order can change between
boots, so a name is good for reading, and an irreversible step on a disk
asks for the end of its serial number, which belongs to the disk itself.
`ls disk` shows a disk's model, size, free space and the end of its
serial number that tells it from every other disk attached; the whole serial number appears only in
`get disk <name> serial`, and never in a test mode report or any log that
leaves the machine. `ls disk <name>` lists its partitions and volumes.
Today only `install` answers `ls disk`, in install mode, with the records
`name size serial own model` (`own=yes` for the install image's own disk,
a space in the serial number's end or the model written as `_`, so
neither can forge a field), and free space, `ls disk <name>` and
`get disk <name> serial` come later
([installer](installer.md#the-installer)). `install disk <name> --dry`
shows the partitions it would write as records `kind first sectors`, or
refuses a disk it could not confirm, and
`install disk <name>` asks for the confirmation below, typed back as
`ls disk` shows it, then writes the disk and says `installed on <name>`.
`--no-iommu` installs in the mode for machines without an IOMMU, and
`--unproven-tpm` in the one for machines with an IOMMU whose TPM may be a
chip and cannot prove it is genuine; neither is fully secure, the shell
says so before the confirmation, and only one may be given
([modes](installer.md#modes)).

The confirmation asks for as many final characters of the serial number as
it takes to tell that disk from every other one attached, four at least.
A disk that reports no serial number, or whose end would be all of it, is
confirmed by its model, size and name; if another disk attached has the
same model and size, the step is refused until one of them is removed,
since a name alone does not tell the person which disk it is. `erase` on
a disk without a key of adkos's own writes a new empty table over it, so
its old contents are not readable through the system, which flash storage
does not guarantee underneath.

## Time

Every record with a time also has `age`, the time since then, so the
filters read as they are said:

```
ls /srv/logs | where age > 7d
ls log | where age < 1h
ls log | where time > 2026-12-01
```

## Filters

Filters take records in and give records out:

- `where <field> <op> <value>` keeps matching records; `op` is one of
  `= != < > <= >=`, `like` (a pattern with `*`) and `has` (contains the text);
- `sort <field> [desc]` orders them;
- `pick <field>...` keeps only some fields;
- `count` returns how many there are;
- `first <n>` and `last <n>` keep the first or the last records.

```
ls proc | sort cpu desc | first 5
ls svc | where state = failed | pick name since
ls log web | where age < 1h | last 50
ls /srv --deep | where name like *.conf
watch proc | sort cpu desc | first 10
```

`watch` with filters redraws the filtered view as the records change.

A verb or action at the end of a pipeline, without an object, acts on the
object of every record that reaches it, and asks one confirmation for all of
them when it is destructive:

```
ls /srv/logs | where age > 7d | rm --dry
ls svc | where state = failed | restart
```

Output is rendered as a table when it reaches the terminal and as JSON with
`--json`, so scripts never parse the human format. The goal is a table of
the useful columns with readable sizes and times (`1.2G`, `3h ago`), with
`--all` for the rest and `--json` for the exact values; what is built so
far is under [Status](#status).

## Text

Records cover most work, but files still hold text. `grep` and `edit`, with
`help`, are the shell's own commands: they are not verbs or actions, they keep
the fixed forms below, and no other command is added.

- `grep <text> [path]` searches inside files and returns matches as records
  (`path`, `line`, `text`), with `--deep` for every file below `path`;
- `edit <path>` opens the file in the built-in editor.

Files are found by name with `ls <dir> --deep | where name like <pattern>`.

## Help, completion and errors

- `help <object>` describes any object, in this order: what it is, two or
  three real examples, its fields with their types and whether they can be
  set, its children, and every action with its arguments, the rights it
  needs and its level of danger. `help` alone lists the verbs, the kinds,
  the actions and the filters. `--help` after any command is `help` on its
  object.
- A kind written alone (`disk`) shows its actions and suggests `ls disk`
  and `help disk`.
- Completion uses the same descriptions, so it is always in sync with the
  object: after a verb it offers only the kinds that accept it (`restart`
  offers `svc`, `proc` and `sys`), and after a kind its names, each with a
  short description.
- Completion and suggestions use only what is on the machine; only
  `search`, `install` and `update` reach a package source, and only when
  run.
- Suggestions from the history appear in grey as the line is typed and are
  taken with the right arrow. The history belongs to each user, is sealed
  with their files, and never keeps a line that asked for a secret.
- A word that is almost a known one (`restrat`) is not run: the shell puts
  the corrected line back for the person to check.
- A habit from another shell gets the adkos spelling: `find`, `kill`, `df`,
  `ps`, `top`, `sudo`, `reboot` and `poweroff` answer with the command that
  does it here, unless an alias of that name is on.
- Every error says what happened, why, and what to type: `rm: /srv/www is a
  directory with 312 files; to remove it all: rm /srv/www --deep`.
- The command words are English, as in every shell, so a tutorial or a
  script works anywhere; messages, help and confirmations are in the user's
  language.
- The prompt shows the current directory and only what changes what can be
  done: `TEST · NOT SECURE` in test mode, the action and minutes left of
  an owner's narrowed handle while one is held, and the machine's name in a
  remote session.

## Common options

Every verb and action accepts the same options, with the same meaning. One
option belongs to a single verb: `set --keep` seals a file of a user in the
"after first unlock" class instead of "only while unlocked".

| Option | Meaning |
| --- | --- |
| `--json` | machine readable output |
| `--all` | include hidden or inactive entries |
| `--deep` | walk every level below the object, not only its children |
| `--force` | skip the confirmation of a destructive step |
| `--dry` | show what would change and change nothing |
| `--help` | `help` on the command's object |

## Lending rights: `with`

`[run] <program> [field=value ...] [--option ...] with <object>, <object>...`
starts a program that can reach, beyond what it is allowed, only the
objects named, separated by commas: `run backup with /srv/data`,
`run shout with notes.txt`. `with` and its list end the command's
arguments; only `|` and `>` may follow. A program named without a slash
(`backup`) is an installed one; a file is named by its path (`./backup.ash`),
so a file in the current directory never stands in for an installed program.
`with` is the only way to give a program a right beyond its profile, and a
path or name that is just an argument gives none. A service gets a lasting right with a grant, an owner step:
`new cap svc=web to=/srv/www rights=read`.

A program's output that reaches a verb or action at the end of a pipeline
is only data: that verb acts on objects the shell itself resolved from the
records' paths and names, with the same confirmation as when typed, and
records from a program never carry a handle into it.

## Undoing changes

Every `set`, `new` or `rm` that changes the
[profile](capsules.md#profiles) (services, the network, firewall rules,
grants and the profile's sources) makes a new generation of it, signed by
the owner who confirmed the step and recorded with the command and the
time:

```
ls sys change
rollback sys change=41
```

`rollback sys change=<n>` returns the profile to what it was before that
change, as a new generation that an owner confirms, so it can itself be
undone. Accounts and owners are not in the profile, so they are never
rolled back: the list of owners only moves forward
([authority](authority.md#owners)). An irreversible step is not a change of
configuration and says so. Files come back from snapshots of their disk,
not from here.

## Remote administration

A server is administered from another machine with the remote console, an
optional package ([roadmap](roadmap.md) item 10). Once installed, its
service is off until an owner turns it on: `start svc remote`, and
`set svc remote boot=yes` to start it at boot. It accepts only keys, never
a password: `set user ana key` asks for the public key ana uses, a hybrid
key whose exchange and signatures follow the cryptography principle of
[FOUNDATIONS](FOUNDATIONS.md). `remote <host>` opens the same shell on that
machine, with its name in the prompt. The trusted path exists only on the
machine itself, so a remote session refuses irreversible steps and `with`,
and confirms an owner step only by a signature of an administrator's key
registered as an owner ([authority](authority.md#owners)).

## How it fits the kernel

The shell is an ordinary user process. Today it also acts as the session; in
the [capsule model](capsules.md) it will become the first launcher, a text
one. It holds handles, and every object it names becomes a handle that the
owning service grants with some rights.

- **Names are names for handles.** Resolving `svc web` asks for a handle to
  that service; once profiles exist the session gives it only when the profile
  routes it to the shell. There is no global string lookup in the kernel.
- **Verbs and actions are methods on handles.** Each is a versioned IPC
  message to the object's owner: `ls` enumerates, `get` and `set` read and
  write fields, an action invokes a named method. Unknown methods or newer
  versions fail with a clear error instead of undefined behaviour.
- **Rights travel with handles.** A handle carries rights, and duplicating it
  can only narrow them or give the copy an expiry. `run backup with /srv/data`
  gives the new process a handle to that directory and nothing else, so a
  compromised program cannot touch the rest of the system. Naming the object
  on the command line is the person's choice. As an unprivileged launcher
  capsule the shell will only propose it: the session grants the object after
  the person confirms it on the trusted path, as with the powerbox, since a
  launcher's request alone is not consent.
- **Everything is audited.** Denied operations and every use of `--force` are
  written to `log audit`, which the shell reads like any other object.
- **Records are typed.** Objects describe their fields (name, type, unit,
  writable) once, and the shell, filters, completion and `help` all use that
  description.

## Rules for growing the shell

1. **No new common verbs.** An operation that is not one of the ten is an
   action declared by the object it affects, from the list of actions.
2. **No new commands** beyond `help`, `grep` and `edit`. A new feature is a
   new object, field or action under
   an existing kind. Tools that do not fit are programs, started by name.
3. **New kinds and new actions only by changing this document**, after
   showing that the objects belong under none of the ten kinds, or that no
   action on the list has that meaning.
4. **Every object describes itself**: fields with types and units, children,
   actions with arguments, the rights each action needs, its level of
   danger and two or three examples. Nothing is reachable without a
   description.
5. **Actions are versioned.** Changing the arguments of an action adds a new
   version; old callers keep working until the old version is retired.
6. **Destructive and irreversible steps** declare it, so the shell asks the
   right confirmation and supports `--dry`.
7. **Names** are short, lower case, English words or common abbreviations
   (`mem`, `temp`, `disp`), consistent across kinds, and never tied to an
   architecture: hardware is grouped by what it does or by a bus every
   architecture has (`dev usb`, `disk`, disks named by bus and order), never
   by one that only some have, such as PCI, and the architecture is a field
   (`arch`). An action reuses the
   name another kind already gives the same meaning.
8. **Arguments are `field=value`**, secrets are asked for at a prompt, and
   `with` is the only way to lend a right beyond the profile.
9. **Aliases are optional.** Unix aliases (`cat`, `ps`, `kill`) can be turned
   on, and they only expand to the native verbs and actions.

## Packages and `cargo adkos`

On the machine, packages are objects of the shell, like everything else:
`search editor`, `ls pkg`, `install pkg nginx`, `update pkg --dry`, `update
pkg`, `rm pkg nginx`, `rollback pkg base`. A short name
([names](naming.md#capsules)) is looked up in every source the profile names
or the owner added (`new pkg source url=... key=...`, or opening a source
file; [sources](capsules.md#profiles)); before anything is installed the shell
shows the publisher, the identifier and the capabilities asked for, and
several matches give a numbered list, the official source first. All sources
form one catalogue: every package in `search` and `ls pkg` shows the source it
comes from and is marked when that source is not the official one, and `search
editor source=<name>` keeps one source. The latest version from the official
source is the default; `ls pkg org.example.editor versions` lists the other
versions and sources, and any of them can be installed by naming it, as a
graphical store on top of `pkg` can offer too. The same identifier under
another publisher key is another capsule ([names](naming.md#capsules)) and is
listed apart. `rm pkg nginx` removes the app and its data, after showing how
much data that is; `rm pkg nginx data=keep` keeps the data. The base is the
package `base`, and its new version applies at the next restart
([updates](updates.md)). There is no separate package tool: `cargo adkos` is the
developer's tool on top of cargo ([developing](developers.md)), and it runs on
the developer's machine, not in the base.

## Scripts

A script is shell lines saved in a file, for jobs repeated on any machine,
from a laptop to a server: backups, cleanups and health checks, run by hand or
on a schedule. It is a list of commands, not a language: anything that needs
values, conditions or loops is a program, written in Rust or for WASI from the
`cli` template of [`cargo adkos`](developers.md), so the base keeps one way to write
logic and no interpreter of its own. Three keywords are added; they control
the lines and are not commands, so the common verbs stay the only ones. A
keyword counts only at the start of a line or block.

| Keyword | Meaning |
| --- | --- |
| `params <name>...` | first line only: the arguments `run` must give, as `name=value`, read as `$name` |
| `try { } else { }` | the only way to go on after a failed line |
| `exit <code>` | end with this code; `try` does not catch it |

```
params dir
rm $dir/*.gz --force
try { restart svc cache } else { exit 2 }
```

- **Every script ends.** There is no loop, no function and no `eval`, and
  `watch` is refused, since its stream never ends. The number of steps is the
  number of lines. Work that must run forever is a service, not a script.
- **A script runs as a process.** `run ./clean.ash dir=/srv/logs with
  /srv/logs, svc cache` starts a new shell process holding only
  those handles, which runs the file. An argument that names a path grants
  nothing; only `with` does. An object not reached through a handle fails and
  is written to `log audit`.
- **Signed.** A script runs only with a signature (`clean.ash.sig`) by an
  owner of the machine ([authority](authority.md)), the same owners who sign
  the [profile](capsules.md#profiles), not by a program key. The signature
  names the script's hash and the machines it may run on, under its own domain
  string, so it never passes for a program's and never replays on another
  machine. The new shell checks it before it reads a line.
- **Unattended.** A script never waits for a person: a destructive line
  without `--force` fails instead of asking, and it has no powerbox. `--dry`
  on `run` passes `--dry` to every destructive line.
- **Exit codes.** A failed line outside `try` stops the script with code 1 and
  that line's error; the caller sees `exited code=N`, as for a program.
- **Logged.** Each run writes its start, end, code and stopping error to
  `log <script>` under the script's name. The script may add its own lines
  with `new log text=<text>`, the one handle it gets without `with`.
- **Scheduled.** A scheduled script is an object under `svc`, declared in the
  signed profile or created with `new svc clean script=/srv/clean.ash
  every=1d at=03:00 dir=/srv/logs with /srv/logs, svc cache`.
  Its handles are fixed when it is created: the person confirms them on the
  trusted path, as for `run ... with`. It has a time limit and the fields
  `last`, `code` and `next`. A run still going when the
  next is due makes that next run skip, with a line in its log, and a run
  missed while the machine was off happens once at boot.

## Examples

A day on a server:

```
cd /srv/www
cp web.conf web.conf.bak
grep timeout /srv/conf --deep
ls /srv --deep | sort size desc | first 10
rm /srv/logs/*.gz --dry
ls /srv/logs | where age > 7d
ls svc | where state = failed
get svc web
ls log web | last 50
restart svc web
watch proc | sort cpu desc | first 10
stop proc 4242
ls disk
ls net conn | where state = listen
ping example.org:443
new net rule action=allow port=443
new user ana
set user ana owner=yes
new cap svc=web to=/srv/www rights=read
update pkg
new svc backup script=/srv/backup.ash every=1d at=03:00 with /srv/data
ls sys change
watch log | where level = error
```

Installing from the install image:

```
check sys
ls disk
install disk nvme0 --dry
install disk nvme0
restart sys
```


## Status

The shell built so far still uses the first spelling of this contract: a
slash before the system kinds (`/net`, `/user`) and `do <path> <action>`
for actions. It moves to
the grammar above in small steps, one kind at a time. Every command in this
section is written as the shell accepts it today, not in the grammar above.

The grammar above, but for the script keywords, is already parsed, without
running anything, by `libs/shell/src/grammar.rs`: it splits a line into its
verb or action, its object, fields, options, `with` list, filters and
`> file`, refuses a bad line with what to type instead, and writes a line
back in one canonical form (`ping 9.9.9.9` as `ping net 9.9.9.9`).
`libs/shell/src/units.rs` reads sizes, durations and dates.
`libs/shell/src/records.rs` runs the filters over records, comparing a
value with a unit as what it measures. The commands below move onto it kind
by kind.

`ls`, `get` and `help` on `proc`, `sys` and `dev` already follow the
grammar: `ls proc | where id > 7`, `get sys mem free`, `get dev display
width`, `help dev`. The kernel answers them through a namespace handle,
and every filter runs on its records. Their answer can be saved with
`> file`, which takes `--append`, `--dry` and `--force`. `--json` after
`ls` or `get` writes the records as a JSON array of objects, a field's
values as an array, and `count` as `{"count":N}`; every value is a
string, so a field never changes type from one record to the next.
`--json` does not take `--append`, so a saved file holds one array. Text
the shell shows has its control characters, line separators and
direction marks escaped. These
kinds take no fields, other options or `with` yet, and a pipeline does not
end in a verb. The first
spelling (`ls /proc`, `get /sys/mem free`) still runs, followed by a note
with the line to type instead, until it is removed.

`help` lists every step built, each with its level of danger: on files,
on `proc`, `sys` and `dev`, and the lines still in their first spelling,
then the filters, the options and what each level asks; `help user` and
`help disk` list the steps on accounts and disks the same way. `help` on
`proc`, `sys`, `dev` or a path names the fields of their records, and
`help` with anything else is refused. The table it reads lives in
`libs/shell/src/help.rs`.

Records on `proc`, `sys`, `dev` and files are shown as a table: a header
line with the field names, in the order `pick` names them or else the order
the records first show them, then one line per record, its columns lined
up and `-` where a record lacks the field (a value that is `-` itself looks
the same; `--json` tells them apart). When records are left but none has a
field to show, a line says how many. A table holds 16 columns of at most 32 characters; a longer value
is cut and ends in `~`, and a line under the table says when fields were
left out, which `--json` shows whole. Control characters, direction marks,
spaces other than the plain one and invisible characters are written
escaped (`\u{3000}`), so no value can fake a column. A table saved with
`>` is the same text. The first spelling still writes one `name=value` line per record.
The columns count characters, so a wide character, such as one of Chinese,
takes two places on the screen and shifts the columns after it.

When a step fails, the shell says why in words and, where it can, what to
type instead (`error: the directory is not empty; rm what it holds first`).
The texts come from one `explain` per service: `user/src/file.rs` for
`files`, `user/src/socket.rs` for the network, `user/src/install.rs` for
disks, and the `Display` of the grammar's `Error` for a line the shell
cannot read; a line that does not follow its command's form is answered
with its forms from `help`. A fault of the channel to `files`, `install` or
the kernel, which no person can act on, also names its internal cause
after the sentence.

Files follow the grammar too, answered by the `files` service (see
[boot.md](boot.md#shell)): `ls [path]`, `get <file>`, `cd [dir]`,
`new <path>` (`kind=dir` for a directory, `text=<text>` for a file's
text), `set <file> text=<text>`, `mv <from> <to>` and `rm <path>`. A path
starts at the root with `/` and at the current directory otherwise, `.` and
`..` are resolved by the shell, and `..` at the root stays there; `cd`
alone goes to the root, and `cd` to a path that is no directory, or is
missing, says so. `new <file> text=<text>` creates the file and then
writes it, so a write that fails leaves the file empty. `ls` takes every
filter. A file's text is shown
with its control characters escaped. `cp <from> <to>` copies a file, and
`mv` and `cp` put it inside `<to>` when that is a directory. `> file` after
`ls` or `get`, on files and on `proc`, `sys` and `dev`, writes what the
command shows to a new file, or after the end of one with `--append`.
`rm` is destructive, and so are `set`, `cp`, `mv` and `>` when they would
replace a file: the shell shows the path, drops whatever was typed before
it asks, and goes ahead only when the person types `yes`. `--force` skips
the question and writes `audit: --force` and the path to the console log;
`--dry` shows the path and changes nothing, on `new`, `set`, `rm`, `mv`,
`cp` and after `>`. `cp` and `>` write a replacing file beside the old
one first, so a write that fails leaves the old one as it was; `mv` and
`cp` onto the file itself, or over a directory, are refused before asking. A `*` in
the last name of a path is a pattern: `ls logs/*.log` lists the entries it
matches, as `| where name like *.log` would, and `rm`, `cp` and `mv` show
each path it matches and their count, then ask as above: `rm` always, and
`cp` and `mv` when a match would replace a file in their target, which
must be a directory. They say so when the pattern matches nothing. A `*`
before the last name is refused, and so is one where a single file is
named: after `get`, `cd`, `new` and `set`, in the target of `cp` and `mv`
and after `>`. A directory of more than 4096 entries, the most a listing
reads, is refused as a whole. `ls --json` writes the entries as JSON,
as on `proc`. Not built yet: `~`, `cp` of a directory,
options other than `--append`, `--dry`, `--force` and `--json` on `ls`,
readable sizes and times in the table, `--all`, the levels of other
kinds and the current directory in the
prompt. Paths below `/file`, `/user`, `/net`, `/proc`,
`/sys` and `/dev` keep their first spelling for now, so `ls /file/notes`
still runs, followed by a note with the line to type instead (`ls /notes`).

`run <program> [number]` starts an
allowed test program from the boot archive (`hello`, `fault`, and in the
scenarios build `shout`, `fetch` and `crowd`) in the foreground, only in test mode, through a launcher
handle that only the shell holds, and reports `exited code=N` or `killed
<fault>`; `run <program> ... memory <MiB>` sets the page budget it lends the
program. `run /bin/hello` instead reads `/bin/hello` and `/bin/hello.sig`
from the file system and starts it only if the signature verifies (see
[boot.md](boot.md#signed-programs)). `run <program> with /net` lends the
program its own channel to the network service, created with the `channel`
call, so it opens sockets under its own name; the service frees them when the
program ends. The channel carries a grant of 4 connections and 4 ports taken
out of the shell's own (16 and 32), returned when the program ends; a program
that opens a channel of its own can lend at most what it holds. `do /net/tcp/<host>:<port> send <text>` sends a line to a TCP
peer, by address or by name, and prints its answer. `get /net/dns/<name>`
resolves a name through the DNS server the DHCP lease names, and `set /net/dns
<address>:<port>` replaces that server.
Before `shell ready`, the shell sets up or opens an encrypted disk: on a new
one it asks for the first user's name and password, the same on every
machine, and on a locked one for its password or recovery code
([boot.md](boot.md#encrypted-users-and-the-tpm)).
Accounts follow the grammar: `new user <name>` creates an encrypted user,
`unlock user <name>` and `lock user <name>` open and close it, `set user
<name> password` changes its password, `unlock user <name> recovery` opens
it with its recovery key and sets a new password, `new user <name>
recovery` takes the user's password and shows a new recovery key, after
which the old one no longer works, and `rm user <name>` removes it. `rm
user` is irreversible: the shell asks the person to type the name back,
`--force` does not skip that, and `--dry` only shows the account; the
other lines on a user take neither. A name has 1 to 32 letters, digits, `-`,
`_` and `.`, and a line on a user takes only its name and those words: the
shell never shows, logs or repeats another word, which may be a password
typed by mistake.
The first spelling, `do /user/<name>` with `create`, `unlock`, `lock`,
`password`, `recover`, `new-recovery` or `remove`, still runs, followed by
a note with the line to type instead. The shell asks for the
passwords and recovery key afterwards without echoing them, never on the
command line, and for `create` and `remove` the proof `users` wants (the disk
password or recovery code, or for `remove` also the user's own password).
`create` prints a one-use code: the new user types it at their first
`unlock` and then sets their own password, and only they see their
recovery key ([boot.md](boot.md#encrypted-users-and-the-tpm)).
`set` or `set --keep`, `get` and `rm` on `/user/<name>/<file>`, for the
one user unlocked, whose session the shell holds, write (in the "only while
unlocked" or "after first unlock" class), read and erase that user's sealed
files (see
[boot.md](boot.md#encrypted-users-and-the-tpm)). `run <program> [number] with
<path>` is the powerbox: the program can reach that one file and no other
([boot.md](boot.md#sessions-the-powerbox-and-confirmations)). The other verbs
and kinds arrive as the services behind them exist.
[Scripts](#scripts) are designed and not built yet (roadmap item 10).
