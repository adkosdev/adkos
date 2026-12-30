# Grammar, verbs and output

Part of [the adkos shell](../shell.md). The grammar of a line, the common verbs and options, filters, text, help and errors.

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
`ls web.conf` gives a list of one record (size and dates), as `ls -l` does, and
`get web.conf` gives its contents, as `cat` does.

## Programs by name

An installed program starts when its name is written in the verb's place,
as in every shell: `notes`, `remote 192.0.2.10`; `run notes` is the same.
It gets what its manifest and the profile allow and nothing else
([capsules](../capsules.md#capsules)); an argument is only text, so a path
written on its line grants nothing. `with` lends it more: `notes with
todo.txt`. `run` is needed for a script or a program file named by its path
(`run ./clean.ash`), which starts only if its signature verifies, as
[scripts](scripts.md#scripts) and signed programs do.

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
| `erase` | destroy the key, so that everything encrypted under it is unreadable | `disk`, `sys` |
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
far is under [Status](status.md#status).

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
