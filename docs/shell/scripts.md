# Packages, scripts and examples

Part of [the adkos shell](../shell.md). How the shell reaches packages and runs scripts, with worked examples.

## Packages and `cargo adkos`

On the machine, packages are objects of the shell, like everything else:
`search editor`, `ls pkg`, `install pkg nginx`, `update pkg --dry`, `update
pkg`, `rm pkg nginx`, `rollback pkg base`. A short name
([names](../naming.md#capsules)) is looked up in every source the profile names
or the owner added (`new pkg source url=... key=...`, or opening a source
file; [sources](../capsules.md#profiles)); before anything is installed the shell
shows the publisher, the identifier and the capabilities asked for, and
several matches give a numbered list, the official source first. All sources
form one catalogue: every package in `search` and `ls pkg` shows the source it
comes from and is marked when that source is not the official one, and `search
editor source=<name>` keeps one source. The latest version from the official
source is the default; `ls pkg org.example.editor versions` lists the other
versions and sources, and any of them can be installed by naming it, as a
graphical store on top of `pkg` can offer too. The same identifier under
another publisher key is another capsule ([names](../naming.md#capsules)) and is
listed apart. `rm pkg nginx` removes the app and its data, after showing how
much data that is; `rm pkg nginx data=keep` keeps the data. The base is the
package `base`, and its new version applies at the next restart
([updates](../updates.md)). There is no separate package tool: `cargo adkos` is the
developer's tool on top of cargo ([developing](../developers.md)), and it runs on
the developer's machine, not in the base.

## Scripts

A script is shell lines saved in a file, for jobs repeated on any machine,
from a laptop to a server: backups, cleanups and health checks, run by hand or
on a schedule. It is a list of commands, not a language: anything that needs
values, conditions or loops is a program, written in Rust or for WASI from the
`cli` template of [`cargo adkos`](../developers.md), so the base keeps one way to write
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
  owner of the machine ([authority](../authority.md)), the same owners who sign
  the [profile](../capsules.md#profiles), not by a program key. The signature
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
