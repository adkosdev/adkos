# Status

Part of [the adkos shell](../shell.md). What is built and what is not.

## Status

Every line the shell takes follows [the grammar](grammar.md), all of it
parsed but the script keywords, in `libs/shell/src/grammar.rs`: it splits a line into its
verb or action, its object, fields, options, `with` list, filters and
`> file`, refuses a bad line with what to type instead, and writes a line
back in one canonical form (`ping 9.9.9.9` as `ping net 9.9.9.9`).
`libs/shell/src/units.rs` reads sizes, durations and dates.
`libs/shell/src/records.rs` runs the filters over records, comparing a
value with a unit as what it measures. A line of the grammar whose step is not built yet
is refused, and a path such as `/proc` is a file like any other.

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
end in a verb.

`help` lists every step built, each with its level of danger: on files,
on `proc`, `sys` and `dev` and on programs,
then the filters, the options and what each level asks; `help user`,
`help disk` and `help net` list the steps on accounts, disks and the network
the same way. `help` on
`proc`, `sys` or `dev` names the fields of their records, on a path it lists
the steps on files, on a verb the steps it starts (`help ping`), and a kind
written alone lists the steps on it;
`help` with anything else is refused. The table it reads lives in
`libs/shell/src/help.rs`.

Records on `proc`, `sys`, `dev` and files are shown as a table: a header
line with the field names, in the order `pick` names them or else the order
the records first show them, then one line per record, its columns lined
up and `-` where a record lacks the field (a value that is `-` itself looks
the same; `--json` tells them apart). When records are left but none has a
field to show, a line says how many. A table holds 16 columns of at most 32 characters, the last one and `path` of
at most 160; a longer value
is cut and ends in `~`, and a line under the table says when fields were
left out, which `--json` shows whole. Control characters, direction marks,
spaces other than the plain one and invisible characters are written
escaped (`\u{3000}`), and so is a plain space at the end of a value and, but in
the last column, at its start or after another, so no value can fake a column
or look like another value. A table saved with
`>` is the same text. The console shows at most 512 bytes of one line and ends
one that it cuts in `~`; `>` saves the line whole.
The columns count characters, so a wide character, such as one of Chinese,
takes two places on the screen and shifts the columns after it.

When a step fails, the shell says why in words and, where it can, what to
type instead (`error: the directory is not empty; rm what it holds first`).
The texts come from one `explain` per service: `libs/adkos/src/files/steps.rs` for
`files`, `libs/adkos/src/socket.rs` for the network, `user/src/install.rs` for
disks, and the `Display` of the grammar's `Error` for a line the shell
cannot read; a line that a step does not take is answered with how to
write it. A fault of the channel to `files`, `install` or
the kernel, which no person can act on, also names its internal cause
after the sentence.

Files follow the grammar too, answered by the `files` service (see
[boot.md](../boot/services.md#shell)): `ls [path]`, `get <file>`, `cd [dir]`,
`new <path>` (`kind=dir` for a directory, `text=<text>` for a file's
text), `set <file> text=<text>`, `mv <from> <to>` and `rm <path>`. A path
starts at the root with `/` and at the current directory otherwise, `.` and
`..` are resolved by the shell, and `..` at the root stays there; `cd`
alone goes to the root, and `cd` to a path that is no directory, or is
missing, says so. `ls` takes every
filter, and shows when each file or directory changed last (`modified`), by the
[clock of the machine](../time.md) and to the minute: two
changed in the same one sort by name. A file's text is shown
with its control characters escaped. `cp <from> <to>` copies a file, and
`mv` and `cp` put it inside `<to>` when that is a directory. `> file` after
`ls`, `get` or `grep`, on files and on `proc`, `sys` and `dev`, writes what the
command shows to a new file, or after the end of one with `--append`.
`rm` is destructive, and so are `set`, `cp`, `mv` and `>` when they would
replace a file: the shell shows the path, drops whatever was typed before
it asks, and goes ahead only when the person types `yes`. `--force` skips
the question and writes `audit: --force` and the path to the console log;
`--dry` shows the path and changes nothing, on `new`, `set`, `rm`, `mv`,
`cp` and after `>`. `new`, `set`, `cp` and `>` put what they write in its
place in one step, so a write that fails, or a loss of power, leaves all as it
was, but for `--append`, which may leave a part of it; `mv` and
`cp` onto the file itself, or over a directory, are refused before asking. A `*` in
the last name of a path is a pattern: `ls logs/*.log` lists the entries it
matches, as `| where name like *.log` would, and `rm`, `cp` and `mv` show
each path it matches and their count, then ask as above: `rm` always, and
`cp` and `mv` when a match would replace a file in their target, which
must be a directory. They say so when the pattern matches nothing. A `*`
before the last name is refused, and so is one where a single file is
named: after `get`, `cd`, `new` and `set`, in the target of `cp` and `mv`
and after `>`. `ls --deep` lists every directory below too, with the whole
`path` of each entry, so `ls /srv --deep | where name like *.conf` finds
files by name and `| sort size desc | first 10` the largest. `grep <text>
[path]` shows the lines that hold a text, as records `path line text`: of a
file, of the files of a directory, of those a `*` pattern matches or, with
`--deep`, of all below. It takes upper and lower case as different, passes
over a line that is not UTF-8, and refuses an answer of more than 4096 lines
or 1 MiB and files that hold over 64 MiB in all. A listing or
a search that meets more than 4096 entries is refused as a whole; what it
cannot read below its start, such as a file with a key of its own, a damaged
one or, for `grep`, one over 1 MiB, is left out, and a
last line says how many. The names of a directory come in the order of their
bytes; the tree of the users service is not among them. A directory is listed with size 0. `ls --json` writes the entries as JSON,
as on `proc`. Not built yet: `cp` of a directory,
`--all`,
readable sizes in the table, the `age` of a file, `edit`, the levels of other
kinds and the current directory in the
prompt.

`run <program> [number]` starts an
allowed test program from the boot archive (`hello`, `fault`, and in the
scenarios build `shout`, `fetch` and `crowd`) in the foreground, only in test mode, through a launcher
handle that only the shell holds, and reports `exited code=N` or `killed
<fault>`. Ctrl+C, on a PS/2 or USB keyboard or over serial, kills the program,
which reports `stopped`, and forgets the keys typed before it, unless the program ends first; other keys
wait for the next line, up to 640 of them. A line past that is dropped
whole with those after it, which the shell says once it has run the lines
before, unless one of those asks a question or is refused, which drops all that
was typed after it. `run <program> ... memory=<size>`, such as `memory=4M`, sets the memory budget it lends the
program. `run /bin/hello` instead reads `/bin/hello` and `/bin/hello.sig`
from the file system and starts it only if the signature verifies (see
[boot.md](../boot/loader.md#signed-programs)). `run <program> with net` lends the
program its own channel to the network service, created with the `channel`
call, so it opens sockets under its own name; the service frees them when the
program ends. The channel carries a grant of 4 connections and 4 ports taken
out of the shell's own (16 and 32), returned when the program ends; a program
that opens a channel of its own can lend at most what it holds. `ping <host>:<port>` connects to a TCP
peer, by address or by name, prints how long it took to answer and sends it
nothing. `get net dns <name>`
resolves a name through the DNS server the DHCP lease names ([not every name or address](../boot/services.md)), and `set net dns
server=<address>:<port>` replaces that server. The rest of `net` is not built
yet, and the shell says which lines are. `set dev input layout=es` makes the
keys write what a Spanish keyboard prints on them until the machine stops, and
`layout=us` what a US one does. `set sys time now=2026-12-31T14:30` sets the time of
day, in UTC, until then too, once the disk is open and it is told the disk password or
the disk recovery code ([boot.md](../boot/services.md#time-of-day)). Where a password is asked for, which is never
shown, the screen says which layout is in use, and Tab changes it until
the machine stops and starts the password again. The disk keeps the layout in
use when its password is typed, at the start or for `set disk password`, and
the next boot starts with it.
Before `shell ready`, the shell sets up or opens an encrypted disk: on a new
one it asks for the first user's name and password, the same on every
machine, and on a locked one for its password or recovery code
([boot.md](../boot/encrypted-users.md#encrypted-users-and-the-tpm)).
`set disk password` changes the password of the open disk: it asks for the
one it has or the recovery code, then twice for the new one; the old one no
longer opens the disk, and no user's password changes. A copy of the disk made
before still opens with the old one on a machine without a TPM. A server's
secret is changed only with the recovery code. On a machine with a TPM, a boot
that the recovery code opened cannot change it: the TPM still keeps what the
password releases. If nobody knows the password, `forgot` in its place at the
disk prompt asks for the recovery code and a new one; each user then needs
their own recovery key, which the shell says before it goes on.
`new disk recovery` takes the disk password or the code the disk has, shows a
new recovery code and replaces the old one once the person types its last
group back; an empty line leaves the old one. A copy of the disk made before
still opens with the old code. Neither line takes another word, and the shell
never shows, logs or repeats one typed after them.
`ls user` lists the accounts of an open disk as records `name state`, in the
order of their names and with the filters, `--json` and `>` of any other: the
state is `unlocked` while the shell has its session, `locked`, `first-unlock`
until its user sets a password, `broken` when no password opens it, as after a
power cut while it was made, or `unread` when the disk or the memory failed while
its records were read. `rm user <name>` clears away a `broken` account. Like
every other list, it shows at most 64 records, before any filter, and refuses
more. It takes no proof, so whoever is at the shell learns the names of the
accounts.
Accounts follow the grammar: `new user <name>` creates an encrypted user,
`unlock user <name>` and `lock user <name>` open and close it, `set user
<name> password` changes its password, `unlock user <name> recovery` opens
it with its recovery key and sets a new password (on a disk only read it
only opens it), `new user <name>
recovery` takes the user's password and shows a new recovery key, after
which the old one no longer works, and `rm user <name>` removes it. `rm
user` is irreversible: the shell asks the person to type the name back,
`--force` does not skip that, and `--dry` only shows the account; the
other lines on a user take neither. A name has 1 to 32 letters a to z,
digits, `-` and `_`, and a line on a user, other than `ls user`, takes only its name
and those words: the shell never shows, logs or repeats another word, which may be a password
typed by mistake. The shell asks for the
passwords and recovery key afterwards without echoing them, never on the
command line, and for `new user` and `rm user` the proof `users` wants (the disk
password or recovery code, or for `rm user` also the user's own password).
`new user` prints a one-use code: the new user types it at their first
`unlock` and then sets their own password, and only they see their
recovery key ([boot.md](../boot/encrypted-users.md#encrypted-users-and-the-tpm)).
The sealed files of the user unlocked, whose session the shell holds, are
below `~`, without directories: `get ~/<name>` reads one, `set ~/<name>
text=<text>` writes one in the "only while unlocked" class, or with `--keep`
in the "after first unlock" one, and `rm ~/<name>` erases one. `rm`, and
`set` over a file that exists, are destructive and take `--dry` and
`--force`. The log and the history keep a `set` below `~` without its text.
Any other line with twenty words in a row of the list that recovery keys are
made of, or with six when it is no command, is not run, and neither the log nor
the history keeps it.
`ls ~`, `cp` and `mv` to or from `~`, and `|` and `>` after `get ~/<name>`
are not built yet; a file whose name starts with `~` is written `./~name` (see
[boot.md](../boot/encrypted-users.md#encrypted-users-and-the-tpm)). `run <program> [number] with
<path>` is the powerbox: the program can reach that one file and no other
([boot.md](../boot/encrypted-users.md#sessions-the-powerbox-and-confirmations)). The other verbs
and kinds arrive as the services behind them exist.
[Scripts](scripts.md#scripts) are designed and not built yet (roadmap item 10).
