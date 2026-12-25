# Status

Part of [the adkos shell](../shell.md). What is built and what is not.

## Status

The shell built so far still uses the first spelling of this contract: a
slash before the system kinds (`/net`) and `do <path> <action>`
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
The texts come from one `explain` per service: `libs/adkos/src/file.rs` for
`files`, `libs/adkos/src/socket.rs` for the network, `user/src/install.rs` for
disks, and the `Display` of the grammar's `Error` for a line the shell
cannot read; a line that does not follow its command's form is answered
with its forms from `help`. A fault of the channel to `files`, `install` or
the kernel, which no person can act on, also names its internal cause
after the sentence.

Files follow the grammar too, answered by the `files` service (see
[boot.md](../boot/services.md#shell)): `ls [path]`, `get <file>`, `cd [dir]`,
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
as on `proc`. Not built yet: `cp` of a directory,
options other than `--append`, `--dry`, `--force` and `--json` on `ls`,
readable sizes and times in the table, `--all`, the levels of other
kinds and the current directory in the
prompt. Paths below `/file`, `/net`, `/proc`,
`/sys` and `/dev` keep their first spelling for now, so `ls /file/notes`
still runs, followed by a note with the line to type instead (`ls /notes`).

`run <program> [number]` starts an
allowed test program from the boot archive (`hello`, `fault`, and in the
scenarios build `shout`, `fetch` and `crowd`) in the foreground, only in test mode, through a launcher
handle that only the shell holds, and reports `exited code=N` or `killed
<fault>`. Ctrl+C, on a PS/2 or USB keyboard or over serial, kills the program,
which reports `stopped`, and forgets the keys typed before it, unless the program ends first; other keys
wait for the next line, up to 640 of them, and a line past that is dropped
whole. `run <program> ... memory <MiB>` sets the page budget it lends the
program. `run /bin/hello` instead reads `/bin/hello` and `/bin/hello.sig`
from the file system and starts it only if the signature verifies (see
[boot.md](../boot/loader.md#signed-programs)). `run <program> with /net` lends the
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
([boot.md](../boot/encrypted-users.md#encrypted-users-and-the-tpm)).
Accounts follow the grammar: `new user <name>` creates an encrypted user,
`unlock user <name>` and `lock user <name>` open and close it, `set user
<name> password` changes its password, `unlock user <name> recovery` opens
it with its recovery key and sets a new password, `new user <name>
recovery` takes the user's password and shows a new recovery key, after
which the old one no longer works, and `rm user <name>` removes it. `rm
user` is irreversible: the shell asks the person to type the name back,
`--force` does not skip that, and `--dry` only shows the account; the
other lines on a user take neither. A name has 1 to 32 letters a to z,
digits, `-` and `_`, and a line on a user takes only its name and those words: the
shell never shows, logs or repeats another word, which may be a password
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
`ls ~`, `cp` and `mv` to or from `~`, and `|` and `>` after `get ~/<name>`
are not built yet; a file whose name starts with `~` is written `./~name` (see
[boot.md](../boot/encrypted-users.md#encrypted-users-and-the-tpm)). `run <program> [number] with
<path>` is the powerbox: the program can reach that one file and no other
([boot.md](../boot/encrypted-users.md#sessions-the-powerbox-and-confirmations)). The other verbs
and kinds arrive as the services behind them exist.
[Scripts](scripts.md#scripts) are designed and not built yet (roadmap item 10).
