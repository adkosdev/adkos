# Danger, disks, rights and undo

Part of [the adkos shell](../shell.md). What a line may do to the machine and how it is limited, checked and undone.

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
for a few minutes ([authority](../authority.md#owners)). A script gets none,
so it makes such changes only through the profile, whose new generation an
owner signs. `rm user` follows the account removal of
[authority](../authority.md#owners): the account stays locked for the waiting
period, and its user cancels by logging in. `erase sys` resets the machine
as an owner action; erasing by destroying a key held in the TPM is not
built yet ([Known debt](../debt.md#known-debt)).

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
a space, a line end or a control character in the serial number's end or the model written as `_`, so
neither can forge a field or a record), and free space, `ls disk <name>` and
`get disk <name> serial` come later
([installer](../installer.md#the-installer)). `install disk <name> --dry`
shows the partitions it would write as records `kind first sectors`, or
refuses a disk it could not confirm, and
`install disk <name>` asks for the confirmation below, typed back as
`ls disk` shows it, then writes the disk and says `installed on <name>`.
`mode=no-iommu` installs in the mode for machines without an IOMMU, and
`mode=unproven-tpm` in the one for machines with an IOMMU whose TPM may be a
chip and cannot prove it is genuine; neither is fully secure, the shell
says so before the confirmation, and only one may be given
([modes](../installer.md#modes)).

The confirmation asks for as many final characters of the serial number as
it takes to tell that disk from every other one attached, four at least.
A disk that reports no serial number, or whose end would be all of it, is
confirmed by its model, size and name; if another disk attached has the
same model and size, the step is refused until one of them is removed,
since a name alone does not tell the person which disk it is.

`erase disk <name>`, also in install mode only, asks for the same
confirmation. It destroys the key of every adkos volume the disk's table
lists and writes a new empty table over it ([installer](../installer.md#erasing-a-disk)).
On a disk without a volume of adkos's own, other tools may still read most of
its old contents, and on one whose table cannot be read whole a volume may be left.
The shell says which of the three it is before it asks; `--dry` stops there.

## Time

Every record with a time also has `age`, the time since then, so the
filters read as they are said:

```
ls /srv/logs | where age > 7d
ls log | where age < 1h
ls log | where time > 2026-12-01
```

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
[profile](../capsules.md#profiles) (services, the network, firewall rules,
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
([authority](../authority.md#owners)). An irreversible step is not a change of
configuration and says so. Files come back from snapshots of their disk,
not from here.

## Remote administration

A server is administered from another machine with the remote console, an
optional package ([roadmap](../roadmap.md) item 10). Once installed, its
service is off until an owner turns it on: `start svc remote`, and
`set svc remote boot=yes` to start it at boot. It accepts only keys, never
a password: `set user ana key` asks for the public key ana uses, a hybrid
key whose exchange and signatures follow the cryptography principle of
[FOUNDATIONS](../FOUNDATIONS.md). `remote <host>` opens the same shell on that
machine, with its name in the prompt. The trusted path exists only on the
machine itself, so a remote session refuses irreversible steps and `with`,
and confirms an owner step only by a signature of an administrator's key
registered as an owner ([authority](../authority.md#owners)).
