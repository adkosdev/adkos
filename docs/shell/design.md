# Design and rules

Part of [the adkos shell](../shell.md). Why the shell looks as it does, what it takes and leaves, how it fits the kernel and the rules for growing it.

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

## How it fits the kernel

The shell is an ordinary user process. Today it also acts as the session; in
the [capsule model](../capsules.md) it will become the first launcher, a text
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
