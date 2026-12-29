# Accessibility

A program tells what is on its window in words, with the protocol
[`accessibility`](../idl/accessibility.adl), so that whoever does not see it, or
does not use a keyboard or a pointer, uses it too. It is defined and not served
yet.

The words are those of [AccessKit](https://github.com/AccessKit/accesskit), which
toolkits such as `egui` and Slint use already, so a toolkit needs only a new
adapter below. The base serves the program, joins the windows and gives them to
the aids: a screen reader, a braille line, a magnifier, a control by voice or by
switch.

## Who gets it

- **An aid is a [capsule](capsules.md) with a right of its own.** It reads all that
  is on the screen, so only the person whose session it is gives the right, on the
  trusted path: not the owner of the machine, nor an organization, nor a
  program. While one has it, the base shows so.
- **No program gets the words of another.** On other systems any program on the
  same bus can read all windows.
- **Secret fields are told only as how many characters they have**, whatever the
  program told of them, but to an aid that the person allowed for secrets. A
  program that shows a password and does not say that it is one does tell it.
- **What a program says is not the word of the base.** An aid tells which program
  it comes from, and what the base itself asks is marked as such, which no
  program can.
- **An aid cannot say yes to the base.** What the base asks takes no act from it.
- **A program learns that somebody reads it**, by `wanted`, though not who or with
  what. Without it every program would keep a tree that nobody reads. The base
  asks for it for other ends too, such as finding a button by its name.

## For whoever adapts a toolkit

| AccessKit | Here |
| --- | --- |
| `TreeUpdate` | Changes with `tell`, as many calls as it takes, the last with `done` |
| `Node` | `node` and what follows it |
| `Role` | `Role`. The roles of digital books (`Doc…`) are the nearest one, with `role` of `Words` |
| `Action`, `ActionRequest` | `Acts`, `Ask` |
| `ActivationHandler`, `DeactivationHandler` | `wanted` |
| Flags, and the properties that are one of a few | `States`, `Trait` |
| Text, numbers, other nodes | `says`, `counted`, `linked`. `level` is from 1 here and from 0 there |
| `scroll_x_min` and the like | None: scrolling begins at 0 here, also from right to left |
| `bounds`, `transform` | `place`: the rectangle around it, from the one it is in |
| `character_lengths`, `character_positions`, `character_widths`, `word_starts` | `characters` |
| `marquee`, `ruby`, `canvas` and a few more roles, `inner_html`, `class_name`, `html_tag`, colors and styles of the lines under a text | Not told, or the nearest role |
| `tree_id` | Not yet |

## How much it may be

This is the least that a program may count on. It becomes [limits](limits.md) with
tests when it is served.

| What | How much | Past it |
| --- | --- | --- |
| Nodes of a program, in all its windows | 65,536 | `large` |
| What the base keeps of them, as it came | 16 MiB | `large` |
| What waits for `done`, besides | As much again | `large` |
| One in another | 256 deep | `large` |
| Asks that wait on a window, a text as one | 64 | All that wait are dropped, and `lost` tells it |
| Bytes of a text that is asked for | 1 MiB | The aid is told so |

## Left open

Until it is served it may still change. It lacks:

- What an aid gets from the base, and the reader that the base has for its own
  screens, from the first one on.
- How a person who uses no key and no button answers what the base asks, without
  any aid being able to answer for them.
- The tree of a surface of another program inside this one.
