# The terminal

A program with a text interface has one terminal, the one it was lent by
whoever started it, as a channel of the protocol `terminal`
([`idl/terminal.adl`](../idl/terminal.adl)). The protocol is defined and
nothing serves it yet: today the shell writes to `screen` and reads `input`
([drivers](boot/drivers.md)), whose sequences `libs/console` lists.

What is typed arrives as inputs with a name: keys, pasted text, sizes, whole
lines. What is shown goes as UTF-8 text with the sequences below, which hold all
that `crossterm` 0.29 writes to move, draw and color. Its other commands are
calls here, so its backend for adkos turns them into calls:

| `crossterm` | Here |
| --- | --- |
| Raw mode | `mode`, with `keys` |
| Mouse, focus, keyboard enhancement | `mode`, with what it wants |
| Bracketed paste | Always on: for a program that did not ask for it, the backend gives a paste as keys |
| Size, and place of the cursor | `size`, `cursor` |

## What a terminal keeps

These are the least that a program may count on, and what a terminal refuses or
drops past them. They become [limits](limits.md) with tests when one is served.

| What | How much |
| --- | --- |
| Inputs that wait for one channel | 256 |
| Text of a paste | 64 KiB |
| Bytes of a line that is typed; more are not taken in | 4096 |
| Terminals lent and not ended, of all that come from one | 16; `lend` answers `full` |
| Writes of one channel without an answer | 16; the terminal reads no more until it answers |

## What is shared

Each channel has colors and styles of its own, which start as the default, a
place kept with `ESC 7`, and its own unfinished sequence or character. So two
programs that write at once never cut each other's sequences, and one that ends
leaves no color behind.

The cursor is one for all. The second screen, how the cursor looks and whether
it shows, `? 7` and `? 2026` are set only by the program that reads, and ignored
from one lent to write only. When the one that reads ends, they go back to what
the one that lent it had set.

## Text

- A character takes the cells that Unicode gives it: two if it is wide, none if
  it combines with the one before.
- A character in the last column leaves the cursor there. Only the next one
  goes on to the next row, so the last cell of the screen can be filled without
  scrolling. Any move in between forgets it.
- Bytes that are no UTF-8 are shown as U+FFFD. Control characters that are not
  in the table, also those from 128 to 159, are ignored.
- What is erased, and the rows that come in by scrolling, take the background
  color of the moment.

## Sequences

`ESC [` starts them, unless said. In the moves and scrolls `n` is 1 if it is
left out or 0. A place outside the grid is taken as the nearest inside it.

| Sequence | What it does |
| --- | --- |
| line feed (10) | First column of the next row, and scrolls at the last |
| carriage return (13), backspace (8) | First column; one cell left, without erasing |
| tab (9) | To the next column that is a multiple of 8, from 0 |
| bell (7) | Calls the person's attention, or does nothing |
| `n A`, `n B`, `n C`, `n D` | Up, down, right and left, within the grid |
| `n E`, `n F` | First column, `n` rows down or up |
| `n G`, `n d` | To a column; to a row, both from 1 |
| `r ; c H` | To a row and a column, from 1 |
| `ESC 7`, `ESC 8` | Keeps the place of the cursor and the colors; goes back to them |
| `J`, `1 J`, `2 J`, `3 J` | Erases from the cursor on, up to it, all, and the rows that scrolled out; the cell of the cursor is among the first two |
| `K`, `1 K`, `2 K` | The same within the row |
| `n S`, `n T` | Scrolls up or down |
| `... m` | Colors and styles, below |
| `? 7 h`, `? 7 l` | Goes on to the next row at the end of one, as at the start, or stays |
| `? 12 h`, `? 25 h`, and `l` | The cursor blinks, and is shown |
| `n SP q` | How the cursor looks: 0 the default, 1 and 2 a block, 3 and 4 an underline, 5 and 6 a bar, the odd ones blinking |
| `? 1049 h`, `? 1049 l` | A second screen, empty, with no rows scrolled out and the cursor in the same place; and back, with the cursor where it was |
| `? 2026 h`, `? 2026 l` | Shows what comes between them at once, or a second after the first `h` if no `l` comes |
| `ESC ] 0 ; text BEL` | A title, which a terminal shows only as the program's own words, or ignores |

In `... m`, 0 to 9 and 22 to 29 mean what they do in ECMA-48, and 21 ends bold as 22
does, which is what `crossterm` means by it; `4:0` to `4:5` are the kinds of
underline; 30 to 49 and 90 to 107 are the colors, 58 and 59 that of the
underline, with 256 or 24-bit colors after `38`, `48` and `58`; 20 and 51 to 55 are the
other styles of `crossterm`. A style that a terminal cannot draw is ignored.

Any other sequence is read to its end and ignored. That holds for those that
in other systems

- ask for input: `? 1000 h` and the like for the mouse, `? 1004 h`,
  `? 2004 h` and `> n u`;
- are answered as if typed: `6 n`, `c`, `? u`. No answer ever comes among the
  inputs, so text from elsewhere that a program shows cannot type for the
  person;
- reach outside the terminal: its size (`8 ; r ; c t`) and the clipboard
  (`ESC ] 52`).

`ESC ]`, `ESC P`, `ESC X`, `ESC ^` and `ESC _` start a text that ends at a BEL
or `ESC \`, or at a line feed if it was left open. A sequence longer than 256
bytes is ignored whole, so none takes memory without bound.

Text from a source that a program does not trust must still lose its control
characters before it is written: a sequence in it could hide or change what the
person sees.
