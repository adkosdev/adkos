# The terminal

A program with a text interface has one terminal, the one it was lent by
whoever started it, as a channel of the protocol `terminal`
([`idl/terminal.adl`](../idl/terminal.adl)). The protocol is defined and
nothing serves it yet: today the shell writes to `screen` and reads `input`
([drivers](boot/drivers.md)), whose sequences `libs/console` lists.

What is typed arrives as inputs with a name: keys, pasted text, sizes, whole
lines. What is shown goes as UTF-8 text with the sequences below, the ones that
`crossterm` 0.29 writes, so that programs built on it need no change.

## Sequences

`ESC [` starts them, unless said. `n` is 1 if left out. A place outside the
grid is taken as the nearest inside it.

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
| `J`, `1 J`, `2 J`, `3 J` | Erases from the cursor on, up to it, all, and the rows that scrolled out |
| `K`, `1 K`, `2 K` | The same within the row |
| `n S`, `n T` | Scrolls up or down |
| `... m` | Colors and styles: 0 to 9, 21 to 29, 30 to 49, 51 to 55, 58, 59 and 90 to 107, `4:0` to `4:5` for the kinds of underline, and 256 or 24-bit colors after `38`, `48` and `58`. A style that a terminal cannot draw is ignored |
| `? 7 h`, `? 7 l` | Goes on to the next row at the end of one, or stays |
| `? 12 h`, `? 25 h`, and `l` | The cursor blinks, and is shown |
| `n SP q` | The shape of the cursor |
| `? 1049 h`, `? 1049 l` | A second screen, empty and with no rows scrolled out, and back |
| `? 2026 h`, `? 2026 l` | Shows what comes between them at once, or after a second if the end does not come |
| `ESC ] 0 ; text BEL` | A title, which a terminal shows only as the program's own words, or ignores |

Any other sequence is read to its end and ignored. That holds for those that
in other systems

- ask for input: `? 1000 h` and the like for the mouse, `? 1004 h`,
  `? 2004 h` and `> n u`. A program asks with `mode`;
- are answered as if typed: `6 n`, `c`, `? u`. No answer ever comes among the
  inputs, so text from elsewhere that a program shows cannot type for the
  person. The place of the cursor is what `cursor` tells;
- reach outside the terminal: its size (`8 ; r ; c t`) and the clipboard
  (`ESC ] 52`).

A sequence longer than 256 bytes is ignored whole, so an open one takes no
memory without bound, and an `ESC` or a line feed ends one left open. Text from a source that a program does not trust must
still lose its control characters before it is written: a sequence in it could
hide or change what the person sees.
