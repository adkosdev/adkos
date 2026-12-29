# Windows and what they show

Two protocols, defined and not served yet. Until they are, a program shows text
([the terminal](terminal.md)).

- [`surfaces`](../idl/surfaces.adl): where a program opens windows, and how the
  person likes to see things.
- [`surface`](../idl/surface.adl): one window, or a part or a menu of one.

The compositor of the base serves both ([capsules](capsules.md#compositor-and-input)).
A program draws by itself or with a graphics card, in memory that it lends, and
the compositor shows it without copying where the screen can. It learns the size
and scale to draw at, not where its window is, what is beside it or which
screens there are, though a menu that did not fit tells it something of that.

## From one frame to the next

1. The program asks for `configuration`, lends its memory and names pictures in
   it, two or three for each surface.
2. It asks for `pace`, and `draw` says when to begin and for what moment.
3. It draws and commits. `ready` says when the picture is finished and `done`
   when it may be drawn in again, so nobody waits for anybody.
4. `seen` tells when it was shown, for a program that must follow it, such as a
   player that keeps the sound with the picture.

After `changed` it goes on with the new configuration as soon as it can. Until
then the compositor scales what there is.

## What the base keeps to itself

A window can look like anything, also like a question of the base. So:

- What the base asks is behind a key that no program gets
  ([the trusted path](capsules.md#compositor-and-input)), and nothing is drawn over
  it.
- A window with the whole screen lies over black, however clear its picture, and
  the base says for a moment whose it is.
- A new window takes no focus from one in which something is being typed, and gets
  nothing the person does until it was seen for a moment.
- The edge of a menu, which can lie over another program, is marked by the base.
- Titles are shown without control characters or marks that turn the text around.

## How much a program may have

These are the least that a program may count on. They become [limits](limits.md)
with tests when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Windows, parts and menus of a program | 256 together | `full` |
| Parts in parts, and menus in menus | 8 deep | `full` |
| Regions and timelines of a program | 512 of each; 64 in one surface | `full` |
| Pictures of a surface | 64 | `full` |
| Frames of a surface that wait to be shown | 8 | `full` |
| Channels of `surfaces` lent and not closed, of all that come from one | 16 | `full` |
| Pixels on a side of a picture or a place | 16,384 | `unsupported` |

Pictures are in the memory of the program, so the compositor keeps none for it.

## Colors

Without a `color` a picture is sRGB. These codes of ITU-T H.273 are always taken,
and what the screen cannot show is brought within what it can:

| | Codes |
| --- | --- |
| Primaries | 1 (BT.709 and sRGB), 9 (BT.2020), 12 (Display P3), and 2 with those of `mastering` |
| Transfer | 1 (BT.709), 4 (gamma 2.2), 8 (linear), 13 (sRGB), 16 (PQ), 18 (HLG) |
| Matrix | 0 (RGB), 1 (BT.709), 5 and 6 (BT.601), 9 (BT.2020) |

## How others draw here

| `winit` | Here |
| --- | --- |
| `inner_size`, `scale_factor`, `Resized`, `ScaleFactorChanged` | `configuration`, `changed` |
| `request_redraw`, `RedrawRequested` | `pace`, `draw` |
| `Occluded`, `Focused`, `ThemeChanged` | `visible`, `focused`; `dark` of `looks` |
| `set_min_inner_size`, `set_fullscreen`, `set_title` | `sizes`, `fill`, `title` |
| `CloseRequested` | `close` |
| `outer_position`, `available_monitors`, `set_outer_position` | Not supported, as the program does not know |

| `wgpu` and Vulkan | Here |
| --- | --- |
| Fifo; relaxed | `each`; with `tear` |
| Mailbox | Neither `each` nor `tear` |
| Immediate | `tear` |
| Formats and modifiers of a swapchain | `formats` |
| Semaphores to acquire and present | Timelines: `done`, `ready` |
| `VK_KHR_present_wait`, `VK_EXT_present_timing` | `seen`, `at` |

A bridge for the windows of a virtual machine finds here what Wayland has in
`subsurface`, `viewporter`, `fractional-scale`, `linux-dmabuf`,
`linux-drm-syncobj`, `presentation-time`, `commit-timing`, `fifo` and
`tearing-control`, and most of `xdg-shell` and `color-management`.

## Left open

Until these protocols are served they may still change. They lack:

- What the person does on a window: keys, pointer and its image, touch, text and
  gestures, and with them moving and sizing it by hand.
- Who draws the frame and the shadow of a window, and how it is made small or
  large. A window that belongs to another, such as a question.
- How a launcher places windows, and how one capsule shows a surface of another
  inside its own, such as a piece of a bar.
- Capture of the screen, and keeping something out of it.
- What it costs to follow each frame with `seen`, to be measured before this is
  frozen.
- How finely `seen` and `draw` tell the time. They tell the exact rhythm of the
  screen, and two programs on one screen can pass word through it.
