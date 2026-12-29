# Windows and what they show

Two protocols, defined and not served yet. Until they are, a program shows text
([the terminal](terminal.md)).

- [`surfaces`](../idl/surfaces.adl): where a program opens windows, and how the
  person likes to see things.
- [`surface`](../idl/surface.adl): one window, or a part or a menu of one.

The compositor of the base serves both ([capsules](capsules.md#compositor-and-input)).
A program draws by itself or with a graphics card, in memory that it lends, and
the compositor shows it without copying where the screen can. It learns the size
and scale to draw at, never where its window is, what is beside it or which
screens there are.

## From one frame to the next

1. The program asks for `configuration`, lends its memory and names pictures in
   it, two or three for each surface.
2. It asks for `pace`, and `draw` says when to begin and for what moment.
3. It draws and commits. `ready` says when the picture is finished and `done`
   when it may be drawn in again, so nobody waits for anybody.
4. `seen` tells when it was shown, for a program that must follow it, such as a
   player that keeps the sound with the picture.

After `changed` it goes on with the new configuration as soon as it can. Until
then the compositor scales or cuts what there is.

## How much a program may have

These are the least that a program may count on. They become [limits](limits.md)
with tests when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Windows of a program | 64, or as many as its profile says | `full` |
| Parts and menus open in a window, at any depth | 64 | `full` |
| Parts in parts, and menus in menus | 8 deep | `full` |
| Regions, timelines and pictures of a surface | 64 of each | `full` |
| Frames of a surface that were answered and are not shown | 8 | `full` |
| Pixels on a side of a picture | 16,384 | `unsupported` |

Pictures are in the memory of the program, so the compositor keeps none for it.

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
| Fifo | `each` |
| Mailbox | Neither `each` nor `tear` |
| Immediate | `tear` |
| Formats and modifiers of a swapchain | `formats` |
| Semaphores to acquire and present | Timelines: `done`, `ready` |
| `VK_KHR_present_wait`, `VK_EXT_present_timing` | `seen`, `at` |

A bridge for the windows of a virtual machine finds here what Wayland has in
`xdg-shell`, `viewporter`, `fractional-scale`, `linux-dmabuf`,
`linux-drm-syncobj`, `presentation-time`, `commit-timing`, `fifo`,
`tearing-control` and `color-management`.

## Left open

Until these protocols are served they may still change. They lack:

- What the person does on a window: keys, pointer, touch, text and gestures.
- Whom a window belongs to on the screen, and who draws its frame.
- How a launcher places windows, and how one capsule shows a surface of another
  inside its own, such as a piece of a bar.
- Capture of the screen, and keeping something out of it.
- What it costs to follow each frame with `seen`, to be measured before this is
  frozen.
