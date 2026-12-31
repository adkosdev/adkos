# Windows and what they show

Six protocols, defined and not served yet. Until they are, a program shows text
([the terminal](terminal.md)).

- [`surfaces`](../idl/surfaces.adl): where a program opens windows, and how the
  person likes to see things.
- [`surface`](../idl/surface.adl): one window, or a part or a menu of one.
- [`window_input`](../idl/window_input.adl): what the person does on it.
- [`pointer`](../idl/pointer.adl): how the pointer looks on it, and holding it.
- [`transfer`](../idl/transfer.adl): copying, pasting and dragging, with
  [`offer`](../idl/offer.adl) for what was pasted or dropped.

The compositor of the base serves them ([capsules](capsules.md#compositor-and-input)).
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

## What the person does

- **Keys** come with the key that it is, for a game, with what it means on that
  keyboard, and with what it is without modifiers, for shortcuts.
- **Commands** such as copy or undo come by name. The person chooses their keys
  in one place, and a menu, the voice or an aid sends the same. The keys come
  too, marked, for a program that takes only keys, such as a virtual machine.
- **Text** needs a `field`: the program tells where the person types and what is
  around, and gets edits, also from an input method, which shows a draft first.
  Enter, the arrows and the like still come as keys.
- **The pointer, fingers and pens** come with their place on the window and
  nothing of the device.

An input method and an aid are programs too, which the person allowed. They get
nothing of a field that is `secret`, but that there is one, unless the person
allowed that one for secrets, such as who types with the voice alone. What an aid
is told of a window is in [accessibility](accessibility.md).

## Copying, pasting and dragging

What is copied is kept by the base, and goes to another program only by an act of
the person:

- **To paste**, the person gives the command for it, by their keys, a menu of the
  base, the voice or an aid, or says yes to the base when a program asks, as after
  its own button. So no program reads what was copied behind the back of the person,
  nor learns that there is any. The command is good for what there was then, and
  not for what is copied later.
- **To copy**, they act on the window first. A page in the background cannot put
  something else in place of what they copied, and if the one in front does so
  without a command to copy, the base shows it.
- **What is dragged over a window** is told to it only as the kinds that it said it
  takes. It gets the thing once dropped.
- **Files go as files, not as paths**: who gets one may read that one and nothing
  beside it. It may change it only if the person asked for a link, by the key for
  that or when the base asks them, as when they drop it on an editor.
- **A password** is marked as `secret`: it stays in no history and is forgotten soon.
- **What can be dragged can also be copied or cut, and where it can be dropped it
  can be pasted.** That is up to each program, for who cannot drag.
- **To move between two programs is to copy and remove.** Within one program, as in
  another folder of a file manager, it tells its own by `own` and moves it.
- **Neither side learns who the other is.** The one that had it is told only that it
  was moved, or how a drag ended.

What comes from another program is not to be trusted: a form may hold anything,
whatever kind it says that it is. So that any two understand each other, text is
always given also as `text/plain;charset=utf-8` with lines that end in LF, formatted
text also as `text/html;charset=utf-8`, and a picture also as `image/png`.

"Just acted" means here, and for a [menu](../idl/surface.adl), that in the last five
seconds the person pressed a key or a button, lifted a finger or gave a command
there. To move the pointer or to scroll is not enough.

## What the base keeps to itself

A window can look like anything, also like a question of the base. So:

- What the base asks is behind a key that no program gets
  ([the trusted path](capsules.md#compositor-and-input)), and nothing is drawn over
  it.
- Nothing of another program is seen clearly through a window or a menu: under
  what is clear in its picture the base puts a ground of its own. So nobody types
  a password in a window that they do not see.
- A window with the whole screen lies over black, and the base says for a moment
  whose it is.
- A new window takes no focus from one in which something is being typed. If the
  focus moves and the person did not choose where, as when a window closes, what
  is typed goes to nobody until they stop for a moment or choose. To the one that
  they chose it goes at once.
- What is pressed, touched or dropped goes to nothing that was not seen at that place for a
  moment, whether it is new or what was over it went away.
- Some keys never reach a program: those for the base, for locking the screen and
  for letting go of a pointer that is held.
- What the person does goes to one window: the one with the focus for keys, and
  the topmost at that place for the rest. A program cannot let it through to the
  one below. What is done on a passive menu goes to its window or menu, if that is
  under it, and else to nobody.
- A menu never has the focus. What is typed goes to its window, and does not close
  it. What came down on one of the two is told there until it is up, wherever it
  is, and to the other as well while it is over that. The act that
  closes a menu is told to no one else than its own program.
- No program sees what is done on others, nor makes up a key or a press.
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
| Forms of what is copied or dragged | 32 | `full` |
| Files of it | 1,024 | `full` |
| Bytes of all its forms, the best first | 64 MiB, or 1 MiB if it is `secret` | Those past it are left out |
| Channels of `offer` of a program | 16 | `full` |
| What was done on a window and waits | 256 | Moves are joined, as without `every`; then the oldest are dropped, and `lost` tells it |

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
| `KeyboardInput` | `key`: `physical_key` is `usage`, `logical_key` is `name` and `character`, `key_without_modifiers` is `plain` |
| `Ime` | `edit` as `Commit`, `draft` as `Preedit`, once there is a `field` |
| `CursorMoved`, `CursorLeft`, `MouseInput`, `MouseWheel` | `moved`, `left`, `press`, `scroll` |
| `Touch`, `PinchGesture`, `RotationGesture` | `touch`, `pinch` |
| `DeviceEvent::MouseMotion`, `set_cursor_grab(Locked)` | `pushed`, `hold` |
| `DroppedFile`, `HoveredFile`, and the crate `arboard` | `dropped`, `over`; `copy`, `paste` |
| `set_cursor`, `drag_window`, `drag_resize_window` | `look`, `drag` |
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
`linux-drm-syncobj`, `presentation-time`, `commit-timing`, `fifo`,
`tearing-control`, `relative-pointer`, the lock of `pointer-constraints`, `data-device` and `text-input`,
and most of `xdg-shell` and `color-management`.

## Left open

Until these protocols are served they may still change. They lack:

- Game controllers.
- How the base knows that a file it was lent to copy is of its own service of files.
  A history of what was copied. Pasting what is selected with the middle button.
- Keeping the pointer inside a window without holding it still, and what each key
  of the keyboard types, before it is pressed.
- What an input method and a keyboard on the screen get from the base.
- Who draws the frame and the shadow of a window, and how it is made small or
  large. A window that belongs to another, such as a question.
- How a launcher places windows, and how one capsule shows a surface of another
  inside its own, such as a piece of a bar.
- Capture of the screen, and keeping something out of it.
- What it costs to follow each frame with `seen`, to be measured before this is
  frozen.
- How finely `seen` and `draw` tell the time. They tell the exact rhythm of the
  screen, and two programs on one screen can pass word through it.
