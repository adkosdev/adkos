# Display scrolling

`display` now scrolls by drawing only the cells that change and never reads the framebuffer back, but it is measured only under KVM (16 lines on a full grid: 237 to 39 ms in release, 326 to 207 ms in debug, 10 boots each); the reference machines, where moving the framebuffer took 184 to 834 ms per scroll, are not measured again yet, and a screen whose every cell changes is still drawn whole.

- Class: Minor
- Why: A console that prints many lines may still keep a CPU busy while it scrolls on slow hardware; nothing else is affected
- Stage: 2, first (carried over at the close of stage 1): the next session on the reference machines measures it; 2 (item 6, when `display` gets its own driver) if it is still slow: draw into a copy of the screen in memory and write only to the framebuffer
