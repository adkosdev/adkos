# Program headers per image

A program image may have at most 64 program headers (`MAX_PROGRAM_HEADERS` in `libs/elf`).

- Class: Minor
- Why: An image with more is refused; linkers emit about a dozen (the kernel 7, programs 9 to 12), and the bound keeps parsing linear in the image size
- Stage: Kept by design; raised only if a toolchain needs more
