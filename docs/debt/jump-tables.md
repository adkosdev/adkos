# Jump tables

Jump tables: four functions of the precompiled `core` (`<char>::escape_debug_ext`, `Formatter::pad`, `pad_integral` and, in debug builds, `assert_failed_inner`) keep theirs, since the kernel is built against the shipped `core`; the machine code check knows only the x86_64 table forms.

- Class: Minor
- Why: They are indexed by formatting options, the kind of a failed assertion and characters the kernel formats with `{:?}`, which today are only its own error names and initrd file names, never a program's text
- Stage: 2: the kernel builds `core` itself, as KASAN already does, which leaves no table there; the aarch64 form of the check comes with the aarch64 kernel
