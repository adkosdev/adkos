# The adkos shell

This document explains why the adkos command line looks the way it does and how
it must be built and extended. It is the contract for every future command: a
new feature adds an object, a field or an action, never a new common verb.

The description is split by topic under `docs/shell/`:

- [Design and rules](shell/design.md): [Goals](shell/design.md#goals), [What we take and what we leave](shell/design.md#what-we-take-and-what-we-leave), [How it fits the kernel](shell/design.md#how-it-fits-the-kernel), [Rules for growing the shell](shell/design.md#rules-for-growing-the-shell).
- [Grammar, verbs and output](shell/grammar.md): [Grammar](shell/grammar.md#grammar), [Common verbs](shell/grammar.md#common-verbs), [Programs by name](shell/grammar.md#programs-by-name), [Actions](shell/grammar.md#actions), [Common options](shell/grammar.md#common-options), [Filters](shell/grammar.md#filters), [Text](shell/grammar.md#text), [Help, completion and errors](shell/grammar.md#help-completion-and-errors).
- [Danger, disks, rights and undo](shell/safety.md): [Levels of danger](shell/safety.md#levels-of-danger), [Disks](shell/safety.md#disks), [Time](shell/safety.md#time), [Lending rights](shell/safety.md#lending-rights-with), [Undoing changes](shell/safety.md#undoing-changes), [Remote administration](shell/safety.md#remote-administration).
- [Packages, scripts and examples](shell/scripts.md): [Packages and `cargo adkos`](shell/scripts.md#packages-and-cargo-adkos), [Scripts](shell/scripts.md#scripts), [Examples](shell/scripts.md#examples).
- [Status](shell/status.md): [Status](shell/status.md#status).
