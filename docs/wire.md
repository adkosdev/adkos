# Protocols and the wire format

Every system protocol is described once, in an `.adl` file under `idl/`, and
`cargo xtask idl` turns it into Rust in `libs/protocols` on top of the runtime in
`libs/wire`. This document is the normative description of the format: any
language that reads and writes these bytes can talk to the system, without
Rust and without a runtime of ours.

`echo`, `directory`, `open_file`, `program`, `sealed`, `account`, `volume`, `install`, `screen`, `input`,
`socket`, `block`, `lane` and `process` (the kernel's notices of a child's arguments and end)
already use this format, and every protocol served today runs on it. The
others (`device`, the buses, the unserved device classes, `health`, `firmware`,
`terminal`, `launch`, `byte_stream`, `internet` and its
sockets, `time`, `surfaces`, `surface`, `window_input`, `pointer`, `accessibility`, `transfer` and `offer`) are defined in the IDL and are served on it when their servers come.

## Messages

A message is a 16-byte header followed by a body, at most 4096 bytes in all.
Handles travel beside the bytes, never inside them. The format allows at most
16 per message (`MAX_HANDLES`), enough for any call; the kernel carries one
handle per message today. Every integer is little-endian; `ci-full` runs
the tests of the format libraries on a big-endian target (`cargo xtask
big-endian`).

| Bytes  | Field                                                                 |
|--------|-----------------------------------------------------------------------|
| 0..2   | header version, `u16`, always 2                                       |
| 2..4   | kind, `u16`: 0 request, 1 response, 2 event, 3 error                  |
| 4..8   | protocol identifier, `u32`, from `idl/registry`, or `0xE000_0000`     |
| 8..12  | method ordinal, `u32`                                                 |
| 12..16 | transaction, `u32`: pairs a response or error with its request        |

A request with transaction 0 is one-way and gets no reply. Events always carry
0. A response carries the body the method declares after `->`; an error
carries one `u32`, either a value of the method's error enum or one of the
common codes below. A decoder refuses any other header version or kind.

| Code          | Meaning                                         |
|---------------|-------------------------------------------------|
| `0xFFFF_0000` | the method does not exist at the negotiated level |
| `0xFFFF_0001` | the request did not decode                      |
| `0xFFFF_0002` | the two ends share no level                     |
| `0xFFFF_0003` | a `hello` came after the channel's level was fixed |
| `0xFFFF_0004` | the `hello` named another protocol, or none on a named one |

## Body

The body is the fields in the order they are declared, one after another, with
no padding and no alignment.

| Type           | Encoding                                                        |
|----------------|-----------------------------------------------------------------|
| `bool`         | one byte, 0 or 1                                                |
| `u8`…`u64`, `i8`…`i64` | 1, 2, 4 or 8 bytes, two's complement for signed         |
| `f32`, `f64`   | the IEEE 754 bits, as `u32` or `u64`                            |
| `enum`, `bits` | their base type; only the values or bits the protocol defines at the negotiated level |
| `string<N>`    | length `u32`, then that many bytes of UTF-8, at most `N`         |
| `bytes<N>`     | length `u32`, then that many bytes, at most `N`                 |
| `vec<T, N>`    | count `u32`, at most `N`, then each item                        |
| `T?`           | one byte, 0 absent or 1 present, then `T` if present            |
| `union`        | ordinal `u32` of the variant, then its value                    |
| `struct`       | its fields in order                                             |
| `handle<K>`    | index `u32` in the message's handles                            |
| `ref<T>`       | 64 bytes, no length: the digest of a record of the struct `T`   |

Handle indices count up from 0 in the order the handles appear in the body,
and every handle sent must appear exactly once. So each value has exactly one
encoding: a decoder refuses bytes left over, unused or reordered handles,
booleans other than 0 and 1, unknown enum values, bits and union ordinals, and
anything longer than its maximum. Decoding and encoding again gives back the
same bytes, which the fuzzer checks.

Every container has a maximum, and the generator refuses a message whose
largest value would not fit in 4080 bytes or could hold more than 16 handles, so a decoder never allocates on the
peer's word. Larger data moves through lanes or shared memory.

## Records

A record is a body that travels outside a message, such as a signed
document or one of its parts: the same encoding as a body, with no header and
no handles, at most 4080 bytes. A document has one level, at which all its
records are written and read, and it travels beside the root record, never
only inside it. A writer uses the lowest level that has everything the
document holds; encoding refuses a value the level lacks instead of leaving it out. As
nothing is negotiated, a reader refuses a level its code does not know, which
could hold what it would take for something else.

A record names another by `ref<T>`, the digest of that record, and the field
says which struct it is, so a reader decodes it as that type and no other,
after checking its digest: the SHA-512 of

| Bytes | What |
|-------|------|
| `adkos-record-1` and a 0 | how digests are made |
| `<format>-<number>` and a 0 | the format |
| the name and a 0 | the struct |
| 4 | the level, `u32` |
| the rest | the record |

So the digest of a record is never that of another struct, format or level,
even when the bytes are the same, and the same record has another digest at
another level. Two digests that differ do not say that the contents do:
whoever writes a document can write it again at another level. Another hash would be `adkos-record-2`. The digest does not say
how long the record is, as none is longer than a body.

Records are declared in a `format` instead of a `protocol` (below). No format
is frozen, and nothing outside tests uses one yet ([debt](debt.md)).

## Levels

The system has one API level, a number that goes up with each release, as on
Android. Every protocol, method, event, field, enum value, bit and union
variant states the level it appeared in with `@since(N)`; without it, it is as
old as its protocol. Level 0 is the unstable level used until the first
public release; from then on a level never changes once released, and the
level and the release share one number ([names and versions](naming.md)).
A base keeps every released level for at least five years after the level
that replaces it ([updates](updates.md#protocol-compatibility)).

- **Negotiation.** The first message on a channel is the control method
  `hello` (ordinal `0xFFFF_0000`, body: lowest and highest level, both `u32`,
  then a presence byte, 0 or 1, and when it is 1 the name of a third-party
  protocol as `string<96>`, see Identifiers). This layout is fixed at the
  first public release and never changes after it: anything a later client
  needs to say first is another control method.
  The server answers with the highest level both support (one `u32`), or with
  error `0xFFFF_0002`. Both ends then use that level for the life of the
  channel. A client that sends no `hello` speaks the protocol's first level.
  The first request fixes the level for good: a `hello` that comes after it,
  or a second one, gets error `0xFFFF_0003`, and a `hello` that fails fixes
  nothing. Servers keep the level of each channel in
  `adkos_wire::control::Session`, which the `adkos` library's
  `protocol::accept` uses with the `Speaks` (levels and name) of the
  server.
- **Security floor.** A level kept for old clients also keeps its old
  mistakes, so a client could ask for one on purpose. When a level turns out
  unsafe, `@floor(N)` after the `@since` of the protocol raises the lowest one
  that servers answer: a `hello` that reaches no higher gets `0xFFFF_0002`,
  and so does any request of a client that sent none, if the first level is
  below the floor. A server takes its floor from the generated
  `speaks::<HIGHEST>()`, with the highest level it knows. That does not
  compile while the server knows none above the floor, and `Request::decode`
  refuses a lower level by itself.
- **Layout by level.** Fields are only ever added at the end of a struct or a
  parameter list, with a higher `@since`, and then `@restricts` or
  `@droppable`, which the generator demands. At level L a field from a later
  level takes its default value when decoding, so that value must mean what
  messages meant without the field. A handle has no such value, so it is added
  as optional. When encoding, one that is `@droppable` is left out. One that
  `@restricts`, such as `read_only`, must be optional: `None` says that the
  sender asks for no such limit, and any other value, `false` and `0` included,
  is refused with `Level` where it cannot be sent, so nobody widens it unseen.
  Only a request can restrict: the handles that an answer or an event brings
  hold their own rights, and one that could not be sent would leave its caller
  waiting. The level is all this checks: a service that decodes a message and
  builds another names every field it knows, and offers no level whose fields
  it does not handle.
  Values, bits, variants and methods from a later level are refused at L.
- **Deprecation.** A method, event, field, value, bit or variant marked
  `@deprecated(N)` or `@deprecated(N, other)`, before or after its
  `@since`, keeps working at every level; it is only dropped with the
  whole level that holds it. `other` names an item of the same list (a
  request for a request, an event for an event) that exists and is not
  deprecated at level `N`. The first value or variant, the default, is
  never deprecated.
- **Breaking changes.** Removing, reordering or changing a field, value or
  method needs a new protocol with a new identifier. Until the first public
  release no level is frozen, so a level-0 method or value used only inside
  the base is removed in place, and its ordinal or value is never given
  again.
- **Identifiers.** `idl/registry` lists, by name, every protocol identifier ever given,
  and an identifier is never reused. The base's own protocols take an
  identifier below `0xE000_0000`. A third-party protocol needs no number
  from the project: it is named by a reverse domain its author controls
  (`protocol greeter = "dev.adkos.example.greeter" @since(1)`, written as a
  [capsule identifier](naming.md#capsules) is, at most 96 bytes), every
  header carries `0xE000_0000` (`adkos_wire::NAMED`), and the generated
  `NAME` goes in its `hello`. A server of a named protocol answers every
  request before a `hello` that names it, and a `hello` with another name or
  none, with error `0xFFFF_0004`, so a client never speaks one protocol to a
  server of another. `0xE000_0001` to `0xEFFF_FFFF` are kept, and
  `0xF000_0000` and up are kept for tests. In this repository only test
  protocols (`libs/protocols/*.adl`) may be named.
  Method ordinals are written in the IDL; `0xFFFF_0000` and up are kept for
  control methods.

## The IDL

```
/// What the protocol is for.
protocol file = 5 @since(0) {
    const MAX_NAME = 255;

    enum Kind : u8 { file = 0, directory = 1, link = 2 @since(3) }
    bits Mode : u16 { read = 0x1, write = 0x2 }
    enum Failure : u32 { not_found = 1, denied = 2 }

    struct Entry {
        name: string<MAX_NAME>;
        kind: Kind;
        size: u64;
        modified: u64 @since(3) @droppable;
    }

    union Where {
        @1 path: string<MAX_NAME> @name;
        @2 handle: handle<file>;
    }

    /// Lists a directory.
    @1 list(at: Where) -> (entries: vec<Entry, 8>) ! Failure;
    /// One-way: no reply.
    @2 forget(at: Where);
    @3 event changed(name: string<MAX_NAME>);
}
```

A service that looks a name up with its own reach, not its client's, lends the
client that reach. So every string that a request brings says, right after its
type, `@name` when the server looks something up by it, and `@text` when it
only keeps, shows or compares it; the generator refuses one that says neither.
A name in `bytes` may say `@name` too. A name is looked up with only the reach
that the channel gives, and what is outside it is refused alike, whether it is
there or not.

A protocol whose bulk calls travel on a lane (`idl/lane.adl`: two rings in
shared memory, with `kick` on the channel as the doorbell) lists them in one
`lane` block, after their declarations:

```
lane { read, write }
```

Each entry of a ring is a whole message in this format, up to 4096 bytes,
with no handles: a listed method must be a call with a reply, and nothing in
its parameters or reply may hold a handle. Calls left out of the lane, such as
those that move handles, travel only on the channel. The generator adds
`LANE`, the listed ordinals, and `on_lane(method)`, which a server uses to
refuse the rest when they arrive on the lane.

A handle names what it must refer to: `handle<memory>` for shared memory,
`handle<channel>` for a channel of any protocol, `handle<timeline>` for a
timeline, `handle<p>` for a channel
that speaks protocol `p` (another protocol generated with it, or itself),
and a bare `handle` for any object. The wire carries the same index for all
of them. In the generated Rust the kind is part of the type,
`adkos_wire::Handle<K>`, so a field of one kind cannot take a handle typed
as another; `Handle::new` still gives any number any kind, so for now the
kind states what a field expects rather than proving it. The kernel checks
an object's class when it is used, not when it moves, and `hello` checks the
protocol a channel speaks; a received handle's kind and rights are not yet
checked when it arrives ([debt](debt.md)).

A `format` declares records, with a name, the format's number, from 1 up, and
a first level. It has no identifier in `idl/registry`, since nothing in a
header names it:

```
/// What the format is for.
format sample_document = 1 @since(1) {
    struct Page { name: string<8>; size: u64; }
    struct Root { pages: vec<ref<Page>, 3>; late: ref<Page>? @since(2); }
}
```

It holds constants, enums, bits, structs and unions, never methods or a
lane, and no field may hold a handle. A `ref<T>` names a struct declared
above it in the same file, and only a format's records hold one. A field a
later level adds holds a `ref` only as optional or in a list, so that a reader at an
earlier level sees none, and takes neither `@restricts` nor `@droppable`: a
record that sets it is never written at an earlier level. The file and its module are named
`<name>_<number>`, so a base reads the format before beside the current one.
Only the system has formats, so their names need no domain.

Types are `CamelCase`, everything else `snake_case`, constants `UPPER_CASE`.
A type must be declared before it is used, so no type can contain itself and
decoding depth is bounded. `///` comments become documentation in the
generated code. Every protocol stays expressible in WIT, for WebAssembly, so
a `bits` has at most 32 members, as a WIT `flags` does. The generator checks
every rule above and reports the line and column of the first one broken.

## Generated Rust

For each protocol, `libs/protocols/src/<name>.rs` has `PROTOCOL`,
`Endpoint` (the kind of a channel that speaks it, for
`adkos_wire::Handle<Endpoint>`), one constant per
method ordinal, one type per declaration, a `<Method>Request`,
`<Method>Response` and `<Event>Event` type per method, and the enums `Request`
and `Event` that decode a message by its ordinal and encode it with its
header. Text and bytes are borrowed from the message and lists are kept
inline, so nothing allocates. The generated files are committed: `cargo xtask
idl` writes them, and `cargo xtask ci-fast` fails if they differ from the IDL.
A module that would pass the line limit of a source file has its types in
`<name>/types.rs`, and if that would pass it too, the enums and bits in
`<name>/enums.rs`.
A deprecated item, and the variant of `Request` or `Event` of a deprecated
method, carries `#[deprecated]` with a note that names the level and the Rust
item to use instead, so code built against it is warned; a server that still
serves a deprecated method states it with `#[expect(deprecated)]`.
Each module also gets generated tests: every type, value and message round-trips at the protocol's first and latest level, what an earlier level lacks is refused there, every message decodes back by its ordinal, `on_lane` takes the calls of `LANE` and no other, and the `contains` and `union` of flags hold. `libs/protocols/sample.adl` uses every feature and is compiled only for tests.

A format's module has `FORMAT`, its number, `SINCE` and one type per
declaration, and no `PROTOCOL` or `Endpoint`. Each struct implements
`adkos_wire::Record` (on `Name<'static>` when it borrows): the struct decoded
from bytes that live for `'a`, the start of its digest and the levels this
code knows. A record is written with `adkos_wire::encode`; `adkos_wire::record`
reads the root of a document whose signature was checked, and `Ref::read` a record that
another names, once its digest matches. `libs/protocols/sample_document_1.adl` uses every
feature of a format and is compiled only for tests. The `protocol_bytes`
fuzzer gives hostile bytes to the records of every format in `idl/`.

With the `arbitrary` feature, which only the fuzzers enable, every type, request and event also implements `adkos_wire::arbitrary::Arbitrary`, in `libs/protocols/src/<name>/arbitrary.rs`: it builds a value valid at a given level from fuzzer input, picking only the members, variants, methods and fields that level has. The `protocols` fuzzer round-trips every message built this way, and the `serve_*` fuzzers send runs of them to the code of the services in `libs/serve`.

Every generated struct and enum is `#[non_exhaustive]`, so adding a method, an event, a field, a member or a union variant does not break code built against an older version: outside `adkos-protocols` a struct is built from `default()` and its `with_<field>` setters, read with `..` in patterns, and a `match` on an enum has a `_` arm (a service answers a method it does not know with `UNKNOWN_METHOD`). Only removing or changing something is a break. `adkos-protocols` and `adkos` have versions of their own, and `cargo xtask semver` (cargo-semver-checks) fails a pull request that breaks their public API without a new version (a new minor version before 1.0).

Programs send and receive these messages with `adkos::protocol`:
`send_with` sends whatever an encoder writes, and `wait_message` returns the
header, the body and the handle that came with it. `user/src/bin/ping.rs` and
`pong.rs` show a whole exchange: `hello`, one-way requests that lend handles,
and calls answered by transaction. `call` sends a request and waits for its
answer, `ask` also decodes the answer or its typed failure, `answer`
replies to a request, and `accept` answers a `hello` or returns the level
of the channel a request is served at. `adkos::files` calls `directory` and `open_file`,
`adkos_user::account` gives `account` calls their failure reasons, and
`adkos::socket` calls `socket` on the channel or, with `ask_lane`
underneath, on a lane, and `adkos_user::block` does the same for `block`,
with the sectors inside the messages or, once `buffer` lends a page, in that page.
A call on a lane whose bell cannot ring fails and leaves nothing in the ring;
one whose answer does not come ends the use of the lane, as its peer may
still be at work on it. `adkos::screen` and `adkos::input` send and
receive on the one-way channels of the text console, waiting while a channel
is full; a text gives up after `patience::SCREEN`, and in test mode, where the
USB driver also serves a stick, so does a key from it after `patience::KEYS`.

No call waits for ever for a service: it waits as long as
`protocol::patience` says for that service, longer than what the service may
itself wait for on hardware that works. A service that stopped answering, or
that keeps sending other messages, costs its caller a `TimedOut`, and what
the call asked for may still happen. Each call takes its own transaction, so
an answer that comes too late is dropped instead of being read as the answer
to a later call, and a lane whose call ran out of time takes no more calls, so the
program that held it reaches that service again only once it starts again.
`protocol::within` bounds together all the calls of one operation, so a
service that answers each call just in time does not hold its caller either:
what `users` does for one request, the shell for one line, and `files` and
`install` for each disk they look at. `files` serving its volume, whose
callers have limits of their own, and an app's loops are not bounded this
way. Two waits keep no limit: that of `files` for `users` to open the volume
(`ask_beside`), as a person is typing the password, and that of the shell for
the checks of test mode. The programs that only test the system (`ping`,
`crowd`) wait without one too.
