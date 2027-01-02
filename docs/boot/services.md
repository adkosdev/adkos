# File system, network and shell

Part of [boot](../boot.md). The services that sit on the drivers.

## File system

`libs/fs` is our own file system, `adkfs`, tested on the host. Every volume
is of format 7 and encrypted, inside the [disk's header](../volume.md);
[its document](../volume/adkfs.md) fixes the bytes and says what a commit, the
log and a mount do. In short, on blocks of 4 KiB:

- Every block has a 32-byte tag under a key of the volume's, in a tree whose
  root is in the superblock, so a block changed, moved or put back to an older
  version reads as corrupt. A tag of zeros marks a block never written, so
  making a volume writes only the blocks it fills.
- Every operation is whole or absent after a power loss: a file made or
  replaced with its content is never found empty, and a move is atomic. A small operation is one entry of the log in the journal, written
  after its data and before one flush; a larger one is a block commit, which
  writes its blocks to the journal, flushes, and writes them in place. A
  mount carries out what the journal holds.
- A directory is a tree of nodes over leaves of names up to 255 bytes, placed
  by SipHash-2-4 of the name under the volume's own random key, so nobody
  chooses names that collide. `files` refuses new names with control
  characters, with white space at their start or end, or outside Unicode
  normalization form C.
- A failed write or flush answers `Device`, and the next use of the volume
  reads from the disk what is in force: the operation landed whole or not at
  all. Only what was in force before or what that operation made is taken, so
  a write error cannot roll the volume back. While the disk refuses writes, files are still read and every change
  answers `Device`; while it refuses reads, they answer `Device` too. A disk
  that already refuses writes when the machine starts is served [to be read
  only](../volume.md#an-older-disk), on a machine with a TPM once the person gives
  the recovery code, and every change then answers `read_only`.
- A damaged file or directory is its own loss: a mount counts what it had to
  leave out, `files` says how many (`lost=`), a listing shows a damaged entry
  as an empty file, which can only be removed, and the rest of the volume
  works.

A whole volume put back to an older state still mounts: the superblock keeps
the boot counter's epoch and the lowest generation of the header that `files`
takes with it, both checked before anything is served
([users](encrypted-users.md#encrypted-users-and-the-tpm)). A mount
writes nothing: what a power loss cut short is read from the journal, and the
first change puts it in place. So a volume out of step with the counter stays as
it was, and `files` serves nothing from it until the person gives the recovery code. A disk
that holds an older format is refused, and has to be set up again.

`files` keeps up to 1 MiB of tree nodes already checked, and every read of
data goes to the disk and is checked again. A file or a directory gets its dates by the
[time of day](#time-of-day), and freed blocks are not discarded on the disk while
the disk drivers do not take `discard` ([Known debt](../debt.md#known-debt)).

The `files` process holds one lane to each block driver and a channel to the
shell. On a disk with a GPT that holds exactly one data partition, overlapping
no other ([installer](../installer.md)), `files` serves that partition alone, and
otherwise the whole disk. When that disk also holds exactly one staging
partition, `files` serves it to `users`, and to no one else, over the `block`
protocol as a disk of its own (`adkos_serve::block::Window`), so `users`
reaches nothing outside it. It serves it while it waits for `users` to answer
for the volume too (`protocol::ask_beside`), as `users` reads what it staged
before it offers a reseal ([Secure Boot](../secure-boot.md#enrolment)). It mounts
the first disk with a file system, and formats one only when the first sector
it serves starts with `adkos-scratch`, so a real disk is never written by
accident. It serves the `directory` and `open_file` protocols
([files.md](../files.md)) over the [wire format](../wire.md) to the shell, to
`users` and to whoever got a channel from them. A request that does not decode
answers with a common status code, and `files` goes on serving.

The boot scenarios attach a 10 MiB scratch disk next to the boot disk: both
block drivers must report and, once the scenario types the disk password,
`files` must mount the encrypted volume on it.

`files` also holds a channel to `users`. Paths whose first component is
`users` are served only to `users`, and `users` gets nothing else; any other
request is refused. `users` reaches the records of the accounts through
`directory` and `open_file` ([files.md](../files.md)), with two channels set apart
for it, so that programs that hold all the others keep nobody from an account.
It puts each record in the place of the old one in one step. When the volume has
no room for a second copy, it writes over the record, which is as long, in one
call: `files` does a write over all of a file of a block where the block is, whole
or not at all, so wrong passwords are counted on a full volume too.

On that channel, and on no other, `files` also serves the `sealed` protocol of
`idl/sealed.adl`, for directories and files with [a key of their
own](../volume/adkfs.md#what-a-files-key-encrypts). `open` and `make` take a path
below `/users`; every other method names a directory or file by its inode's
number and generation, and answers `denied` when it has no key, so none of
them reaches a file kept in clear. `files` never holds those keys: names and
blocks come and go encrypted, and `find`, `open`, `create` and `make` only carry
each key as `users` wrapped it. A key is wrapped for its file's number and
generation, so `next` tells what the next file made will be, and `create` and
`make` refuse with `moved_on` when that is no longer so. `read` and `write` move
up to 64 whole blocks through shared memory that `users` lends, with the write
right and no time limit; `files` copies them out before it uses them. `users`
keeps the items of the accounts so. When an account goes it removes them without
its keys, one name after another as `list` gives them, and only then the account's
records. `headers` lends `users` both copies of the volume's header, and
`replace_header` stores the next one: `files`, which keeps no key to prove it
with, refuses with `bad_header` any but the generation after the disk's and one
that would go over the newest copy first, and once the volume records the new
generation takes no older header.

## Time of day

The `time` service answers `now` of the [`time`](../time.md) protocol with the
date of the firmware clock when the loader ran, as the kernel gives it in its
argument, for the moment the clock of the kernel began. Nobody vouches for that
date, so it comes without `within`. Without a clock, or with one that tells a date
before 2026, as one that lost its battery does, or past 2554, the date is
2026-01-01. It has no time zones yet, and starts only in a normal boot.

`set sys time now=2026-12-31T14:30` at the shell sets it, in UTC and not before
2026, and `get sys time now` shows it. The shell asks for the disk password or the
disk recovery code and sends it to `users` (`set_time` of
[`account`](../../idl/account.adl)), which proves the owner with it, slowing down
wrong ones as at the disk prompt: so the time is set only once the disk is open, and
on a boot that the recovery code opened, or that got no secret of the machine, only
with the code. The service serves `set` of
[`clock`](../../idl/clock.adl) to `users` alone, so neither the shell nor a program
sets the time without that proof. It is not written to the firmware clock, so it
lasts until the machine stops, and it still comes without `within`. Before the
shell hears that it is set, `files` was told `changed`.

`files` asks it before it mounts the volume, and again when it is told `changed`,
and dates each change by the clock of the kernel since. If it gets no answer
within 10 seconds it says so and goes on: what changes then has no date, or one by
the time it was told before ([Known debt](../debt/time-of-day.md)).

Every program that the shell runs may ask for the time (`time` of
[`program`](../../idl/program.adl)). The shell asks the time service and answers
the program itself, on a channel that serves only the time: a new one takes the
place of the one before. Outside a normal boot there is none. If the service does
not answer, the shell gives up after 10 seconds, in which it does not hear Ctrl+C.

## Network

For the first virtio network device the kernel starts two programs. The
driver, `virtio-net`, gets the card: its registers, its configuration space
record, a DMA handle and the console, as for a
[virtio disk](drivers.md#drivers-in-user-space). The network service, `net`,
holds no hardware: it reaches the card only through the `network` and
`network_queue` protocols (`idl/network.adl`), on a channel to the driver.
`uses_the_network_in_test_mode` runs the network checks below through a card
isolated by the IOMMU.

- **Driver.** What any card's driver has in common is in
  `adkos_user::network_card` and `libs/serve`: one client, one queue to send
  and one to receive, each with at most 32 packets in flight, in memory that
  the client lends once. The driver copies each packet between that memory and
  its own, so the card never reaches the client's. `virtio-net` only reads the
  address the card's maker gave it and moves packets, each after the 12-byte
  `virtio_net_hdr` of the modern transport. The transport and virtqueue code
  (`adkos_user::virtio`) is shared with `block`.
- **Client.** `net` (`adkos_user::network_client`) keeps up to 16 packets
  on their way out and has memory for 32 that come. It checks every answer
  against the memory it posted, and ends if the driver says what cannot be.
  When the card sends nothing for two seconds its packets are dropped, as they
  are on a wire, until it sends again.
- **When the driver crashes** the kernel starts it again, up to three times,
  and the driver tells that its link is down. `net` then opens all again:
  packets on their way are lost, but the address, the connections and the
  programs it serves stay. `keeps_connections_when_the_card_driver_restarts`
  stops the card for some seconds and crashes the driver three times under an
  open connection.

`libs/net` is our own stack, tested on the host. It checks every length and
checksum before it trusts a byte, and drops IPv4 fragments.

- **DHCP.** Discover, offer, request and acknowledgement; a refusal starts
  again. The discover is resent while there is no lease. `net` sends the
  first one only once a program sends it a request (`echo` listening, the
  shell's first network command), or at once in test mode, where `xhci`'s
  and `net`'s argument carries a test-mode bit above the interrupt count; a
  machine nobody uses the network on sends nothing at all, not even its
  card's address: until then `net` drops every frame it receives, and a
  name lookup waits for the lease instead of failing.
- **ARP.** Answers requests for the leased address and resolves the router.
- **ICMP.** Answers echo requests.
- **UDP.** A bound port keeps up to 256 KiB of waiting datagrams, and 16 KiB
  while all the ports together hold more than 1 MiB, so that what others send
  never takes the memory of `net`; the rest are dropped and counted. Sending looks up the next hop (the address itself inside the
  subnet, otherwise the router) in a small neighbor cache learned from ARP and
  incoming packets, and sends an ARP request first when it is missing. The
  cache keeps only next hops, so senders beyond the router take no room in it,
  and drops its oldest entry when full, but never the router's.
- **TCP.** Listening ports queue up to four connections not yet accepted,
  which are reset when the program that listens ends, so that the next one on
  the port gets neither them nor what they carry; each owner accepts or opens
  only as many connections, and binds or listens on only as many ports, as its
  grant allows. A grant is set by whoever lends the channel with `OPEN`, taken
  out of the lender's own and returned when the channel closes.
  An outgoing connection takes a random port from 49152 up, sends SYN
  (again after one second, up to eight times), and is established by a
  SYN-ACK that acknowledges it; a reset that does so refuses it. Each has a
  16 KiB receive buffer (the advertised window) and a 16 KiB send buffer on
  the heap.
  The stack acknowledges in-order data, answers out-of-order or duplicate
  segments with the expected sequence number, takes the data of one that comes
  late with an acknowledgement up to a window old, and sends a window update when
  reading opens room for a full segment. Either side may close first. Unacked
  data, SYN and FIN are sent again after one second, up to eight times, and
  then the connection is dropped; when both sides close at once, each still
  sends again what the other lacks. Segments for unknown connections get a
  reset, and a reset only counts when its sequence number is the expected one.
  A connection closed with data left unread, or that gets more later, is reset,
  so that the other end does not take them as read. So is one that did not finish
  closing within a minute. One that a program closed counts against its grant, not the port's
  queue, until it has finished closing. When a program ends, its connections
  finish closing without it; at most 16 do at once, and past that those of the
  program that ended first are dropped.
- **DNS.** Names of up to 253 bytes resolve to an IPv4 address (A records)
  through the server the DHCP lease names, which `set net dns` can replace.
  `net` keeps the last 12 names each channel asked for in a table of its
  own, which goes when the channel closes: a program that asks for many names
  never drops the lookup another waits for, and `net` does not tell it which
  names others asked for.

**Sockets.** `net` serves the socket protocol of `idl/socket.adl` to any
program the shell hands a network channel, one request and one answer at a
time, keeps the level each channel's first request fixes (`hello` or the
first level), and answers bad requests and a late `hello` instead of stopping. A program
may open a lane on that channel for the calls of this protocol; the
lane carries every call but `open` and `network`, which lend channels, while
the shell's own calls stay on the channel: `listen`, `accept`, `connect`,
`read`, `write`, `writable` and `close` for TCP, `bind`, `receive_from` and
`send_to` for UDP, and `resolve` and `server` for names. Failures are typed
(`refused`, `closed`, `unreachable`, `not_found`, `timed_out`). Every port and
connection belongs to the client that claimed or opened it: another client
cannot listen or bind on the same port, accept on it, or read, write or close
the connection, and gets the same answer as for one that does not exist. A
connection is named by its slot and a generation number, so a stale name never
reaches a newer connection. Nothing is pushed to the client: it asks, and an
empty answer means nothing is waiting yet; `connect`, `read`, `writable` and
`resolve` take a patience in milliseconds (at most 30 s) and `net` answers them
once something happens or the patience runs out. Only the
shell may `open` a channel for a program. `net` serves at most 14 programs at
once besides the shell and `echo`, which with every socket and connection that they may open are
less than half as many channels as the messages it may send, so that it always
has one for each of them whatever the others leave unread: past them, `open` is refused at once. A
program whose first message is a lane `net` cannot map (memory too small for
the rings, read-only or lent for a time, or `net`'s own budget or mappings spent) has its channel closed, so
a call on it fails with `closed` instead of waiting; one that sent something
before keeps its channel, without a lane, until it closes it. A program that ends gives
its slot and its lane's mapping back.

**Sockets with a channel of their own.** On the same channel `net` answers
`bind`, `listen`, `connect`, `connect_name` and `resolve` of `idl/internet.adl`.
All but the last give a channel for one UDP or TCP port or for a connection to
another machine ([the network](../network.md)), and each connection that a TCP
port takes is a channel too. A connection that goes out is there at once and
tells when it opened or why it did not: it waits 10 seconds for the address of
this machine, asks three times, a second apart, where the machine is that it
goes through, and then asks the peer for about 9 seconds. Whoever holds one
calls there, one request and one answer at a time, and an answer that finds no
room in the channel waits there for it, as what it tells is done. The holder
waits for the channel with whatever else it waits for: `net` sends `ready` once
there is something to take after it answered that nothing waited, or a way to
send after it answered that there was no room, which in a connection is once
half of its send buffer is free. To a UDP socket, a machine of the local network
that does not tell where it is within a second is `unreachable`. Each socket
counts as a port of the client that opened it until its channel closes, also
when that client ended before, and each connection that goes out counts as one
of its connections until it finished closing. What a program that ended leaves
closing counts no more, and at most 16 such connections close at once. `listen`
sets apart as many connections as it asks for, which go back once the port
closed and the last of them finished closing.

**Which names are asked for.** `resolve` and `connect_name` ask the same server
as `socket`, and keep what it says for who asked only. The question is sent
three times, a second apart; 8 of one channel may wait at once, and then it is
`full`. No server is asked for names that end in `localhost`, `local`, `onion`
or `invalid`, which it has no business to know: they are `not_found`. A name of
the internet never leads to an address that is not of the whole internet (a
private one, one of this machine, or another that IANA keeps for a special use), so that no page
or server out there can point a program at the router or the printer: only names
of one word, or that end in `test`, `internal`, `home.arpa`, `lan`, `home`,
`corp` or `intranet` may. What is written as an address is no name, and is
`refused`. This holds for `socket` too.

The `echo` program, started only with the `echo` boot option in an image
built for the boot scenarios (the image that ships does not carry it), is a
test client: it listens on TCP and UDP port 7 and sends every byte back. No
boot of the image that ships starts a listener. `net` ends a client whose
channel has no other end, so it serves only the shell when `echo` is not
started. `net` reports `net ok
mac=... ip=... mask=... router=...`, then the router's MAC, and logs every TCP
connection it accepts and closes. The boot scenarios set `echo` and attach a
QEMU user network that forwards a host UDP and a host TCP port to port 7.
They expect the lease, the router, an echoed datagram, and 100 000 bytes sent
over TCP to come back intact before the connection closes. Then the shell runs
`ping 10.0.2.2:<port>` against a TCP server on the host, which must see the
connection, and the shell must print how long the answer took. The same
command to a closed host port must end with an error. The self-test scenario sets no `echo` and checks that a datagram
to port 7 gets no answer.

Timeouts use the `clock` call (one second before a retransmission, two
seconds between DHCP discovers), and DHCP transaction ids and initial
sequence numbers come from `entropy`.

Not done yet: the peer's receive window,
round-trip estimates, lease renewal, and other network cards.

`cargo xtask bench net` measures this path from the host, so that a change
to `net` or to its driver can be set against what there was before. It boots
the `scenarios` image in test mode with `echo` and runs five measures against
port 7, five seconds each unless `--seconds` says otherwise, and prints one line for
each:

- `net-udp-rtt-ns`: datagrams of 64 bytes sent one at a time, each after the
  answer to the one before: how many answers came (`count`), the median, the
  99th and 99.9th percentiles and the longest round trip, and how many
  answers did not come within half a second (`lost`), which the times leave
  out.
- `net-tcp-rr-per-second`: one-byte requests on one connection, each after
  the answer to the one before.
- `net-tcp-kbit-per-second`: one connection written as fast as it takes, by
  what comes back.
- `net-udp-rtt-loaded-ns`: the round trips again while such a connection
  runs.
- `net-udp-flood-per-second`: datagrams sent without waiting: how many come
  back (`echoed`) of how many leave the host (`sent`).

`echo` has a channel for each port and connection, and waits for all of them at
once when it finds nothing to do, so nothing it answers is tied to the timer;
the release boot scenario that streams through it fails below 3.2 Mbit/s,
twice the 1.6 Mbit/s an echo that slept until the next 10 ms tick after each
segment reached on any machine. `net` keeps the CPU while frames keep coming, so a
woken `echo` may wait for the next tick, which shows in the flood.

With `--peer <ip:port>` nothing is booted and the same measures run against
any echo server that answers on UDP and TCP at that address. That is how
another system is measured for comparison: start it in QEMU with the same
network options and an echo service, forward one host port to it for both
protocols and name that port. The figures compare systems and versions on
one machine, one QEMU and one build profile (the default is the debug
build; `--release` measures the optimised one); QEMU's user network is in
every one of them, and without KVM the machine's speed is too.

## Shell

The shell (`user/src/bin/shell/`) is an ordinary process that holds, among
others, the input channel, the console and a namespace handle with the read
right. Its logic is in `libs/shell` and, in `user/src/`, in
`account_steps.rs` (users and the disk), `install_steps.rs` (installing),
`lending.rs` (what a program is lent), `net_steps.rs` (the network),
`prompt.rs` and `terminal.rs` (typed and printed lines), `run_steps.rs`
(running programs) and `shell_loop.rs` (the loop from one line to the next).
It reads a line, sends the path to the kernel with `query` and
prints the records that come back, following [shell.md](../shell.md).

- **Namespace.** `query` resolves `/`, `/proc`, `/sys` and `/dev` and one child
  below them (`/proc/9`, `/sys/mem`, `/sys/release`, `/sys/secureboot`, `/sys/tpm`, `/dev/display`;
  `/sys/machine` says whether the machine has the TPM and the IOMMU the
  base requires, and the install mode the loader named, as its value in
  the boot information: `name=machine tpm=yes iommu=yes remapping=yes
  mode=0`). The answer is text, one
  record per line and `field=value` pairs separated by spaces, at most 4 KiB,
  so it never holds a pointer and can cross a network later. A child is the
  record whose first field matches its name; anything else is "not found".
- **Verbs.** `ls`, `get` and `help` on the kinds `proc`, `sys` and `dev`
  ask the kernel for the kind's branch and at most one name below it:
  `ls proc` asks for `/proc`, `get sys mem free` for `/sys/mem` and prints
  its field `free`, and `help dev` lists the fields of `/dev`'s records. On files the
  shell asks the `files` service instead, with whole paths it resolves
  from the current directory: `ls` lists a directory, `get` prints a file,
  `cd` changes the current directory, `new <path>` creates a file
  (`text=<text>`) or a directory (`kind=dir`), `set <file> text=<text>`
  writes, `mv <from> <to>` moves or renames, `cp <from> <to>` copies,
  `rm <path>` removes, and `> file` writes what `ls`, `get` or `grep` shows to a
  new file, or adds it with `--append` ([shell](../shell/status.md#status)).
  `rm`, and `cp`, `mv` or `>` over a file, show the path and ask for `yes`
  first, unless `--force`; `--dry` shows it and changes nothing. `run` starts a program
  ([Sessions](encrypted-users.md#sessions-the-powerbox-and-confirmations)).
- **Filters.** `where <field> <op> <value>` (`= != < > <= >= like has`,
  comparing values with units as what they measure), `sort <field> [desc]`,
  `pick <field>...`, `first <n>`, `last <n>` and `count`, chained with `|` ([shell](../shell/grammar.md#filters)). A control character in the kernel's
  answer is written escaped.

The boot scenarios type a filtered `ls proc` on the PS/2 keyboard through
the QEMU monitor, then `help`, `get`, an unknown branch and an unknown verb on
the serial line, then create, write, read, list and remove files, moving
into a directory with `cd`, and check every answer.

`ping <host>:<port>` opens a TCP connection, prints how long the peer took to
accept it and closes it without sending anything. The user's own files, `~`,
are described under
[Encrypted users and the TPM](encrypted-users.md#encrypted-users-and-the-tpm).

Not done yet: `watch` and the kinds without a service wait for the services behind them,
and `--all` and `--help` are refused so far.
