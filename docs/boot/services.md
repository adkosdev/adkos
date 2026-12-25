# File system, network and shell

Part of [boot](../boot.md). The services that sit on the drivers.

## File system

`libs/fs` is our own file system (`adkfs` format 5, or 6 when sealed) on 512-byte blocks
with 48-bit block numbers in 64-bit fields (volumes up to 128 PiB), tested on the host. Block 0 holds the magic, the
size, the inode count, the journal length, the head of the orphan list and
the 128-bit key of the directory hash, then come the journal, the
free-block bitmap and the inode table (and on a sealed volume the tree of
tags), then the data. An inode takes 128 bytes and maps its
data with extents, five inline and the rest in chained extent blocks; a chain
that loops, or a volume that claims more blocks than its disk can read, is
corrupt. A directory is a hash trie of 16-way nodes over leaves of names up to 255 bytes,
indexed by SipHash-2-4 of the name under the volume's key (`files` draws it from `entropy`;
`Fs::format` uses an all-zero key); a leaf holding a name that could not
be created (empty, with `/`, white space or control characters, or `.` or
`..`) is corrupt. The root is inode 0. Listing reads a
directory's blocks through its extents, once each, so neither the size its
inode claims nor the links of its trie set the work, and extents that map more
blocks than that size or the volume holds mark the directory corrupt. A format 4
volume, whose hash had no key, still mounts and keeps hashing names with
unkeyed FNV-1a, so it stays readable by both releases; it is never converted
in place, and only new volumes get a key. Older formats are refused. Writing replaces the whole content, spread over several
transactions and swapped in atomically, and a file created with its content
(`set` on a new path) is named in the same transaction that takes the
content, so a failure or a crash leaves it whole or absent, never empty;
writing at an offset extends or changes part of a file; `rename` is atomic; removing a directory needs it
empty, and large removals survive a crash through an orphan list. A cache of
64 pages of 4 KiB keeps recent blocks: a miss reads the whole page in one disk
request (`Device::read_blocks`), a failed page read falls back to the one
block, and writes go through to the disk and update the cached page.

Every create, write and remove is one transaction. Its blocks are kept in
memory, then written to the journal, which is four descriptor blocks with the
target block numbers and a CRC-32 over the descriptor and the data, followed
by the data. A flush puts the journal on stable storage; only then are the
blocks written in place, and a second flush comes before the descriptor is
cleared. Between two flushes a disk with a write cache may land writes in any
order, torn or not at all, and the checksum turns away a journal that did not
land whole. Mounting replays a journal whose checksum matches and ignores any
other, so a power loss leaves either the old or the new state, and once the
first flush returns the new one; a sealed volume also checks the journal
against its superblock first, and turns away one changed or put back by hand
(below). Replaying flushes the blocks it wrote before
it clears the descriptor, and formatting flushes before and after it writes
the superblock. A transaction holds at most 253 blocks or the journal length,
whichever is smaller; on a sealed volume that count includes the tree path and
the superblock. An operation refused before it writes changes nothing on
disk. After a failed write or flush, the next read or change of the volume
first recovers it as a mount would: it drops what it holds in memory and
replays the journal, so the operation that failed (and answered `Device`)
lands whole or not at all. While the disk refuses writes the volume is read
only: a commit that reached the journal but not its place is held in memory,
where reads find it, and every change answers `Device` until one gets the held
blocks written. While the disk refuses reads, they answer `Device` too, and a
volume whose journal cannot be replayed, or whose orphans cannot be removed,
does not mount (see Known debt). A sealed volume recovers only to the
superblock in force before that commit or the one it wrote: a disk that serves
an older genuine volume after a failed write is refused as corrupt until the
next mount, so a write error cannot roll the volume back.

A sealed volume (format 6, `Fs::format_sealed` and `Fs::mount_sealed`, in
`libs/fs/src/seal.rs`) also authenticates every block from the bitmap on with
a secret 256-bit key. A tree follows the inode table: each leaf holds 16-byte
tags of 32 blocks, BLAKE2b over a key prefix, the block number and the content, each
node above holds the tags of 32 nodes below, and the superblock holds the tag
of the top node, a generation, a boot epoch, a digest of the transaction that
wrote it and a tag of its own. A block that is changed, moved or put back to
an older version no longer matches its tag and reads as corrupt; a tag of
zeros marks a block never written, which reads as zeros, so formatting writes
only the blocks it fills. Every commit adds the changed tree path and the new
superblock to its transaction, so the tree changes with the blocks under the
same journal and flushes, and a transaction holds fewer data blocks. Mounting
replays a journal only when its superblock is genuine, its digest matches the
other blocks and it follows the superblock in force (or is the one in force,
when its own blocks had already landed), so an older journal put back is
ignored while block 0 is intact; its blocks must also come in order, each
once, as a commit writes them, and the key of the directory hash is taken from
the superblock replay installs. When block 0 itself fails its tag but keeps
its magic and the geometry of the journaled superblock, any genuine journal is
replayed, older ones included; damage to those fields stops the mount before
replay writes anything. This adds nothing to what the disk already allows:
an older journal holds a genuine superblock and every block of its commit,
so whoever keeps one can copy them home by hand, with block 0 intact and no
replay at all, and the volume mounts at that commit with its epoch. Nothing
on the disk outside block 0 records the generation, so no check of the disk
can tell such a state from the commit itself; only the boot counter bounds
it, as for a whole older copy ([Known debt](../debt.md#known-debt)), and
`recovered` says that a journal was replayed, not that the volume is fresh.
Replay writes its blocks while the volume mounts, before `files` compares
its epoch with the boot counter, so a volume the counter then refuses is
left at the replayed commit; it was already out of step, and `files` serves
nothing from it.
A sealed volume needs a journal of at least twice the room its metadata and
tree paths take, so it cannot be formatted on a few hundred blocks. A whole
volume put back to an older state still mounts here: the boot epoch is there
for the TPM counter of `files` and `users` (below) to catch it. A block read
once is checked once: the page cache marks it until a write replaces it.
The page cache, 64 lines of eight blocks (256 KiB), is allocated whole
when the volume mounts, so reads allocate nothing and the cache holds the
same memory from the first read on.
Volumes of format 4 and 5 mount unauthenticated with `Fs::mount`, and
`Fs::mount_sealed` refuses them before writing anything, so an unsealed
volume cannot stand in for a sealed one.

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
accident. It serves the `file` protocol of `idl/file.adl` over the [wire
format](../wire.md): `list`, `get`, `new`, `new_directory`, `set`, `remove`,
`rename`, `write` and `map`, each with a path relative to `/file`. `list`
answers a page of at most twelve entries from a given index, and whether more
follow, so a directory of any size is listed in pages; a file lists as itself.
`get` answers up to 3 KiB of content from an offset, so larger files are read
in pieces. `write` takes an offset, at most the file's size, and up to 3 KiB
to write there, so larger files are written in pieces. `map` takes a handle to
shared memory the reader made, and so pays for, lent with the write right;
`files` writes the file into it through `fill`, as far as it fits, closes the
handle and answers with the file's size, so a reader whose memory was too
small asks again with enough (up to 1 MiB, 256 shared pages). The copy is a
snapshot: later writes do not change it. The shell forwards `map`, with the
handle, for files lent from `/file` only. A failure answers with the `Failure`
code of the file system error, which the shell prints by name; a request that
does not decode answers with a common status code, and `files` goes on
serving.

The boot scenarios attach a 1 MiB scratch disk next to the boot disk: both
block drivers must report and, once the scenario types the disk password,
`files` must mount the encrypted volume on it.

`files` also holds a channel to `users`. Paths whose first component is
`users` are served only to `users`, and `users` gets nothing else; any other
request answers `Denied`.

## Network

For the first virtio network device the kernel starts a `net` process with
its registers, its configuration space record, a DMA handle and the console,
as for a [virtio disk](drivers.md#drivers-in-user-space);
`uses_the_network_in_test_mode` runs the network checks below through one
isolated by the IOMMU. `net` reads the MAC address from the device, posts 16
receive buffers of 2 KiB and sends one frame at a time, each with the
12-byte `virtio_net_hdr` of the modern transport; both queues are polled.
The transport and virtqueue code (`adkos_user::virtio`) is shared with
`block`.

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
- **UDP.** A bound port keeps up to four waiting datagrams; anything else is
  dropped. Sending looks up the next hop (the address itself inside the
  subnet, otherwise the router) in a small neighbor cache learned from ARP and
  incoming packets, and sends an ARP request first when it is missing.
- **TCP.** Listening ports queue up to four connections not yet accepted;
  each owner accepts or opens only as many connections, and binds or listens
  on only as many ports, as its grant allows. A grant is set by whoever lends the channel with `OPEN`,
  taken out of the lender's own and returned when the channel closes. An outgoing connection takes a random port from 49152 up, sends SYN
  (again after one second, up to eight times), and is established by a
  SYN-ACK that acknowledges it; a reset that does so refuses it. Each has a
  16 KiB receive buffer (the advertised window) and a 16 KiB send buffer on
  the heap.
  The stack acknowledges in-order data, answers out-of-order or duplicate
  segments with the expected sequence number, and sends a window update when
  reading opens room for a full segment. Either side may close first. Unacked
  data, SYN and FIN are sent again after one second, up to eight times, and
  then the connection is dropped. Segments for unknown connections get a
  reset, and a reset only counts when its sequence number is the expected one.
- **DNS.** Names of up to 253 bytes resolve to an IPv4 address (A records)
  through the server the DHCP lease names, which `set /net/dns` can replace.

**Sockets.** `net` serves the socket protocol of `idl/socket.adl` to any
program the shell hands a network channel, one request and one answer at a
time, keeps the level each channel's first request fixes (`hello` or the
first level), and answers bad requests and a late `hello` instead of stopping. A program
opens a lane on that channel (`app::Network`) so payloads skip the kernel; the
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
once besides the shell and `echo`, so that the answers they leave unread never
use up the messages it may send: past them, `open` is refused at once. A
program whose first message is a lane `net` cannot map (memory too small for
the rings, read-only or lent for a time, or `net`'s own budget or mappings spent) has its channel closed, so
a call on it fails with `closed` instead of waiting; one that sent something
before keeps its channel, without a lane, until it closes it. A program that ends gives
its slot and its lane's mapping back.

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
`do /net/tcp/10.0.2.2:<port> send hola adkos` against a TCP server on the
host: the host must receive the line, and the shell must print the host's
answer. The same command to a closed host port must end with `error:
PeerClosed`. The self-test scenario sets no `echo` and checks that a datagram
to port 7 gets no answer.

Timeouts use the `clock` call (one second before a retransmission, two
seconds between DHCP discovers), and DHCP transaction ids and initial
sequence numbers come from `entropy`.

Not done yet: interrupts instead of polling, the peer's receive window,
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

`echo` writes until the connection takes nothing more, then waits for room
with `writable` and its patience, so the stream is not tied to the timer;
the release boot scenario that streams through it fails below 3.2 Mbit/s,
twice the 1.6 Mbit/s an echo that slept until the next 10 ms tick after each
segment reached on any machine. When a round of
`echo` finds nothing to do it still sleeps 10 ms, since one call cannot yet
wait for several sockets, and `net` keeps the CPU while frames keep coming,
so a woken `echo` may wait for the next tick: both show in the 99th
percentile of the round trips and in the flood, not in the stack.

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
  its field `free`, and `help dev` lists the fields of `/dev`'s records. The
  first spelling, `ls /proc` or `get /sys/mem free`, still runs and is
  followed by a note with the line to type instead. On files the
  shell asks the `files` service instead, with whole paths it resolves
  from the current directory: `ls` lists a directory, `get` prints a file,
  `cd` changes the current directory, `new <path>` creates a file
  (`text=<text>`) or a directory (`kind=dir`), `set <file> text=<text>`
  writes, `mv <from> <to>` moves or renames, `cp <from> <to>` copies,
  `rm <path>` removes, and `> file` writes what `ls` or `get` shows to a
  new file, or adds it with `--append` ([shell](../shell/status.md#status)).
  `rm`, and `cp`, `mv` or `>` over a file, show the path and ask for `yes`
  first, unless `--force`; `--dry` shows it and changes nothing. The
  first spelling, `/file` before the path, still runs with a note. `run` starts a program
  ([Sessions](encrypted-users.md#sessions-the-powerbox-and-confirmations)).
- **Filters.** `where <field> <op> <value>` (`= != < > <= >=`, numbers compare
  as numbers), `sort <field> [desc]`, `pick <field>...`, `first <n>` and
  `count`, chained with `|`; on `proc`, `sys` and `dev` also `last <n>` and
  `where` with `like` and `has`, comparing values with units as what they
  measure ([shell](../shell/grammar.md#filters)). A control character in the kernel's
  answer is written escaped.

The boot scenarios type a filtered `ls proc` on the PS/2 keyboard through
the QEMU monitor, then `help`, `get`, an unknown branch and an unknown verb on
the serial line, then create, write, read, list and remove files, moving
into a directory with `cd`, and check every answer.

`do /net/tcp/<address>:<port> send <text>` opens a TCP connection, sends the
text and a newline, prints what comes back until the peer closes (at most
five seconds in all), and closes. The `/user` branch is described under
[Encrypted users and the TPM](encrypted-users.md#encrypted-users-and-the-tpm).

Not done yet: `watch`, the other `do` actions and the other branches wait for the services behind them,
records print as `field=value` lines instead of tables, and `--json` and the
other common options are not parsed.
