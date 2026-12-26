//! The machine as its Devicetree describes it: the console's UART and the virtio devices on
//! memory-mapped registers, read from the blob the loader copied from the firmware.
//!
//! The blob may come from hostile firmware, so the reader is ours and small
//! ([kept as ours](../../docs/dependencies.md#kept-as-ours)): each question is one pass over
//! the structure block that only moves forward, and each name it compares costs at most the
//! length of the name it looks for, so a blob costs time linear in its size.
//!
//! Only nodes directly under the root are read, whose addresses are physical ones; devices
//! under a bus are left out (Known debt). A device's first register range is the one used.
//!
//! Attack: `fuzz devicetree_blob`, `kernel/tests/devicetree.rs::refuses_what_is_not_a_devicetree`

/// Virtio devices on memory-mapped registers read from one blob; QEMU's `virt` board has 32.
pub const MAX_VIRTIO_MMIO: usize = 32;
/// Levels of nodes a blob may nest, the root counted; no machine nests more than a few.
pub const MAX_NESTING: usize = 16;

use adkos_bytes::Fields;

const MAGIC: u32 = 0xd00d_feed;
const HEADER_BYTES: usize = 40;
/// The last version this reader knows, and the first with the structure block's size.
const VERSION: u32 = 17;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const NOTHING: u32 = 4;
const END: u32 = 9;

/// The registers of a virtio device on memory-mapped registers (virtio 1.2, 4.2.2).
const VIRTIO_REGISTERS: u64 = 0x200;
/// The registers of a PL011 UART (its technical reference manual, 3.1).
const PL011_REGISTERS: u64 = 0x1000;
/// Bytes of the longest alias name `stdout-path` may give: an alias is a property, whose name
/// has at most 31 characters (Devicetree specification 0.4, 2.2.4).
pub const MAX_ALIAS: usize = 31;

/// A device's registers: their physical address and size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Registers {
    pub base: u64,
    pub size: u64,
}

impl Registers {
    fn overlaps(self, other: Self) -> bool {
        // Neither wraps: `Child::registers` keeps only ranges that end inside the address space.
        self.base < other.base.saturating_add(other.size)
            && other.base < self.base.saturating_add(self.size)
    }
}

/// What the kernel reads from a Devicetree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// The PL011 `/chosen/stdout-path` names, or the first PL011 when there is no such path.
    pub uart: Option<Registers>,
    virtio: [Registers; MAX_VIRTIO_MMIO],
    virtio_count: usize,
    /// Virtio devices past [`MAX_VIRTIO_MMIO`], counted and not kept.
    pub virtio_left_out: usize,
}

impl Platform {
    /// The registers of each virtio device on memory-mapped registers, in the blob's order.
    #[must_use]
    pub fn virtio_mmio(&self) -> &[Registers] {
        self.virtio.get(..self.virtio_count).unwrap_or_default()
    }

    /// Keeps a virtio device whose registers are clear of the UART's and of those kept.
    fn add_virtio(&mut self, registers: Registers) {
        let mut taken = self.uart.iter().chain(self.virtio_mmio());
        if taken.any(|other| other.overlaps(registers)) {
            return;
        }
        if let Some(slot) = self.virtio.get_mut(self.virtio_count) {
            *slot = registers;
            self.virtio_count = self.virtio_count.saturating_add(1);
        } else {
            self.virtio_left_out = self.virtio_left_out.saturating_add(1);
        }
    }
}

/// Why a blob gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The blob is not a Devicetree, is damaged, is larger than allowed, or nests deeper
    /// than [`MAX_NESTING`].
    Malformed,
}

/// Reads the UART and the virtio devices from `blob`, whose header must give a size of at
/// most `max_size` bytes and of at most the blob's length; bytes past that size are not read.
///
/// A device is kept when its status is `okay` or `ok` (or it has none) and its first register
/// range is at least as large as the device's registers, aligned to their size, and clear of
/// the devices kept before it; the UART is taken first.
pub fn read(blob: &[u8], max_size: usize) -> Result<Platform, Error> {
    let tree = Tree::new(blob, max_size)?;
    let mut cells = Cells::default();
    let mut stdout_path = None;
    tree.root_children(None, &mut cells, |child| {
        if child.name == b"chosen" {
            stdout_path = stdout_path.or(child.stdout_path);
        }
    })?;
    let mut platform = Platform {
        uart: tree.uart(stdout_path, cells)?,
        virtio: [Registers::default(); MAX_VIRTIO_MMIO],
        virtio_count: 0,
        virtio_left_out: 0,
    };
    tree.root_children(None, &mut Cells::default(), |child| {
        let registers = child.registers(cells, VIRTIO_REGISTERS);
        if let Some(registers) = registers.filter(|_| child.virtio && child.okay) {
            platform.add_virtio(registers);
        }
    })?;
    Ok(platform)
}

/// The cells of an address and of a size in the `reg` of the root's children.
#[derive(Clone, Copy)]
struct Cells {
    address: u32,
    size: u32,
}

impl Default for Cells {
    /// What the specification gives a root without `#address-cells` or `#size-cells`.
    fn default() -> Self {
        Self {
            address: 2,
            size: 1,
        }
    }
}

/// A node directly under the root, as far as the reader looks at it.
#[derive(Default)]
struct Child<'a> {
    name: &'a [u8],
    okay: bool,
    virtio: bool,
    pl011: bool,
    reg: Option<&'a [u8]>,
    /// The raw value of `stdout-path`, in `/chosen`.
    stdout_path: Option<&'a [u8]>,
    /// In `/aliases`, the value of the alias asked for.
    alias: Option<&'a [u8]>,
}

impl Child<'_> {
    /// The first `size` bytes of the first register range, when the range is at least that
    /// large, aligned to `size`, and does not wrap; addresses and sizes of more than two cells
    /// are not read. A device gets only the registers it has, however many the blob gives it.
    fn registers(&self, cells: Cells, size: u64) -> Option<Registers> {
        let (base, rest) = number(self.reg?, cells.address)?;
        let (length, _) = number(rest, cells.size)?;
        let fits =
            length >= size && base.is_multiple_of(size) && base.checked_add(length).is_some();
        fits.then_some(Registers { base, size })
    }

    /// Whether a path component names this node: by its whole name, or, when the component
    /// has no unit address (`has_address` false), by the name before the node's.
    fn is_named(&self, component: &[u8], has_address: bool) -> bool {
        let without_address = self.name.split(|&byte| byte == b'@').next();
        self.name == component || (!has_address && without_address == Some(component))
    }
}

/// A number of one or two big-endian cells at the start of `bytes`, and the bytes after it.
fn number(bytes: &[u8], cells: u32) -> Option<(u64, &[u8])> {
    let (high, low, rest) = match cells {
        1 => (0, word(bytes, 0)?, bytes.get(4..)?),
        2 => (word(bytes, 0)?, word(bytes, 1)?, bytes.get(8..)?),
        _ => return None,
    };
    Some(((u64::from(high) << 32) | u64::from(low), rest))
}

/// The big-endian word at word `index` of `bytes`.
fn word(bytes: &[u8], index: usize) -> Option<u32> {
    Fields::new(bytes).u32_be(index.checked_mul(4)?)
}

/// The header word at word `index` of `blob`, as a size or an offset.
fn header(blob: &[u8], index: usize) -> Result<usize, Error> {
    let word = word(blob, index).ok_or(Error::Malformed)?;
    usize::try_from(word).map_err(|_| Error::Malformed)
}

/// `value` without the zero byte that ends it, when it is one string.
fn text(value: &[u8]) -> Option<&[u8]> {
    let (&last, text) = value.split_last()?;
    (last == 0 && !text.contains(&0)).then_some(text)
}

/// The structure and strings blocks of a blob whose header checked out.
struct Tree<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
}

impl<'a> Tree<'a> {
    fn new(blob: &'a [u8], max_size: usize) -> Result<Self, Error> {
        let size = header(blob, 1)?;
        let magic = header(blob, 0)? == MAGIC as usize;
        let version = header(blob, 5)? >= VERSION as usize && header(blob, 6)? <= VERSION as usize;
        if !magic || !version || size > max_size || size < HEADER_BYTES {
            return Err(Error::Malformed);
        }
        let blob = blob.get(..size).ok_or(Error::Malformed)?;
        let block = |start: usize, length: usize| -> Result<&'a [u8], Error> {
            let start = header(blob, start)?;
            let end = start
                .checked_add(header(blob, length)?)
                .ok_or(Error::Malformed)?;
            blob.get(start..end).ok_or(Error::Malformed)
        };
        if !header(blob, 2)?.is_multiple_of(4) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            structure: block(2, 9)?,
            strings: block(3, 8)?,
        })
    }

    /// The UART: the PL011 `stdout_path` names, through `/aliases` when it does not start
    /// with `/`, or the first PL011 when there is no path. A path to a node that is not a
    /// PL011 directly under the root, in use and with registers that fit, gives none.
    fn uart(&self, stdout_path: Option<&[u8]>, cells: Cells) -> Result<Option<Registers>, Error> {
        let mut named = None;
        if let Some(path) = stdout_path {
            let Some(path) = text(path) else {
                return Ok(None);
            };
            let path = path.split(|&byte| byte == b':').next().unwrap_or(path);
            let path = if path.starts_with(b"/") {
                Some(path)
            } else {
                self.alias(path)?
            };
            match path.and_then(root_child) {
                Some(component) => named = Some(component),
                None => return Ok(None),
            }
        }
        let has_address = named.is_some_and(|component| component.contains(&b'@'));
        let mut uart = None;
        let mut decided = false;
        self.root_children(None, &mut Cells::default(), |child| {
            let usable = child.pl011 && child.okay;
            match named {
                _ if decided => {}
                Some(component) if child.is_named(component, has_address) => {
                    decided = true;
                    uart = usable
                        .then(|| child.registers(cells, PL011_REGISTERS))
                        .flatten();
                }
                None if usable => {
                    uart = child.registers(cells, PL011_REGISTERS);
                    decided = uart.is_some();
                }
                _ => {}
            }
        })?;
        Ok(uart)
    }

    /// The path `/aliases` gives `alias`, if it has one.
    fn alias(&self, alias: &[u8]) -> Result<Option<&'a [u8]>, Error> {
        if alias.is_empty() || alias.len() > MAX_ALIAS {
            return Ok(None);
        }
        let mut path = None;
        self.root_children(Some(alias), &mut Cells::default(), |child| {
            if child.name == b"aliases" && path.is_none() {
                path = child.alias;
            }
        })?;
        Ok(path)
    }

    /// Calls `visit` on each node directly under the root once its properties are read, and
    /// sets `cells` from the root's; checks every token of the structure block on the way.
    fn root_children(
        &self,
        alias: Option<&[u8]>,
        cells: &mut Cells,
        mut visit: impl FnMut(&Child<'a>),
    ) -> Result<(), Error> {
        let mut child = Child::default();
        let mut depth = 0_usize;
        let mut roots = 0_usize;
        let mut at = 0_usize;
        loop {
            let token = self.word_at(at)?;
            at = at.checked_add(4).ok_or(Error::Malformed)?;
            match token {
                BEGIN_NODE => {
                    let name;
                    (name, at) = self.node_name(at)?;
                    if depth == 0 {
                        roots = roots.saturating_add(1);
                    }
                    depth = depth.saturating_add(1);
                    if depth > MAX_NESTING {
                        return Err(Error::Malformed);
                    }
                    if depth == 2 {
                        child = Child {
                            name,
                            okay: true,
                            ..Child::default()
                        };
                    }
                }
                END_NODE => {
                    if depth == 2 {
                        visit(&child);
                    }
                    depth = depth.checked_sub(1).ok_or(Error::Malformed)?;
                }
                PROPERTY => {
                    let (name, value);
                    (name, value, at) = self.property(at)?;
                    match depth {
                        0 => return Err(Error::Malformed),
                        1 => read_root_property(name, value, cells),
                        2 => read_property(name, value, alias, &mut child),
                        _ => {}
                    }
                }
                NOTHING => {}
                END if depth == 0 && roots == 1 => return Ok(()),
                _ => return Err(Error::Malformed),
            }
        }
    }

    /// The name of the node whose `BEGIN_NODE` ends at `at`, and where the next token starts.
    fn node_name(&self, at: usize) -> Result<(&'a [u8], usize), Error> {
        let rest = self.structure.get(at..).ok_or(Error::Malformed)?;
        let length = rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(Error::Malformed)?;
        let name = rest.get(..length).ok_or(Error::Malformed)?;
        Ok((name, aligned(at, length.saturating_add(1))?))
    }

    /// The name and value of the property whose `PROPERTY` ends at `at`, and where the next
    /// token starts; the name runs to the end of the strings block, for [`is`] to compare.
    fn property(&self, at: usize) -> Result<(&'a [u8], &'a [u8], usize), Error> {
        let length = usize::try_from(self.word_at(at)?).map_err(|_| Error::Malformed)?;
        let name = usize::try_from(self.word_at(at.saturating_add(4))?);
        let name = self.strings.get(name.map_err(|_| Error::Malformed)?..);
        let start = at.checked_add(8).ok_or(Error::Malformed)?;
        let end = start.checked_add(length).ok_or(Error::Malformed)?;
        let value = self.structure.get(start..end).ok_or(Error::Malformed)?;
        Ok((
            name.ok_or(Error::Malformed)?,
            value,
            aligned(start, length)?,
        ))
    }

    /// The structure block's big-endian word at byte `at`, which is a multiple of 4.
    fn word_at(&self, at: usize) -> Result<u32, Error> {
        word(self.structure, at / 4).ok_or(Error::Malformed)
    }
}

/// `at` moved past `length` bytes, up to the next word.
fn aligned(at: usize, length: usize) -> Result<usize, Error> {
    at.checked_add(length)
        .and_then(|end| end.checked_next_multiple_of(4))
        .ok_or(Error::Malformed)
}

/// Whether the zero-ended name at the start of `strings` is `name`; reads at most one byte
/// past `name`'s length, however long the name in the blob is.
fn is(strings: &[u8], name: &[u8]) -> bool {
    strings.strip_prefix(name).and_then(|rest| rest.first()) == Some(&0)
}

fn read_root_property(name: &[u8], value: &[u8], cells: &mut Cells) {
    if is(name, b"#address-cells") {
        cells.address = word(value, 0).unwrap_or(u32::MAX);
    } else if is(name, b"#size-cells") {
        cells.size = word(value, 0).unwrap_or(u32::MAX);
    }
}

fn read_property<'a>(name: &[u8], value: &'a [u8], alias: Option<&[u8]>, child: &mut Child<'a>) {
    if child.name == b"aliases" && alias.is_some_and(|alias| is(name, alias)) {
        child.alias = text(value);
    } else if is(name, b"status") {
        child.okay = matches!(text(value), Some(b"okay" | b"ok"));
    } else if is(name, b"compatible") {
        let names = || value.split(|&byte| byte == 0);
        child.virtio = names().any(|name| name == b"virtio,mmio");
        child.pl011 = names().any(|name| name == b"arm,pl011");
    } else if is(name, b"reg") {
        child.reg = Some(value);
    } else if is(name, b"stdout-path") {
        child.stdout_path = Some(value);
    }
}

/// The node name a path gives when it names a node directly under the root: `/name` or
/// `/name/`.
fn root_child(path: &[u8]) -> Option<&[u8]> {
    let name = path.strip_prefix(b"/")?;
    let name = name.strip_suffix(b"/").unwrap_or(name);
    (!name.is_empty() && !name.contains(&b'/')).then_some(name)
}
