//! The machine as its Devicetree describes it: the console's UART and the virtio devices on
//! memory-mapped registers, read from the blob the loader copied from the firmware
//! (`dtoolkit` parses it, with its checks for untrusted blobs on).
//!
//! Only nodes under the root are read, whose addresses are physical ones; a node under a bus
//! with its own `ranges` is left out (Known debt).
//!
//! Attack: `fuzz devicetree_blob`, `kernel/tests/devicetree.rs::refuses_what_is_not_a_devicetree`

use dtoolkit::fdt::{Fdt, FdtOptions};
use dtoolkit::standard::{NodeStandard, Status, TreeStandard};
use dtoolkit::{Node, Tree};

/// Virtio devices on memory-mapped registers read from one blob; QEMU's `virt` board has 32.
pub const MAX_VIRTIO_MMIO: usize = 32;
/// Levels of nodes a blob may nest, the root counted; no machine nests more than a few.
pub const MAX_NESTING: usize = 16;

/// A device's registers: their physical address and size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Registers {
    pub base: u64,
    pub size: u64,
}

/// What the kernel reads from a Devicetree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// The UART `/chosen/stdout-path` names, or else the first PL011.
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
}

/// Why a blob gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The blob is not a Devicetree, is damaged, or nests deeper than the kernel reads.
    Malformed,
}

/// Reads the UART and the virtio devices from `blob`, of at most `max_size` bytes.
pub fn read(blob: &[u8], max_size: usize) -> Result<Platform, Error> {
    let options = FdtOptions::new().max_size(max_size).max_depth(MAX_NESTING);
    let tree = Fdt::with_options(blob, options).map_err(|_| Error::Malformed)?;
    let mut platform = Platform {
        uart: None,
        virtio: [Registers::default(); MAX_VIRTIO_MMIO],
        virtio_count: 0,
        virtio_left_out: 0,
    };
    let mut first_pl011 = None;
    for node in tree.root().children() {
        if !matches!(node.status(), Ok(Status::Okay)) {
            continue;
        }
        if node.is_compatible("virtio,mmio") {
            if let Some(registers) = registers(node) {
                platform.add_virtio(registers);
            }
        } else if first_pl011.is_none() && node.is_compatible("arm,pl011") {
            first_pl011 = registers(node);
        }
    }
    platform.uart = chosen_uart(tree).or(first_pl011);
    Ok(platform)
}

impl Platform {
    fn add_virtio(&mut self, registers: Registers) {
        if let Some(slot) = self.virtio.get_mut(self.virtio_count) {
            *slot = registers;
            self.virtio_count = self.virtio_count.saturating_add(1);
        } else {
            self.virtio_left_out = self.virtio_left_out.saturating_add(1);
        }
    }
}

/// The UART `/chosen/stdout-path` names, when it is a node under the root; the options after
/// a `:` (such as the baud rate) are not read.
fn chosen_uart(tree: Fdt<'_>) -> Option<Registers> {
    let path = tree.chosen()?.stdout_path().ok()??;
    let path = path.split_once(':').map_or(path, |(path, _)| path);
    let node = tree.find_node(path)?;
    let under_root = path
        .strip_prefix('/')
        .is_some_and(|name| !name.contains('/'));
    under_root.then(|| registers(node)).flatten()
}

/// The first register range of `node`, when it has a size and does not wrap.
fn registers<'a>(node: impl NodeStandard<'a>) -> Option<Registers> {
    let first = node.reg().ok()??.next()?;
    let base = first.address::<u64>().ok()?;
    let size = first.size::<u64>().ok()?;
    (size > 0 && base.checked_add(size).is_some()).then_some(Registers { base, size })
}
