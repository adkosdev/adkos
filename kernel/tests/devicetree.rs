//! The Devicetree reader against the blob QEMU's `virt` board gives (dumped
//! with `-machine virt,acpi=off,dumpdtb=...` and repacked by `dtc`), against
//! blobs made here, and at its limits.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "helpers that build test blobs from constants they choose"
)]

use adkos_kernel::devicetree::{Error, MAX_NESTING, MAX_VIRTIO_MMIO, Registers, read};

const QEMU_VIRT: &[u8] = include_bytes!("devicetree/qemu-virt.dtb");
const ANY_SIZE: usize = usize::MAX;

/// A node of a blob made here: its name, properties and children.
#[derive(Default)]
struct DeviceTreeNode {
    name: String,
    properties: Vec<(&'static str, Vec<u8>)>,
    children: Vec<DeviceTreeNode>,
}

impl DeviceTreeNode {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    fn with(mut self, name: &'static str, value: impl Into<Vec<u8>>) -> Self {
        self.properties.push((name, value.into()));
        self
    }

    fn with_text(self, name: &'static str, text: &str) -> Self {
        let mut value = text.as_bytes().to_vec();
        value.push(0);
        self.with(name, value)
    }

    fn with_words(self, name: &'static str, words: &[u32]) -> Self {
        self.with(
            name,
            words
                .iter()
                .flat_map(|word| word.to_be_bytes())
                .collect::<Vec<u8>>(),
        )
    }

    fn child(mut self, child: DeviceTreeNode) -> Self {
        self.children.push(child);
        self
    }

    /// Writes the node's tokens to `structure`, its property names to `strings`.
    fn write(&self, structure: &mut Vec<u8>, strings: &mut Vec<u8>) {
        token(structure, 1);
        structure.extend_from_slice(self.name.as_bytes());
        structure.push(0);
        pad(structure);
        for (name, value) in &self.properties {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            token(structure, 3);
            token(structure, value.len() as u32);
            token(structure, offset);
            structure.extend_from_slice(value);
            pad(structure);
        }
        for child in &self.children {
            child.write(structure, strings);
        }
        token(structure, 2);
    }
}

fn token(bytes: &mut Vec<u8>, word: u32) {
    bytes.extend_from_slice(&word.to_be_bytes());
}

fn pad(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

/// A flattened Devicetree, version 17, of `root`.
fn flattened(root: &DeviceTreeNode) -> Vec<u8> {
    let (mut structure, mut strings) = (Vec::new(), Vec::new());
    root.write(&mut structure, &mut strings);
    token(&mut structure, 9);
    with_header(&structure, &strings)
}

/// A version 17 blob of the `structure` and `strings` blocks given.
fn with_header(structure: &[u8], strings: &[u8]) -> Vec<u8> {
    let reservations = 40;
    let start = reservations + 16;
    let strings_at = start + structure.len();
    let total = strings_at + strings.len();
    let header = [
        0xd00d_feed,
        total,
        start,
        strings_at,
        reservations,
        17,
        16,
        0,
        strings.len(),
        structure.len(),
    ];
    let mut blob = Vec::new();
    for word in header {
        token(&mut blob, word as u32);
    }
    blob.resize(start, 0);
    blob.extend_from_slice(structure);
    blob.extend_from_slice(strings);
    blob
}

/// A node under the root with two-cell registers at `base`, of `size` bytes.
fn device(name: &str, compatible: &str, base: u64, size: u64) -> DeviceTreeNode {
    let words = [
        base >> 32,
        base & 0xffff_ffff,
        size >> 32,
        size & 0xffff_ffff,
    ]
    .map(|word| u32::try_from(word).unwrap());
    DeviceTreeNode::new(name)
        .with_text("compatible", compatible)
        .with_words("reg", &words)
}

/// A blob whose root holds `children`, with two cells for addresses and sizes.
fn blob(children: impl IntoIterator<Item = DeviceTreeNode>) -> Vec<u8> {
    let root = children.into_iter().fold(
        DeviceTreeNode::new("")
            .with_words("#address-cells", &[2])
            .with_words("#size-cells", &[2]),
        DeviceTreeNode::child,
    );
    flattened(&root)
}

fn virtio(index: u64) -> DeviceTreeNode {
    let base = 0xa00_0000 + index * 0x200;
    device(&format!("virtio_mmio@{base:x}"), "virtio,mmio", base, 0x200)
}

#[test]
fn reads_the_uart_and_every_virtio_device_of_qemu_s_virt_board() {
    let platform = read(QEMU_VIRT, ANY_SIZE).unwrap();
    assert_eq!(
        platform.uart,
        Some(Registers {
            base: 0x900_0000,
            size: 0x1000
        })
    );
    let virtio = platform.virtio_mmio();
    assert_eq!(virtio.len(), 32);
    assert_eq!(platform.virtio_left_out, 0);
    assert!(virtio.iter().all(|device| device.size == 0x200));
    assert!(virtio.contains(&Registers {
        base: 0xa00_0000,
        size: 0x200
    }));
    assert!(virtio.contains(&Registers {
        base: 0xa00_3e00,
        size: 0x200
    }));
}

#[test]
fn takes_the_uart_stdout_path_names_over_the_first_pl011() {
    let chosen = DeviceTreeNode::new("chosen").with_text("stdout-path", "/serial@2000:115200n8");
    let devices = [
        device("serial@1000", "arm,pl011", 0x1000, 0x1000),
        device("serial@2000", "arm,pl011", 0x2000, 0x1000),
        chosen,
    ];
    let platform = read(&blob(devices), ANY_SIZE).unwrap();
    assert_eq!(
        platform.uart,
        Some(Registers {
            base: 0x2000,
            size: 0x1000
        })
    );
}

#[test]
fn falls_back_to_the_first_pl011_without_a_usable_stdout_path() {
    for stdout in ["/nowhere", "/bus/serial@2000", ""] {
        let chosen = DeviceTreeNode::new("chosen").with_text("stdout-path", stdout);
        let devices = [device("serial@1000", "arm,pl011", 0x1000, 0x1000), chosen];
        let platform = read(&blob(devices), ANY_SIZE).unwrap();
        assert_eq!(
            platform.uart.map(|uart| uart.base),
            Some(0x1000),
            "{stdout}"
        );
    }
}

#[test]
fn leaves_out_disabled_empty_and_wrapping_devices() {
    let disabled = virtio(0).with_text("status", "disabled");
    let devices = [
        disabled,
        device("virtio_mmio@0", "virtio,mmio", 0x1000, 0),
        device("virtio_mmio@1", "virtio,mmio", u64::MAX - 0xff, 0x200),
        virtio(3),
    ];
    let platform = read(&blob(devices), ANY_SIZE).unwrap();
    assert_eq!(
        platform.virtio_mmio(),
        [Registers {
            base: 0xa00_0600,
            size: 0x200
        }]
    );
    assert_eq!(platform.uart, None);
}

#[test]
fn refuses_what_is_not_a_devicetree() {
    assert_eq!(read(&[], ANY_SIZE), Err(Error::Malformed));
    assert_eq!(read(&[0; 64], ANY_SIZE), Err(Error::Malformed));
    let mut damaged = QEMU_VIRT.to_vec();
    damaged.truncate(QEMU_VIRT.len() / 2);
    assert_eq!(read(&damaged, ANY_SIZE), Err(Error::Malformed));
}

#[test]
fn refuses_a_blob_larger_than_it_may_be() {
    assert!(read(QEMU_VIRT, QEMU_VIRT.len()).is_ok());
    assert_eq!(read(QEMU_VIRT, QEMU_VIRT.len() - 1), Err(Error::Malformed));
}

/// A blob whose root holds a chain of `levels` nodes, each in the one before,
/// written token by token so that any depth takes no stack.
fn nested(levels: usize) -> Vec<u8> {
    let mut structure = Vec::new();
    token(&mut structure, 1);
    token(&mut structure, 0);
    for _ in 0..levels {
        token(&mut structure, 1);
        structure.extend_from_slice(b"n\0\0\0");
    }
    for _ in 0..=levels {
        token(&mut structure, 2);
    }
    token(&mut structure, 9);
    with_header(&structure, &[])
}

#[test]
fn reads_a_blob_nested_max_nesting_deep() {
    // The root and MAX_NESTING - 1 levels under it.
    assert!(read(&nested(MAX_NESTING - 1), ANY_SIZE).is_ok());
    assert_eq!(read(&nested(MAX_NESTING), ANY_SIZE), Err(Error::Malformed));
}

#[test]
fn refuses_a_blob_nested_ten_times_max_nesting_or_a_million_deep() {
    for levels in [10 * MAX_NESTING, 1_000_000] {
        assert_eq!(
            read(&nested(levels), ANY_SIZE),
            Err(Error::Malformed),
            "{levels}"
        );
    }
}

#[test]
fn keeps_max_virtio_mmio_devices() {
    let platform = read(&blob((0..MAX_VIRTIO_MMIO as u64).map(virtio)), ANY_SIZE).unwrap();
    assert_eq!(platform.virtio_mmio().len(), MAX_VIRTIO_MMIO);
    assert_eq!(platform.virtio_left_out, 0);
}

#[test]
fn counts_ten_times_max_virtio_mmio_devices_without_keeping_them() {
    let count = 10 * MAX_VIRTIO_MMIO as u64;
    let platform = read(&blob((0..count).map(virtio)), ANY_SIZE).unwrap();
    assert_eq!(platform.virtio_mmio().len(), MAX_VIRTIO_MMIO);
    assert_eq!(platform.virtio_left_out, 9 * MAX_VIRTIO_MMIO);
    assert_eq!(platform.virtio_mmio()[0].base, 0xa00_0000);
}

#[test]
#[ignore = "extreme: a million nodes"]
fn extreme_a_million_virtio_devices_are_counted_in_bounded_memory() {
    let count = 1_000_000;
    let platform = read(&blob((0..count).map(virtio)), ANY_SIZE).unwrap();
    assert_eq!(platform.virtio_mmio().len(), MAX_VIRTIO_MMIO);
    assert_eq!(platform.virtio_left_out, 1_000_000 - MAX_VIRTIO_MMIO);
}
