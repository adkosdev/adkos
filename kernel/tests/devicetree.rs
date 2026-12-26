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

use std::time::{Duration, Instant};

use adkos_kernel::devicetree::{Error, MAX_ALIAS, MAX_NESTING, MAX_VIRTIO_MMIO, Registers, read};

const QEMU_VIRT: &[u8] = include_bytes!("devicetree/qemu-virt.dtb.bin");
const ANY_SIZE: usize = usize::MAX;

/// A node of a blob made here: its name, properties and children.
#[derive(Default, Clone)]
struct DeviceTreeNode {
    name: String,
    properties: Vec<(String, Vec<u8>)>,
    children: Vec<DeviceTreeNode>,
}

impl DeviceTreeNode {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    fn with(mut self, name: &str, value: impl Into<Vec<u8>>) -> Self {
        self.properties.push((name.to_owned(), value.into()));
        self
    }

    fn with_text(self, name: &str, text: &str) -> Self {
        let mut value = text.as_bytes().to_vec();
        value.push(0);
        self.with(name, value)
    }

    fn with_words(self, name: &str, words: &[u32]) -> Self {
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
fn leaves_out_disabled_small_unaligned_wrapping_and_overlapping_devices() {
    let devices = [
        pl011(0x900_0000),
        device("virtio_mmio@0", "virtio,mmio", 0x900_0800, 0x200),
        virtio(1).with_text("status", "disabled"),
        device("virtio_mmio@1", "virtio,mmio", 0x1000, 0),
        device("virtio_mmio@2", "virtio,mmio", 0x2000, 0x100),
        device("virtio_mmio@3", "virtio,mmio", 0x3100, 0x200),
        device("virtio_mmio@4", "virtio,mmio", u64::MAX - 0x1ff, 0x200),
        virtio(4),
        device("virtio_mmio@5", "virtio,mmio", 0xa00_0800, 0x200),
        virtio(6).with_text("status", "ok"),
    ];
    let platform = read(&blob(devices), ANY_SIZE).unwrap();
    assert_eq!(platform.uart.map(|uart| uart.base), Some(0x900_0000));
    let bases: Vec<u64> = platform
        .virtio_mmio()
        .iter()
        .map(|device| device.base)
        .collect();
    assert_eq!(bases, [0xa00_0800, 0xa00_0c00]);
}

#[test]
fn gives_a_device_only_the_registers_it_has() {
    let huge = device("serial@0", "arm,pl011", 0, 1 << 63);
    let platform = read(&blob([huge, virtio(0)]), ANY_SIZE).unwrap();
    assert_eq!(
        platform.uart,
        Some(Registers {
            base: 0,
            size: 0x1000
        })
    );
    assert_eq!(platform.virtio_mmio().len(), 1);
}

#[test]
fn reads_two_cell_addresses_and_one_cell_sizes_when_the_root_gives_none() {
    let root = DeviceTreeNode::new("").child(
        DeviceTreeNode::new("virtio_mmio@a000000")
            .with_text("compatible", "virtio,mmio")
            .with_words("reg", &[0, 0xa00_0000, 0x200]),
    );
    let platform = read(&flattened(&root), ANY_SIZE).unwrap();
    assert_eq!(platform.virtio_mmio()[0].base, 0xa00_0000);
}

#[test]
fn reads_one_cell_addresses_and_sizes() {
    let root = DeviceTreeNode::new("")
        .with_words("#address-cells", &[1])
        .with_words("#size-cells", &[1])
        .child(
            DeviceTreeNode::new("virtio_mmio@a000000")
                .with_text("compatible", "virtio,mmio")
                .with_words("reg", &[0xa00_0000, 0x200]),
        );
    let platform = read(&flattened(&root), ANY_SIZE).unwrap();
    assert_eq!(
        platform.virtio_mmio(),
        [Registers {
            base: 0xa00_0000,
            size: 0x200
        }]
    );
}

#[test]
fn reads_only_nodes_directly_under_the_root() {
    let bus = DeviceTreeNode::new("bus")
        .with_text("compatible", "simple-bus")
        .child(virtio(1));
    let platform = read(&blob([bus, virtio(2)]), ANY_SIZE).unwrap();
    assert_eq!(platform.virtio_mmio().len(), 1);
    assert_eq!(platform.virtio_mmio()[0].base, 0xa00_0400);
}

fn uart_of(nodes: impl IntoIterator<Item = DeviceTreeNode>) -> Option<u64> {
    read(&blob(nodes), ANY_SIZE)
        .unwrap()
        .uart
        .map(|uart| uart.base)
}

fn chosen(stdout_path: &str) -> DeviceTreeNode {
    DeviceTreeNode::new("chosen").with_text("stdout-path", stdout_path)
}

fn pl011(base: u64) -> DeviceTreeNode {
    device(&format!("serial@{base:x}"), "arm,pl011", base, 0x1000)
}

#[test]
fn finds_the_uart_through_an_alias_a_trailing_slash_or_a_name_without_address() {
    let aliases = DeviceTreeNode::new("aliases").with_text("serial0", "/serial@2000");
    for stdout in [
        "serial0:115200n8",
        "serial0",
        "/serial@2000/",
        "/serial@2000",
    ] {
        let nodes = [
            pl011(0x1000),
            pl011(0x2000),
            aliases.clone(),
            chosen(stdout),
        ];
        assert_eq!(uart_of(nodes), Some(0x2000), "{stdout}");
    }
    let uart = device("uart@3000", "arm,pl011", 0x3000, 0x1000);
    assert_eq!(
        uart_of([pl011(0x1000), uart, chosen("/uart")]),
        Some(0x3000)
    );
}

#[test]
fn falls_back_to_the_first_usable_pl011_without_a_stdout_path() {
    let disabled = pl011(0x1000).with_text("status", "disabled");
    let small = device("serial@1800", "arm,pl011", 0x1800, 0x100);
    assert_eq!(
        uart_of([disabled, small, pl011(0x2000), pl011(0x3000)]),
        Some(0x2000)
    );
}

#[test]
fn takes_no_uart_when_the_stdout_path_names_no_usable_pl011() {
    let bus = DeviceTreeNode::new("bus")
        .with_text("compatible", "simple-bus")
        .with("ranges", Vec::new())
        .child(pl011(0x2000));
    let disabled = virtio(0).with_text("status", "disabled");
    let off = pl011(0x4000).with_text("status", "disabled");
    let small = device("small@3000", "arm,pl011", 0x3000, 0x100);
    let aliases = DeviceTreeNode::new("aliases").with_text("serial0", "/bus/serial@2000");
    for stdout in [
        "/nowhere",
        "/bus/serial@2000",
        "",
        "/",
        "//",
        "serial0",
        "serial1",
        "an_alias_longer_than_thirty_one_bytes",
        "/virtio_mmio@a000000",
        "/small@3000",
        "/serial@4000",
    ] {
        let nodes = [
            pl011(0x1000),
            bus.clone(),
            disabled.clone(),
            off.clone(),
            small.clone(),
            aliases.clone(),
            chosen(stdout),
        ];
        assert_eq!(uart_of(nodes), None, "{stdout}");
    }
}

#[test]
fn refuses_a_wrong_magic_version_or_structure_offset() {
    let good = blob([virtio(0)]);
    assert!(read(&good, ANY_SIZE).is_ok());
    // Word 0 the magic, 5 the version, 6 the last compatible version, 2 the structure's offset.
    for (word, value) in [(0, 0xd00d_feef), (5, 16), (6, 18), (2, 58)] {
        let mut bad = good.clone();
        bad[word * 4..word * 4 + 4].copy_from_slice(&u32::to_be_bytes(value));
        assert_eq!(read(&bad, ANY_SIZE), Err(Error::Malformed), "word {word}");
    }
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
fn refuses_a_blob_larger_than_it_may_be_and_ignores_bytes_past_its_size() {
    assert!(read(QEMU_VIRT, QEMU_VIRT.len()).is_ok());
    assert_eq!(read(QEMU_VIRT, QEMU_VIRT.len() - 1), Err(Error::Malformed));
    let mut padded = QEMU_VIRT.to_vec();
    padded.resize(QEMU_VIRT.len().next_multiple_of(4096), 0xff);
    assert_eq!(read(&padded, padded.len()), read(QEMU_VIRT, ANY_SIZE));
}

#[test]
#[cfg_attr(miri, ignore = "reads 2 MiB, which takes Miri minutes")]
fn reads_two_mib_of_long_property_names_in_one_pass() {
    // Each property of a node names one string of a mebibyte: a reader that scans the
    // name for each property takes minutes, and this one compares a few bytes of it.
    let mut strings = vec![b'a'; 1 << 20];
    strings.push(0);
    let mut structure = Vec::new();
    token(&mut structure, 1);
    token(&mut structure, 0);
    token(&mut structure, 1);
    structure.extend_from_slice(b"n\0\0\0");
    for _ in 0..87_000 {
        token(&mut structure, 3);
        token(&mut structure, 0);
        token(&mut structure, 0);
    }
    token(&mut structure, 2);
    token(&mut structure, 2);
    token(&mut structure, 9);
    let blob = with_header(&structure, &strings);
    assert!(blob.len() > 2_000_000);
    let start = Instant::now();
    assert_eq!(read(&blob, blob.len()).unwrap().uart, None);
    // Linear takes milliseconds; scanning the name for each property, minutes.
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
#[cfg_attr(miri, ignore = "reads 80,000 nodes, which takes Miri minutes")]
fn reads_a_mebibyte_stdout_path_against_eighty_thousand_nodes_in_one_pass() {
    let path = format!("/{}", "a".repeat(1 << 20));
    let nodes = (0..80_000)
        .map(|_| DeviceTreeNode::new("n"))
        .chain([chosen(&path)]);
    let blob = blob(nodes);
    let start = Instant::now();
    assert_eq!(read(&blob, blob.len()).unwrap().uart, None);
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn keeps_the_first_stdout_path_and_refuses_one_that_is_not_one_string() {
    let later = DeviceTreeNode::new("chosen");
    assert_eq!(
        uart_of([pl011(0x1000), pl011(0x2000), chosen("/serial@2000"), later]),
        Some(0x2000)
    );
    let broken = DeviceTreeNode::new("chosen").with("stdout-path", b"/serial@2000\0x\0".to_vec());
    assert_eq!(uart_of([pl011(0x1000), broken]), None);
}

#[test]
fn follows_an_alias_named_as_a_standard_property() {
    let aliases = DeviceTreeNode::new("aliases").with_text("reg", "/serial@2000");
    assert_eq!(
        uart_of([pl011(0x1000), pl011(0x2000), aliases, chosen("reg")]),
        Some(0x2000)
    );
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
#[cfg_attr(miri, ignore = "reads a million nodes, which takes Miri minutes")]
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

/// The UART a `stdout-path` of an alias `length` bytes long gives.
fn uart_through_an_alias_of(length: usize) -> Option<u64> {
    let alias = "s".repeat(length);
    let aliases = DeviceTreeNode::new("aliases").with_text(&alias, "/serial@2000");
    uart_of([pl011(0x2000), aliases, chosen(&alias)])
}

#[test]
fn follows_an_alias_max_alias_long() {
    assert_eq!(uart_through_an_alias_of(MAX_ALIAS), Some(0x2000));
    assert_eq!(uart_through_an_alias_of(MAX_ALIAS + 1), None);
}

#[test]
#[cfg_attr(miri, ignore = "builds a mebibyte alias, which takes Miri minutes")]
fn takes_no_uart_through_an_alias_ten_times_max_alias_or_a_million_long() {
    for length in [10 * MAX_ALIAS, 1_000_000] {
        assert_eq!(uart_through_an_alias_of(length), None, "{length}");
    }
}

#[test]
fn keeps_devices_that_only_touch() {
    let after_the_uart = device("virtio_mmio@9001000", "virtio,mmio", 0x900_1000, 0x200);
    let platform = read(
        &blob([pl011(0x900_0000), after_the_uart, virtio(1), virtio(0)]),
        ANY_SIZE,
    )
    .unwrap();
    let bases: Vec<u64> = platform
        .virtio_mmio()
        .iter()
        .map(|device| device.base)
        .collect();
    assert_eq!(bases, [0x900_1000, 0xa00_0200, 0xa00_0000]);
}

#[test]
fn takes_no_stdout_path_without_its_ending_zero() {
    let unended = DeviceTreeNode::new("chosen").with("stdout-path", b"/serial@2000/".to_vec());
    assert_eq!(uart_of([pl011(0x2000), unended]), None);
}

#[test]
fn follows_only_the_alias_asked_for_in_the_first_aliases() {
    let first = DeviceTreeNode::new("aliases").with_text("serial0", "/serial@2000");
    let second = DeviceTreeNode::new("aliases").with_text("serial0", "/serial@1000");
    let nodes = [
        pl011(0x1000),
        pl011(0x2000),
        first.clone(),
        second,
        chosen("serial0"),
    ];
    assert_eq!(uart_of(nodes), Some(0x2000));
    assert_eq!(uart_of([pl011(0x2000), first, chosen("serial1")]), None);
}

#[test]
fn takes_only_a_pl011_as_the_uart() {
    let other = device("serial@1000", "ns16550a", 0x1000, 0x1000);
    assert_eq!(uart_of([other, pl011(0x2000)]), Some(0x2000));
}

#[test]
fn takes_no_uart_for_the_root_s_path_even_beside_a_nameless_node() {
    let nameless = device("", "arm,pl011", 0x1000, 0x1000);
    assert_eq!(uart_of([nameless.clone(), chosen("/")]), None);
    assert_eq!(uart_of([nameless]), Some(0x1000));
}

/// A blob of the `tokens` given, with one property name, `reg`, in its strings.
fn tokens(tokens: &[u32]) -> Vec<u8> {
    let mut structure = Vec::new();
    for &word in tokens {
        token(&mut structure, word);
    }
    with_header(&structure, b"reg\0")
}

#[test]
fn skips_nothing_tokens_and_refuses_misplaced_ones() {
    // Begin the root (name ""), end it, end the blob; 4 is a token that holds nothing.
    assert!(read(&tokens(&[4, 1, 0, 4, 2, 4, 9]), ANY_SIZE).is_ok());
    for bad in [
        &[3, 0, 0, 1, 0, 2, 9][..], // a property outside any node
        &[1, 0, 9],                 // the end with the root still open
        &[9],                       // the end with no root
        &[1, 0, 2, 1, 0, 2, 9],     // two roots
        &[1, 0, 2, 2, 9],           // a node closed twice
    ] {
        assert_eq!(
            read(&tokens(bad), ANY_SIZE),
            Err(Error::Malformed),
            "{bad:?}"
        );
    }
}
