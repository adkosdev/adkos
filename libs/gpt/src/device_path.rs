//! The parts of UEFI device paths the loader needs to find the whole disk
//! it was started from (UEFI specification, "Device Path Protocol"). The
//! loader reads each node's header from firmware memory; the decisions are
//! here, where host tests reach them.
//!
//! Attack: `fuzz device_path`

/// The longest device path the loader follows, far beyond any real one.
pub const MAX_LEN: usize = 4096;
/// The type and subtype of the node that ends a device path.
const END_ENTIRE_PATH: [u8; 2] = [0x7f, 0xff];
const HEADER: usize = 4;

/// What a node's four-byte header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    /// The path ends here.
    End,
    /// The next node starts this many bytes on.
    Next(usize),
}

/// The meaning of a node's `header`, or `None` for a length too short to
/// hold the header itself, which would never move the walk on.
#[must_use]
pub fn node(header: [u8; HEADER]) -> Option<Node> {
    let [kind, subtype, low, high] = header;
    if [kind, subtype] == END_ENTIRE_PATH {
        return Some(Node::End);
    }
    let len = usize::from(adkos_bytes::le::u16([low, high]));
    (len >= HEADER).then_some(Node::Next(len))
}

/// The length of a device path without its end node, given the four-byte
/// header at each offset `header_at` is asked for; `None` when a header
/// cannot be read, a node is too short to move the walk on, or the nodes
/// run past [`MAX_LEN`] bytes. It asks only for node starts, in order: 0,
/// then each start plus that node's length, and never for one past
/// [`MAX_LEN`], so the bytes read end by `MAX_LEN + 4`.
pub fn len(mut header_at: impl FnMut(usize) -> Option<[u8; HEADER]>) -> Option<usize> {
    let mut len = 0usize;
    while len <= MAX_LEN {
        match node(header_at(len)?)? {
            Node::End => return Some(len),
            Node::Next(node) => len = len.saturating_add(node),
        }
    }
    None
}

/// Of `disks`, each a whole disk with its device path without the end
/// node, the one whose path begins `partition`'s and is longest; a disk
/// whose path equals the partition's is not its parent.
pub fn whole_disk<'a, T>(
    partition: &[u8],
    disks: impl IntoIterator<Item = (T, &'a [u8])>,
) -> Option<T> {
    disks
        .into_iter()
        .filter(|(_, disk)| disk.len() < partition.len() && partition.starts_with(disk))
        .max_by_key(|(_, disk)| disk.len())
        .map(|(handle, _)| handle)
}
