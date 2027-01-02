extern crate std;

use core::cell::RefCell;
use std::vec;
use std::vec::Vec;

use adkos_abi::Error;
use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::KEY;
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::memory::Memory as RamDisk;
use adkos_fs::v7::volume::{Device, Identity, New, Volume};
use adkos_net::{FRAME, Limit, Stack};
use adkos_protocols::{block, socket};
use adkos_wire::{Bytes, Handle, Header, Kind, decode};

use crate::block::{Answer, Disk, MAX_BYTES, Page};
use crate::socket::{Outcome, encode, handle, patience, ready};

struct Memory(Vec<u8>, bool);

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.0.len() / block::SECTOR) as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.1 {
            return Err(Error::BadCall);
        }
        let at = usize::try_from(sector)
            .unwrap()
            .checked_mul(block::SECTOR)
            .unwrap();
        let stored = &mut self.0[at..][..data.len()];
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.1 { Err(Error::BadCall) } else { Ok(()) }
    }
}

struct Lent(RefCell<Vec<u8>>);

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let page = self.0.borrow();
        let len = out.len().min(page.len().saturating_sub(offset));
        out[..len].copy_from_slice(&page[offset..][..len]);
        len
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let mut page = self.0.borrow_mut();
        let len = bytes.len().min(page.len().saturating_sub(offset));
        page[offset..][..len].copy_from_slice(&bytes[..len]);
        len
    }
}

fn read(sector: u64, count: u8) -> block::Request<'static> {
    block::Request::Read(
        block::ReadRequest::default()
            .with_sector(sector)
            .with_count(count),
    )
}

fn write(sector: u64, count: u8, data: &[u8]) -> block::Request<'_> {
    block::Request::Write(
        block::WriteRequest::default()
            .with_sector(sector)
            .with_count(count)
            .with_data(Bytes(data)),
    )
}

#[test]
fn a_disk_moves_a_page_at_once_unless_it_says_more() {
    assert_eq!(Memory(Vec::new(), false).most(), MAX_BYTES);
}

#[test]
fn blocks_move_inline_or_through_the_page_and_only_inside_the_disk() {
    let mut disk = Memory(vec![0; 16 * block::SECTOR], false);
    let none: Option<&Lent> = None;
    let mut data = [0; MAX_BYTES];
    let sector = [7; block::SECTOR];
    let answer = crate::block::answer(&mut disk, none, false, write(3, 1, &sector), &mut data);
    assert_eq!(answer, Answer::Written);
    let answer = crate::block::answer(&mut disk, none, true, read(3, 1), &mut data);
    assert_eq!(answer, Answer::Read(&sector[..]));
    let size = block::Request::Size(block::SizeRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, size, &mut data),
        Answer::Size(16)
    );
    let flush = block::Request::Flush(block::FlushRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, flush, &mut data),
        Answer::Flushed
    );
    let lend = block::Request::Buffer(block::BufferRequest::default().with_memory(Handle::new(9)));
    assert_eq!(
        crate::block::answer(&mut disk, none, false, lend, &mut data),
        Answer::Lend(9)
    );
    let refused = Answer::Failed(block::Failure::Refused);
    for request in [
        lend,
        read(15, 2),
        read(0, 0),
        read(0, 8),
        write(0, 2, &sector),
        read(u64::MAX, 1),
    ] {
        let carried = matches!(request, block::Request::Buffer(_));
        assert_eq!(
            crate::block::answer(&mut disk, none, carried, request, &mut data),
            refused
        );
    }
    let page = Lent(RefCell::new(vec![5; 4096]));
    let answer = crate::block::answer(&mut disk, Some(&page), false, write(8, 8, &[]), &mut data);
    assert_eq!(answer, Answer::Written);
    page.0.borrow_mut().fill(0);
    let answer = crate::block::answer(&mut disk, Some(&page), false, read(7, 2), &mut data);
    assert_eq!(answer, Answer::Read(&[]));
    assert_eq!(page.0.borrow()[..1024], [[0; 512], [5; 512]].concat());
    let answer = crate::block::answer(
        &mut disk,
        Some(&page),
        false,
        write(0, 1, &sector),
        &mut data,
    );
    assert_eq!(answer, refused);
    let small = Lent(RefCell::new(vec![0; 100]));
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, read(0, 1), &mut data),
        refused
    );
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, write(0, 1, &[]), &mut data),
        refused
    );
    disk.1 = true;
    let failed = Answer::Failed(block::Failure::Failed);
    assert_eq!(
        crate::block::answer(&mut disk, none, false, read(0, 1), &mut data),
        failed
    );
    assert_eq!(
        crate::block::answer(&mut disk, none, false, flush, &mut data),
        failed
    );
}

/// The files of a new volume in `memory`.
pub(crate) fn new_files(memory: &mut RamDisk) -> Files<&mut RamDisk> {
    let len = memory.len;
    files_on(memory, len)
}

fn keys() -> Keys {
    let key = || Secret::new([7; KEY]);
    Keys {
        data: Xts::new(&[7; 64]),
        tag: key(),
        superblock: key(),
        digest: key(),
        log: key(),
    }
}

/// The files of a volume that [`new_files`] made.
pub(crate) fn mounted<D: Device>(device: D, len: u64) -> Files<D> {
    Files::mount(Volume::mount(device, keys(), identity(len)).unwrap()).unwrap()
}

const fn identity(len: u64) -> Identity {
    Identity {
        suite: 1,
        volume: [1; 32],
        available: len,
    }
}

pub(crate) fn files_on<D: Device>(device: D, len: u64) -> Files<D> {
    let new = New {
        name_key: [3; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    Files::mount(Volume::create(device, keys(), identity(len), &new).unwrap()).unwrap()
}

#[test]
fn sockets_answer_on_the_stack_and_encode_every_outcome() {
    let mut stack = Stack::new([2, 0, 0, 0, 0, 1], 1);
    stack.grant(1, Limit::new(2, 2));
    let mut out = [0; FRAME];
    let mut data = [0; socket::MAX_DATA];
    let mut frame = 0;
    let mut ask = |request: socket::Request<'_>| {
        let answer = handle((&mut stack, 1), &request, &mut data, (&mut out, &mut frame));
        std::format!("{answer:?}")
    };
    assert_eq!(
        ask(socket::Request::Bind(
            socket::BindRequest::default().with_port(53)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Listen(
            socket::ListenRequest::default().with_port(80)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Accept(
            socket::AcceptRequest::default().with_port(80)
        )),
        "Ok(Accepted(None))"
    );
    let read = socket::Request::Read(socket::ReadRequest::default().with_id(9).with_patience(5));
    assert_eq!(ask(read), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Writable(
            socket::WritableRequest::default()
                .with_id(9)
                .with_patience(0)
        )),
        "Err(Closed)"
    );
    let write = socket::Request::Write(
        socket::WriteRequest::default()
            .with_id(9)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(write), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Close(
            socket::CloseRequest::default().with_id(9)
        )),
        "Ok(Done)"
    );
    let receive = socket::Request::ReceiveFrom(socket::ReceiveFromRequest::default().with_port(53));
    assert_eq!(ask(receive), "Ok(Datagram(None))");
    let send = socket::Request::SendTo(
        socket::SendToRequest::default()
            .with_port(53)
            .with_address(0x0100_007f)
            .with_remote(53)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(send), "Err(Refused)");
    let connect = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(0x0100_007f)
            .with_port(80)
            .with_patience(7),
    );
    assert_eq!(ask(connect), "Err(Unreachable)");
    assert_eq!(patience(&connect), 7);
    let arrived = socket::Request::Arrived(socket::ArrivedRequest::default().with_patience(9));
    assert_eq!(ask(arrived), "Ok(Arrived(false))");
    assert_eq!(patience(&arrived), 9);
    assert_eq!(patience(&read), 5);
    assert_eq!(
        ask(socket::Request::Network(socket::NetworkRequest::default())),
        "Err(Refused)"
    );
}

#[test]
fn every_socket_outcome_encodes() {
    let header = Header {
        kind: adkos_wire::Kind::Request,
        protocol: socket::PROTOCOL,
        method: 0,
        transaction: 1,
    };
    let address = [127, 0, 0, 1];
    let outcomes = [
        Ok(Outcome::Done),
        Ok(Outcome::Id(3)),
        Ok(Outcome::Accepted(Some((3, address, 80)))),
        Ok(Outcome::Data(b"data")),
        Ok(Outcome::Written(4)),
        Ok(Outcome::Room(9)),
        Ok(Outcome::Datagram(Some((address, 53, b"d")))),
        Ok(Outcome::Address(address)),
        Ok(Outcome::Arrived(true)),
        Err(socket::Failure::Closed.value()),
    ];
    let mut bytes = [0; adkos_wire::MAX_MESSAGE];
    for outcome in outcomes {
        let len = encode(&header, outcome, (socket::SINCE, &mut bytes)).unwrap();
        let (replied, body) = Header::decode(&bytes[..len]).unwrap();
        assert_eq!(replied.transaction, 1);
        let kind = outcome.map_or(Kind::Error, |_| Kind::Response);
        assert_eq!(replied.kind, kind);
        if let Err(code) = outcome {
            assert_eq!(decode::<u32>(body, &[], socket::SINCE), Ok(code));
        }
    }
    assert!(ready(&Ok(Outcome::Done)));
    assert!(!ready(&Ok(Outcome::Data(&[]))));
    assert!(ready(&Ok(Outcome::Arrived(true))) && !ready(&Ok(Outcome::Arrived(false))));
    assert!(!ready(&Err(socket::Failure::TimedOut)));
}

#[test]
fn a_window_reaches_only_its_own_sectors() {
    use crate::block::Window;
    let mut window = Window {
        disk: Memory(vec![0; 16 * block::SECTOR], false),
        first: 10,
        sectors: 4,
    };
    let mut data = [3; 2 * block::SECTOR];
    assert_eq!(window.sectors(), 4);
    assert_eq!(window.transfer(true, 2, &mut data), Ok(()));
    let mut expected = vec![0; 16 * block::SECTOR];
    expected[12 * block::SECTOR..14 * block::SECTOR].fill(3);
    assert_eq!(window.disk.0, expected);
    assert_eq!(window.transfer(false, 3, &mut data), Err(Error::BadAddress));
    assert_eq!(
        window.transfer(false, u64::MAX, &mut data),
        Err(Error::BadAddress)
    );
    window.first = u64::MAX;
    assert_eq!(window.transfer(false, 0, &mut data), Err(Error::BadAddress));
}

#[test]
fn a_log_names_what_a_disk_tells_of_its_cache() {
    use crate::block::{Disk, cache_name};
    let names = [Some(true), Some(false), None].map(cache_name);
    assert_eq!(names, ["volatile", "none", "unknown"]);
    assert_eq!(Memory(Vec::new(), false).cached(), None);
}

#[test]
fn a_disk_that_refuses_to_empty_its_cache_is_told_from_one_that_fails() {
    use crate::block::flush_name;
    assert_eq!(flush_name(Ok(())), "accepted");
    assert_eq!(flush_name(Err(Error::AccessDenied)), "refused");
    assert_eq!(flush_name(Err(Error::TimedOut)), "failed");
}

#[test]
fn identity_is_trimmed_printable_ascii() {
    use crate::block::Identity;
    use block::Bus;
    let identity = Identity::new(Bus::Nvme, b"  QEMU NVMe Ctrl \0\0", b"ad\xffkos    ");
    assert_eq!(identity.model(), b"QEMU NVMe Ctrl");
    assert_eq!(identity.serial(), b"ad?kos");
    let long = Identity::new(Bus::Nvme, &[b'm'; 50], &[b's'; 30]);
    assert_eq!(long.model().len(), block::MODEL);
    assert_eq!(long.serial().len(), block::SERIAL);
    assert_eq!(Identity::new(Bus::Nvme, b"   ", b"\0\0").serial(), b"");
    let escape = Identity::new(Bus::Nvme, b"x\x1b[2J\ny", b"\x07\x9b1234");
    assert_eq!(escape.model(), b"x?[2J?y");
    assert_eq!(escape.serial(), b"??1234");
    let mut padded = [b' '; 50];
    padded[..39].fill(b'm');
    padded[45] = b'x';
    assert_eq!(Identity::new(Bus::Nvme, &padded, b"").model(), &[b'm'; 39]);
}

#[test]
fn only_the_end_of_a_serial_number_is_shown() {
    use crate::block::Identity;
    use block::Bus;
    assert_eq!(
        Identity::new(Bus::Nvme, b"", b"S4EWNX0R123456").serial_end(),
        b"3456"
    );
    assert_eq!(
        Identity::new(Bus::Nvme, b"", b"adkos").serial_end(),
        b"dkos"
    );
    assert_eq!(Identity::new(Bus::Nvme, b"", b"1234").serial_end(), b"");
    assert_eq!(Identity::new(Bus::Nvme, b"", b"").serial_end(), b"");
    let shown = alloc::format!("{:?}", Identity::new(Bus::Nvme, b"Disk", b"S4EWNX0R123456"));
    assert!(
        shown.contains("3456") && !shown.contains("S4EWNX0R"),
        "{shown}"
    );
}

#[test]
fn identity_stays_off_the_lane() {
    let mut disk = Memory(vec![0; block::SECTOR], false);
    let none: Option<&Lent> = None;
    let mut data = [0; MAX_BYTES];
    let request = block::Request::Identity(block::IdentityRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, false, request, &mut data),
        Answer::Failed(block::Failure::Failed)
    );
    assert_eq!(
        crate::block::answer(&mut disk, none, true, request, &mut data),
        Answer::Failed(block::Failure::Refused)
    );
}

#[test]
fn a_telling_end_shows_enough_to_tell_disks_apart() {
    use crate::block::Identity;
    use block::Bus;
    let disk = |serial: &[u8]| Identity::new(Bus::Nvme, b"", serial);
    let [one, two, three] = [
        disk(b"S4EWNX0R123456"),
        disk(b"S4EWNX0R923456"),
        disk(b"X0001"),
    ];
    assert_eq!(one.telling_end([&three]), b"3456");
    assert_eq!(one.telling_end([&two, &three]), b"123456");
    assert_eq!(one.telling_end([]), b"3456");
    let same = disk(b"S4EWNX0R123456");
    assert_eq!(one.telling_end([&same]), b"");
    assert_eq!(disk(b"").telling_end([&one]), b"");
    assert_eq!(disk(b"0R123456").telling_end([&one]), b"");
}
