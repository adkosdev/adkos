//! A run of sealed requests built by the IDL's generated code and by hand,
//! answered by the code `files` runs over an `adkfs` volume in memory. Every
//! answer must encode, the files without a key must stay as they were, a block
//! must read back as it was written, and the volume must mount again.
#![no_main]

use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Identity, New, Volume};
use adkos_fs::v7::{BLOCK, Block};
use adkos_protocols::sealed::{
    self, AnchorRequest, CreateRequest, File, FindRequest, KEY, ListRequest, MAX_BLOCKS,
    MakeRequest, ReadRequest, ReadResponse, RemoveRequest, RenameRequest, Request, SINCE,
    WriteRequest,
};
use adkos_serve::file::LentMemory;
use adkos_serve::sealed::{SealedMemory, answer};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Bytes, Handle, Header, Kind as Sort, MAX_MESSAGE, Text, decode};
use libfuzzer_sys::fuzz_target;

const BLOCKS: u64 = 1024;
const IDENTITY: Identity = Identity {
    suite: 1,
    volume: [1; 32],
    available: BLOCKS,
};
const HOME: &str = "/users/ana/home";
/// The handle of the memory lent; behind any other there is none.
const LENT: u64 = 1;
const PLAIN: &[u8] = b"what the shell keeps";

fn keys() -> Keys {
    let key = |byte| Secret::new([byte; 32]);
    Keys {
        data: Xts::new(&[1; 64]),
        tag: key(2),
        superblock: key(3),
        digest: key(4),
        log: key(5),
    }
}

struct Lent(Vec<u8>);

impl LentMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let target = at
            .checked_add(bytes.len())
            .and_then(|end| self.0.get_mut(at..end));
        into == LENT && target.map(|target| target.copy_from_slice(bytes)).is_some()
    }
}

impl SealedMemory for Lent {
    fn read(&mut self, from: u64, blocks: &mut [Block]) -> bool {
        let source = self.0.get(..blocks.len() * BLOCK);
        let copied = source.map(|source| blocks.as_flattened_mut().copy_from_slice(source));
        from == LENT && copied.is_some()
    }
}

/// Asks `request`; the body of the answer, unless it was refused.
fn ask<'a>(
    files: &mut Files<&mut Memory>,
    lent: &mut Lent,
    request: &Request<'_>,
    bytes: &'a mut [u8; MAX_MESSAGE],
) -> Option<&'a [u8]> {
    let header = Header {
        kind: Sort::Request,
        protocol: sealed::PROTOCOL,
        method: request.method(),
        transaction: 1,
    };
    let len = answer(files, lent, (&header, request), bytes).expect("every answer fits");
    let (header, body) = Header::decode(&bytes[..len]).expect("the answer has a header");
    (header.kind == Sort::Response).then_some(body)
}

/// One of the few files that the run knows, or any number.
fn pick(source: &mut Source<'_>, known: &[File]) -> File {
    match known.get(source.below(known.len() + 1)) {
        Some(file) => *file,
        None => File::arbitrary(source, SINCE),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut memory = Memory::new(BLOCKS);
    let new = New {
        name_key: [6; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    let volume = Volume::create(&mut memory, keys(), IDENTITY, &new).expect("a volume is made");
    let mut files = Files::mount(volume).expect("a new volume mounts");
    for path in ["/users", "/users/ana"] {
        files.create(path, Kind::Directory, 0).expect("it is made");
    }
    let plain = files.create_with("/plain", PLAIN, 0).expect("it is made");
    let mut lent = Lent(vec![0; 4 * BLOCK]);
    let mut key = [0; KEY];
    (key[0], key[1]) = (2, 1);
    let next = |files: &mut Files<&mut Memory>| {
        let next = files.next_owner().expect("there is room");
        File::default()
            .with_inode(next.inode)
            .with_generation(next.generation)
    };
    let home = next(&mut files);
    let make = MakeRequest::default()
        .with_path(Text(HOME))
        .with_file(home)
        .with_key(Bytes(&key));
    let mut bytes = [0; MAX_MESSAGE];
    ask(&mut files, &mut lent, &Request::Make(make), &mut bytes).expect("a home is made");
    let mut known = vec![home];
    for path in ["/", "/users", "/users/ana", "/plain"] {
        let (owner, _) = files.lookup(path).expect("it is there");
        let file = File::default().with_inode(owner.inode);
        known.push(file.with_generation(owner.generation));
    }
    while !source.is_empty() {
        let names = [[source.below(4) as u8; 64], [source.below(4) as u8; 64]];
        let file = pick(&mut source, &known);
        let request = match source.below(9) {
            0 => {
                let made = next(&mut files);
                known.push(made);
                let kind = sealed::Kind::arbitrary(&mut source, SINCE);
                Request::Create(
                    CreateRequest::default()
                        .with_directory(file)
                        .with_name(Bytes(&names[0]))
                        .with_kind(kind)
                        .with_file(made)
                        .with_key(Bytes(&key)),
                )
            }
            1 => Request::Rename(
                RenameRequest::default()
                    .with_directory(file)
                    .with_name(Bytes(&names[0]))
                    .with_to(pick(&mut source, &known))
                    .with_new(Bytes(&names[1])),
            ),
            2 => {
                let fill = source.below(256) as u8;
                lent.0.fill(fill);
                let (first, blocks) = (source.below(9) as u64, source.below(6) as u32);
                let size = source.below(12 * BLOCK) as u64;
                let write = WriteRequest::default()
                    .with_file(file)
                    .with_first(first)
                    .with_blocks(blocks)
                    .with_from(Some(Handle::new(LENT)))
                    .with_size(size);
                let write = Request::Write(write);
                if ask(&mut files, &mut lent, &write, &mut bytes).is_some() && blocks > 0 {
                    lent.0.fill(!fill);
                    let read = ReadRequest::default()
                        .with_file(file)
                        .with_first(first)
                        .with_most(blocks)
                        .with_into(Handle::new(LENT));
                    let body = ask(&mut files, &mut lent, &Request::Read(read), &mut bytes);
                    let body = body.expect("what was written reads");
                    let read: ReadResponse = decode(body, &[], SINCE).expect("it decodes");
                    assert_eq!((read.blocks, read.there), (blocks, (1 << blocks) - 1));
                    let len = blocks as usize * BLOCK;
                    assert!(lent.0[..len].iter().all(|byte| *byte == fill));
                }
                continue;
            }
            3 => {
                let read = ReadRequest::default()
                    .with_file(file)
                    .with_first(source.u64())
                    .with_most(source.u64() as u32)
                    .with_into(Handle::new(source.below(3) as u64));
                Request::Read(read)
            }
            4 => Request::Find(
                FindRequest::default()
                    .with_directory(file)
                    .with_name(Bytes(&names[0])),
            ),
            5 => Request::List(
                ListRequest::default()
                    .with_directory(file)
                    .with_start(source.below(6) as u32),
            ),
            6 => Request::Remove(
                RemoveRequest::default()
                    .with_directory(file)
                    .with_name(Bytes(&names[0])),
            ),
            7 => Request::Anchor(AnchorRequest::default().with_epoch(source.below(4) as u64)),
            _ => Request::arbitrary(&mut source, SINCE),
        };
        let body = ask(&mut files, &mut lent, &request, &mut bytes);
        if let (Request::Read(_), Some(body)) = (request, body) {
            let read: ReadResponse = decode(body, &[], SINCE).expect("it decodes");
            assert!(read.blocks as usize <= MAX_BLOCKS);
        }
    }
    drop(files);
    let volume = Volume::mount(&mut memory, keys(), IDENTITY).expect("the volume mounts again");
    let mut files = Files::mount(volume).expect("its files too");
    let mut content = [0; 64];
    assert_eq!(files.read(plain, 0, &mut content), Ok(PLAIN.len()));
    assert_eq!(&content[..PLAIN.len()], PLAIN);
    let names = files.list(ROOT, 0, 9).expect("the root lists");
    assert_eq!(names.len(), 2);
});
