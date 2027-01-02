//! A machine in memory: its disk behind the files service, its TPM and its
//! kernel, which last from one boot to the next.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::ToString;
use alloc::vec;
use core::cell::{Cell, RefCell};

use adkos_secure_boot::SecureBootKey;
use adkos_secure_boot::measured::StagedKeys;
use adkos_tpm::revocation::{Bit, HANDLES, Index};
use adkos_tpm::{Format, Hash, MODULUS, Profile, ReleasePolicy, Requirement};
use adkos_vault::account::Store;
use adkos_vault::account::manage::Homes;
use adkos_vault::home::memory::Shelf;
use adkos_wire::{Handle, Kind};

use super::*;
use crate::Error;
use crate::chip::{Sealable, WriterKey};
use crate::own_key::{Measured, OTHER_KEYS};
use crate::refusal::NOT_HELD;
use crate::tests::machine::{Kernel, next};

pub(super) const PARTITION: u64 = 1 << 30;
pub(super) const CHEAP: Cost = Cost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
/// Handles the files service gives are numbered from here on.
const FIRST_HANDLE: u64 = 100;

#[derive(Default)]
pub(super) struct World {
    pub(super) disk: Disk,
    pub(super) chip: Chips,
    pub(super) kernel: Kernel,
}

/// A header with the copy it goes in first, and the counter's value.
type Answered = (Option<(u8, Vec<u8>)>, u64);

/// What the files service does with the key of a disk to seal again.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum WithTheKey {
    /// It asks for the reseal.
    #[default]
    Asks,
    /// It asks, and closes its channel before the answer.
    Leaves,
    /// It asks to move the boot counter on instead.
    Advances,
}

/// The files service and what it keeps on the disk.
#[derive(Default)]
pub(super) struct Disk {
    entries: RefCell<BTreeMap<String, Vec<u8>>>,
    /// Both copies of the header; none before the disk is set up.
    pub(super) copies: RefCell<Option<[Vec<u8>; 2]>>,
    /// The boot counter the volume recorded last.
    pub(super) epoch: Cell<u64>,
    /// The boot counter's value that `users` is to answer.
    expects: Cell<u64>,
    /// Whether it says that something was written since.
    pub(super) written: Cell<bool>,
    /// The epoch cannot be recorded.
    pub(super) unrecorded: Cell<bool>,
    /// The epoch is recorded, and the answer that says so is lost.
    pub(super) unheard: Cell<bool>,
    /// The writes of files it still takes, when it refuses those after.
    pub(super) writes_left: Cell<Option<u32>>,
    key: RefCell<Vec<u8>>,
    /// It cannot store a header it is given.
    pub(super) worn: Cell<bool>,
    /// The header it is given next seals it again.
    resealing: Cell<bool>,
    /// It asks for the counter to move on without the header that seals it again.
    pub(super) moves_on: Cell<bool>,
    /// Its volume cannot record the boot counter.
    pub(super) unwritable: Cell<bool>,
    /// It says that it stored a header it did not.
    pub(super) forgets: Cell<bool>,
    /// The headers it stored after the setup's.
    pub(super) stored: Cell<u32>,
    /// The power goes once it stored the first copy of a header.
    pub(super) cut: Cell<bool>,
    /// It closed its channel, so nothing answers it.
    pub(super) gone: Cell<bool>,
    pub(super) with_the_key: Cell<WithTheKey>,
    /// The request it crashes at, once: when it is answered, or instead of asking
    /// to move the boot counter on.
    pub(super) crashes_at: Cell<Option<u32>>,
    /// There is no memory to lend.
    pub(super) full: Cell<bool>,
    /// It asks again to adopt the counter's value once it may.
    pub(super) insists: Cell<bool>,
    /// The boot this disk serves a volume in.
    pub(super) serving: Cell<bool>,
    /// What it sent and `users` has not read.
    pub(super) sent: RefCell<VecDeque<(Vec<u8>, Option<u64>)>>,
    /// The request it waits for an answer to.
    asked: Cell<Option<u32>>,
    pub(super) refused: Cell<u32>,
    /// The lowest header generation its volume takes.
    pub(super) lowest: Cell<u64>,
    /// The header and the counter's value it was answered, while it asks to
    /// adopt that value.
    held: RefCell<Option<Answered>>,
    items: Shelf,
    memories: RefCell<BTreeMap<u64, Vec<Vec<u8>>>>,
    handles: Cell<u64>,
}

impl Disk {
    /// Sends `request`, as the files service does when it finds the disk so;
    /// one to move the counter on comes with a memory nobody asked for.
    pub(super) fn ask(&self, request: &volume::Request) {
        let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
        let (len, count) = request
            .encode(1, volume::SINCE, &mut bytes, &mut handles)
            .unwrap();
        let handle = match request {
            volume::Request::Advance(_) => self.lend([&[], &[]]),
            _ => (count == 1).then_some(handles[0]),
        };
        self.sent
            .borrow_mut()
            .push_back((bytes[..len].to_vec(), handle));
        self.asked.set(Some(request.method()));
    }

    /// Starts again, asking for a new volume or for the one it holds.
    pub(super) fn boot(&self) {
        self.sent.borrow_mut().clear();
        self.serving.set(false);
        self.refused.set(0);
        let copies = self.copies.borrow().clone();
        let request = match &copies {
            None => volume::Request::New(volume::NewRequest::default().with_partition(PARTITION)),
            Some([first, second]) => {
                let len = |copy: &Vec<u8>| u32::try_from(copy.len()).unwrap();
                let memory = self.lend([first, second]).unwrap();
                let request = volume::OpenRequest::default()
                    .with_partition(PARTITION)
                    .with_first(len(first))
                    .with_second(len(second))
                    .with_copies(Handle::new(memory));
                volume::Request::Open(request)
            }
        };
        self.ask(&request);
    }

    /// Starts again if it is to crash at the request `method`, and says so.
    fn crashes(&self, method: u32) -> bool {
        let crashes = self.crashes_at.get() == Some(method);
        if crashes {
            self.crashes_at.set(None);
            self.boot();
        }
        crashes
    }

    /// Takes the memory `header` names, which `users` gave it.
    fn given<const N: usize>(&self, memory: u64, lens: [u32; N]) -> [Vec<u8>; N] {
        let given = self.memories.borrow_mut().remove(&memory).unwrap();
        let whole = given.concat();
        let mut rest = &whole[..];
        lens.map(|len| {
            let (part, left) = rest.split_at(usize::try_from(len).unwrap());
            rest = left;
            part.to_vec()
        })
    }

    fn set_up(&self, answer: &volume::NewResponse<'_>) {
        let lens = [answer.first, answer.finished];
        let [first, finished] = self.given(answer.headers.raw(), lens);
        let key: Key = answer.key.0.try_into().unwrap();
        let unfinished = read([&first, &first], PARTITION).unwrap();
        assert!(unfinished.prove(&key).is_some() && unfinished.prove_ready(&key).is_none());
        *self.copies.borrow_mut() = Some([finished.clone(), finished]);
        *self.key.borrow_mut() = answer.key.0.to_vec();
        self.epoch.set(answer.epoch);
        self.serving.set(true);
    }

    fn open(&self, answer: &volume::OpenResponse<'_>) {
        self.resealing.set(false);
        assert_eq!(answer.key.0, &self.key.borrow()[..]);
        if self.header().generation() < self.lowest.get() {
            if let Some(header) = answer.header {
                Client::release(&self, header.raw());
            }
            return;
        }
        let header = answer.header.map(|header| {
            let [stored] = self.given(header.raw(), [answer.length]);
            (answer.place, stored)
        });
        if answer.reseal {
            assert!(header.is_none() && answer.epoch == 0);
            let does = self.with_the_key.get();
            self.gone.set(does == WithTheKey::Leaves);
            self.ask(&if does == WithTheKey::Advances {
                volume::Request::Advance(volume::AdvanceRequest::default())
            } else {
                volume::Request::Reseal(volume::ResealRequest::default())
            });
        } else {
            self.settle(header, answer.epoch, answer.adopt);
        }
    }

    /// Goes on with the `header` to store and the counter's value `epoch`, or
    /// asks whether it may adopt that value.
    fn settle(&self, header: Option<(u8, Vec<u8>)>, epoch: u64, adopt: bool) {
        let next = epoch.checked_add(1).unwrap();
        let recorded = self.epoch.get();
        if epoch == 0 || adopt || [epoch, next].contains(&recorded) {
            self.go_on(header, epoch, adopt);
        } else {
            *self.held.borrow_mut() = Some((header, epoch));
            let adopt = volume::AdoptRequest::default();
            self.ask(&volume::Request::Adopt(adopt));
        }
    }

    /// Stores `header` and records the epoch after the counter's value `epoch`,
    /// which the volume first `adopts` if it was out of step.
    fn go_on(&self, header: Option<(u8, Vec<u8>)>, epoch: u64, adopts: bool) {
        let mut kept = false;
        if let Some((place, stored)) = header {
            kept = self.worn.get() || (adopts && self.unwritable.get());
            if !kept {
                self.store(usize::from(place), stored);
            }
        }
        if adopts && !self.unwritable.get() {
            self.epoch.set(epoch);
        }
        if self.unwritable.get() || (kept && self.resealing.get() && !self.moves_on.get()) {
            let read = volume::OnlyReadRequest::default().with_kept(kept);
            self.ask(&volume::Request::OnlyRead(read));
            return;
        }
        let next = if epoch == 0 {
            0
        } else {
            epoch.checked_add(1).unwrap()
        };
        if next != 0 {
            self.epoch.set(next);
        }
        self.expects.set(next);
        self.lowest.set(self.header().generation());
        if self.crashes(volume::ADVANCE) {
            return;
        }
        let advance = volume::AdvanceRequest::default().with_kept(kept);
        self.ask(&volume::Request::Advance(advance));
    }

    /// Stores `header` in the copy at `place`, and in the other unless the
    /// power goes.
    fn store(&self, place: usize, header: Vec<u8>) {
        let mut copies = self.copies.borrow_mut();
        let copies = copies.as_mut().unwrap();
        copies[place].clone_from(&header);
        self.stored.set(self.stored.get().checked_add(1).unwrap());
        if !self.cut.get() {
            copies[usize::from(place == 0)] = header;
        }
    }

    pub(super) fn key(&self) -> Key {
        self.key.borrow()[..].try_into().unwrap()
    }

    /// The auth value of the Secure Boot key, from the volume key.
    pub(super) fn signing_auth(&self) -> Vec<u8> {
        let auth = self.header().secure_boot_auth(&self.key());
        auth.expose().to_vec()
    }

    /// Whether the volume keeps the certificate that the signing key `number`
    /// made of itself.
    pub(super) fn certifies(&self, number: u8) -> bool {
        let entries = self.entries.borrow();
        let own = SecureBootKey::new(modulus(number));
        let kept = own.certificate_signature(&entries["/users/.secure-boot-certificate"]);
        kept == Some([own.certificate_digest()[0]; MODULUS])
    }

    /// Whether each copy of the header is whole.
    pub(super) fn whole(&self) -> [bool; 2] {
        let copies = self.copies.borrow();
        let copies = copies.as_ref().unwrap().each_ref();
        copies.map(|copy| read([copy, copy], PARTITION).is_ok())
    }

    pub(super) fn header(&self) -> Header {
        let copies = self.copies.borrow();
        let [first, second] = copies.as_ref().unwrap();
        let key = self.key();
        let copies = read([first, second], PARTITION).unwrap();
        copies.prove_ready(&key).unwrap().header().clone()
    }

    /// Puts `header`, with a MAC under `key`, in place of the older copy, and
    /// answers its length.
    pub(super) fn put(&self, header: &Header, key: &Key) -> usize {
        let mut held = self.copies.borrow_mut();
        let held = held.as_mut().unwrap();
        let (to, bytes) = {
            let copies = read([&held[0], &held[1]], PARTITION).unwrap();
            let proved = copies.prove_ready(&self.key()).unwrap();
            proved.replace(header, key).unwrap()
        };
        let len = bytes.len();
        held[to] = bytes;
        len
    }

    /// Whether `users` closed or gave away all the memory it was lent.
    pub(super) fn holds_no_memory(&self) -> bool {
        self.memories.borrow().is_empty()
    }
}

impl Store for &Disk {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let entries = self.entries.borrow();
        entries.get(path).cloned().ok_or("not found")
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        assert!(self.serving.get(), "written before the disk opened");
        if let Some(left) = self.writes_left.get() {
            self.writes_left
                .set(Some(left.checked_sub(1).ok_or("storage device")?));
        }
        self.written.set(true);
        self.entries
            .borrow_mut()
            .insert(path.to_string(), data.to_vec());
        Ok(())
    }
}

impl Homes for &Disk {
    fn directory(&self, _: &str) -> Result<(), Failure> {
        self.serving.get().then_some(()).ok_or(NO_STORAGE)
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        self.entries.borrow_mut().remove(path);
        Ok(())
    }

    fn empty(&self, path: &str) -> Result<(), Failure> {
        self.items.empty(path);
        Ok(())
    }
}

impl Files for &Disk {
    type Items = Shelf;

    fn items(&self) -> &Shelf {
        &self.items
    }

    fn homes(&self) -> Result<Vec<String>, Failure> {
        assert!(self.serving.get(), "listed before the disk opened");
        let entries = self.entries.borrow();
        let keys = entries.keys().filter_map(|path| path.strip_suffix("/key"));
        let names = keys.filter_map(|path| path.strip_prefix("/users/"));
        Ok(names.map(String::from).collect())
    }
}

impl Client for &Disk {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        if self.gone.get() {
            return Err(Error::PeerClosed);
        }
        let (header, body) = wire::Header::decode(message).unwrap();
        let asked = self.asked.take().expect("an answer to no request");
        assert_eq!(header.method, asked);
        if header.kind == Kind::Error {
            self.refused.set(self.refused.get().checked_add(1).unwrap());
            return Ok(());
        }
        if self.crashes(asked) {
            if let Some(handle) = handle {
                Client::release(self, handle);
            }
            return Ok(());
        }
        let handles = handle.as_slice();
        match asked {
            volume::NEW => self.set_up(&wire::decode(body, handles, volume::SINCE).unwrap()),
            volume::OPEN => self.open(&wire::decode(body, handles, volume::SINCE).unwrap()),
            volume::RESEAL => {
                self.resealing.set(true);
                let answer: volume::ResealResponse =
                    wire::decode(body, handles, volume::SINCE).unwrap();
                let [stored] = self.given(answer.header.raw(), [answer.length]);
                self.settle(Some((answer.place, stored)), answer.epoch, answer.adopt);
            }
            volume::ADOPT => {
                if self.insists.get() {
                    self.ask(&volume::Request::Adopt(volume::AdoptRequest::default()));
                } else {
                    let (header, epoch) = self.held.take().unwrap();
                    self.go_on(header, epoch, true);
                }
            }
            volume::ONLY_READ => self.serving.set(true),
            _ => {
                let answer: volume::AdvanceResponse =
                    wire::decode(body, handles, volume::SINCE).unwrap();
                self.serving.set(answer.epoch == self.expects.get());
            }
        }
        Ok(())
    }

    fn release(&self, handle: u64) {
        assert!(self.memories.borrow_mut().remove(&handle).is_some());
    }
}

impl Storage for &Disk {
    fn wait<'b>(
        &self,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(wire::Header, &'b [u8], Option<u64>), Failure> {
        let (message, handle) = self.sent.borrow_mut().pop_front().ok_or(NO_STORAGE)?;
        let held = &mut buffer[..message.len()];
        held.copy_from_slice(&message);
        let (header, body) = wire::Header::decode(held).unwrap();
        Ok((header, body, handle))
    }

    fn serving(&self) -> Result<(), Failure> {
        self.serving.get().then_some(()).ok_or(NO_STORAGE)
    }

    fn is_written(&self) -> Result<bool, Failure> {
        self.serving()?;
        Ok(self.written.get())
    }

    fn record_epoch(&self, epoch: u64) -> Result<(), Failure> {
        if self.unrecorded.get() {
            return Err("storage device");
        }
        assert!(epoch >= self.epoch.get(), "the epoch never goes back");
        if self.epoch.replace(epoch) != epoch {
            self.written.set(false);
        }
        if self.unheard.take() {
            return Err(NO_STORAGE);
        }
        Ok(())
    }

    fn headers(&self) -> Result<([Vec<u8>; 2], u64), Failure> {
        self.serving()?;
        Ok((self.copies.borrow().clone().unwrap(), PARTITION))
    }

    fn replace_header(&self, place: u8, header: &[u8]) -> Result<(), Failure> {
        if self.worn.get() {
            return Err("storage device");
        }
        if self.forgets.get() {
            return Ok(());
        }
        let next = {
            let copies = self.copies.borrow();
            let [first, second] = copies.as_ref().unwrap();
            let copies = read([first, second], PARTITION).unwrap();
            let proved = copies.prove(&self.key()).unwrap();
            proved.replace(proved.header(), &self.key()).unwrap().0
        };
        assert_eq!(usize::from(place), next, "the newest copy goes last");
        self.store(usize::from(place), header.to_vec());
        self.written.set(true);
        if self.cut.get() {
            return Err(NO_STORAGE);
        }
        self.lowest.set(self.header().generation());
        Ok(())
    }

    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64> {
        if self.full.get() {
            return None;
        }
        let handle = next(&self.handles).checked_add(FIRST_HANDLE)?;
        let held = headers.map(Vec::from).to_vec();
        self.memories.borrow_mut().insert(handle, held);
        Some(handle)
    }

    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        Some(self.given(memory, lens))
    }
}

/// A sealed object: its secret and auth value, and what it opens to.
pub(super) struct Object {
    secret: [u8; SECRET],
    auth: Vec<u8>,
    hash: Hash,
    measured: [Vec<u8>; 3],
    writer: Vec<u8>,
    values: Vec<(u64, u64)>,
    revocation: IndexKept,
    bit: u8,
}

/// A revocation index: its writer and its reference.
type IndexKept = (Vec<u8>, [u8; 32]);

fn kept(index: &Index<'_>) -> IndexKept {
    (index.writer.to_vec(), *index.reference)
}

/// The TPM of the machine, from boot to boot.
pub(super) type Chips = RefCell<ChipState>;

/// What a TPM holds and what this boot measured into it.
pub(super) struct ChipState {
    /// The byte that tells this TPM's primary from another's.
    pub(super) primary: u8,
    /// PCR 4 and PCR 7, each a byte repeated.
    pub(super) boot: [u8; 2],
    pub(super) mode: Result<Mode, Failure>,
    /// What a device on its bus answers before a seal for PCRs 4, 7 and 12,
    /// each a byte repeated.
    pub(super) forged: Option<[u8; 3]>,
    /// The firmware measures into its SHA-384 bank too.
    pub(super) both_banks: bool,
    pub(super) capped: bool,
    pub(super) objects: Vec<Object>,
    /// The auth value of each signing key, from number 1 on.
    pub(super) keys: Vec<Vec<u8>>,
    /// The number of the key Secure Boot runs under.
    pub(super) enrolled: Option<u8>,
    /// The release index: its writer and values.
    pub(super) index: Option<(Vec<u8>, (u64, u64))>,
    /// The revocation indexes, by handle.
    pub(super) revocations: BTreeMap<u32, IndexKept>,
    /// The boot counter, once defined; 0 until it is first moved on.
    pub(super) counter: Option<u64>,
    /// The highest value a counter of this TPM had, which a new one exceeds.
    highest: u64,
    pub(super) lockout: Option<[u8; SECRET]>,
    /// The calls that fail, by name, and what they answer.
    pub(super) broken: Vec<(&'static str, Failure)>,
}

impl Default for ChipState {
    fn default() -> Self {
        Self {
            primary: 1,
            boot: [4, 7],
            mode: Ok(Mode::Strict),
            forged: None,
            both_banks: false,
            capped: false,
            objects: Vec::new(),
            keys: Vec::new(),
            enrolled: None,
            index: None,
            revocations: BTreeMap::new(),
            counter: None,
            highest: 40,
            lockout: None,
            broken: Vec::new(),
        }
    }
}

/// PCR 12 on every boot, a byte repeated.
pub(super) const ROOT_KEY: u8 = 12;
const PROFILE: Profile = Profile {
    hash: Hash::Sha256,
    aes: 256,
};

impl ChipState {
    fn works(&self, call: &str) -> Result<(), Failure> {
        let broken = self.broken.iter().find(|(name, _)| *name == call);
        broken.map_or(Ok(()), |(_, failure)| Err(failure))
    }

    /// PCRs 4, 7 and 12.
    fn measured(&self, hash: Hash) -> [Vec<u8>; 3] {
        let [loader, secure] = self.boot;
        [loader, secure, ROOT_KEY].map(|byte| vec![byte; hash.size()])
    }

    /// The name of the primary, as a blob pins it.
    fn name(&self) -> Vec<u8> {
        [&Hash::Sha256.id().to_be_bytes()[..], &[self.primary; 32]].concat()
    }

    /// A blob of object `number`, with `attributes` in its public area.
    fn blob(&self, public: &[u8], number: u8, format: Format<'_>) -> Vec<u8> {
        let len = u16::try_from(public.len()).unwrap().to_be_bytes();
        let object = [&[0, 1, number][..], &len, public].concat();
        adkos_tpm::pin(PROFILE, &object, &self.name(), format)
    }

    /// The number of the object in `blob`, when this TPM made it.
    fn loads(&self, blob: &[u8]) -> Result<u8, Failure> {
        let sealed = adkos_tpm::unpin(blob).ok_or("corrupt seal")?;
        if sealed.pinned == self.name() {
            Ok(sealed.object[2])
        } else {
            Err("tpm key changed")
        }
    }

    /// The number of the signing `key`, which `auth` must open: the last one,
    /// which the TPM keeps, when its blob is not at hand.
    fn signer(&self, key: &WriterKey, auth: &[u8]) -> Result<u8, Failure> {
        let writes = |(writer, _): &(Vec<u8>, _)| *writer == key.name;
        let number = match &key.blob {
            Some(blob) => self.loads(blob)?,
            None if self.index.as_ref().is_some_and(writes) => {
                u8::try_from(self.keys.len()).unwrap()
            }
            None => return Err("gone"),
        };
        let held = &self.keys[usize::from(number).checked_sub(1).unwrap()];
        (held == auth).then_some(number).ok_or("wrong auth")
    }

    fn counted(&self, pinned: &Pinned) -> Result<u64, Failure> {
        assert_eq!(pinned.name, self.name(), "another TPM's primary");
        self.counter.ok_or("counter replaced")
    }
}

/// The bit that `sealed` needs clear.
fn clear(sealed: &[u8]) -> Bit {
    match adkos_tpm::unpin(sealed).unwrap().format {
        Format::Key => panic!("a key is no seal"),
        Format::Release(clear) | Format::Either(clear, _) => clear,
    }
}

fn modulus(number: u8) -> [u8; MODULUS] {
    [0xa0 | number; MODULUS]
}

impl Measured for &Chips {
    fn loader_pcr(&mut self, _: Hash) -> Result<Vec<u8>, Failure> {
        Ok(vec![self.borrow().boot[0]; 32])
    }

    fn enrolled_key(&mut self, _: &StagedKeys<'_>) -> Result<[u8; MODULUS], Failure> {
        self.borrow().enrolled.map(modulus).ok_or(OTHER_KEYS)
    }
}

impl Chip for &Chips {
    fn startup(&mut self) -> Result<(), Failure> {
        self.borrow().works("startup")
    }

    fn random(&mut self, bytes: &mut [u8]) -> Result<(), Failure> {
        for byte in bytes {
            *byte ^= 0xa5;
        }
        self.borrow().works("random")
    }

    fn mode(&mut self) -> Result<Mode, Failure> {
        self.borrow().mode
    }

    fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        let [loader, secure] = self.borrow().boot;
        Ok(adkos_tpm::boot_record(hash, &[loader; 32], &[secure; 32]))
    }

    fn ready(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        let chip = self.borrow();
        chip.works("ready")?;
        chip.mode?;
        chip.loads(sealed)?;
        HANDLES
            .contains(&clear(sealed).handle)
            .then_some(())
            .ok_or("locked")
    }

    fn release(&mut self, sealed: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        let chip = self.borrow();
        chip.works("release")?;
        chip.mode?;
        let number = chip.loads(sealed)?;
        let object = &chip.objects[usize::from(number)];
        let opens = chip.index.as_ref().is_some_and(|(writer, values)| {
            *writer == object.writer && object.values.contains(values)
        });
        let clear = clear(sealed);
        let held = chip.revocations.get(&clear.handle) == Some(&object.revocation);
        let holds = opens && held && clear.number == object.bit;
        if chip.capped
            || object.hash != PROFILE.hash
            || object.measured != chip.measured(object.hash)
            || !holds
        {
            return Err("locked");
        }
        if object.auth != auth {
            return Err(WRONG);
        }
        Ok(Secret::new(object.secret))
    }

    fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
        self.borrow().works("cap")?;
        self.borrow_mut().capped = true;
        assert_eq!(self.release(sealed, auth).err(), Some("locked"));
        Ok(())
    }

    fn sealable(&mut self, bank: Option<Hash>, is_capped: bool) -> Result<Sealable, Failure> {
        let chip = self.borrow();
        chip.works("sealable")?;
        assert_eq!(chip.capped, is_capped, "PCR 15");
        let best = if chip.both_banks {
            Hash::Sha384
        } else {
            Hash::Sha256
        };
        let hash = bank.unwrap_or(best);
        Ok(Sealable {
            hash,
            measured: chip.forged.map_or_else(
                || chip.measured(hash),
                |forged| forged.map(|byte| vec![byte; hash.size()]),
            ),
            mode: chip.mode?,
        })
    }

    fn seal(
        &mut self,
        (secret, auth): (&MachineSecret, &[u8]),
        boot: &Sealable,
        required: Requirement<'_>,
        raised: Option<(u64, u64)>,
        proved: &Pinned,
    ) -> Result<SealedBlob, Failure> {
        const SEALED: [u8; 16] = [0, 8, 0, 11, 0, 0, 0, 0x12, 0, 0, 0, 16, 0, 0, 0, 0];
        let mut chip = self.borrow_mut();
        chip.works("seal")?;
        assert_eq!(proved.name, chip.name());
        assert_eq!(Ok(boot.mode), chip.mode);
        let options = adkos_tpm::options_pcr(boot.hash, boot.mode.mark());
        let policy = ReleasePolicy::new(boot.hash, &boot.measured, &options, required, raised);
        let policy = policy.unwrap();
        let number = u8::try_from(chip.objects.len()).unwrap();
        let values: Vec<_> = [required.values].into_iter().chain(raised).collect();
        let object = Object {
            secret: *secret.expose(),
            auth: auth.to_vec(),
            hash: boot.hash,
            measured: boot.measured.clone(),
            writer: required.revocation.writer.to_vec(),
            values,
            revocation: kept(&required.revocation),
            bit: required.bit,
        };
        chip.objects.push(object);
        Ok(SealedBlob {
            blob: chip.blob(&SEALED, number, policy.format()),
            branches: policy.branches(),
        })
    }

    fn proved_primary(&mut self, _: Hash, _: Mode) -> Result<Pinned, Failure> {
        let chip = self.borrow();
        chip.works("proved_primary")?;
        Ok(Pinned {
            profile: PROFILE,
            name: chip.name(),
        })
    }

    fn create_signing_key(&mut self, auth: &[u8], proved: &Pinned) -> Result<Vec<u8>, Failure> {
        const TEMPLATE: [u8; 24] = [
            0, 1, 0, 0x0b, 0, 4, 4, 0x72, 0, 0, 0, 0x10, 0, 0x14, 0, 0x0b, 8, 0, 0, 0, 0, 0, 1, 0,
        ];
        let mut chip = self.borrow_mut();
        assert_eq!(proved.name, chip.name());
        chip.keys.push(auth.to_vec());
        let number = u8::try_from(chip.keys.len()).unwrap();
        let public = [&TEMPLATE[..], &modulus(number)].concat();
        Ok(chip.blob(&public, number, Format::Key))
    }

    fn modulus(&mut self, key: &WriterKey) -> Result<[u8; MODULUS], Failure> {
        let chip = self.borrow();
        chip.loads(key.blob.as_ref().ok_or("gone")?).map(modulus)
    }

    fn sign(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        digest: &[u8; 32],
    ) -> Result<[u8; MODULUS], Failure> {
        self.borrow().signer(key, auth)?;
        Ok([digest[0]; MODULUS])
    }

    fn writer_release(&mut self, sealed: &[u8], writer: &[u8]) -> Result<(u64, u64), Failure> {
        let chip = self.borrow();
        chip.works("writer_release")?;
        chip.loads(sealed).map_err(|_| NOT_HELD)?;
        let index = chip.index.as_ref().filter(|(name, _)| name == writer);
        index.map(|(_, values)| *values).ok_or(NOT_HELD)
    }

    fn define_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        self.borrow().signer(key, auth)?;
        self.borrow_mut().index = Some((key.name.clone(), values));
        Ok(())
    }

    fn raise_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        self.borrow().works("raise_release")?;
        self.borrow().signer(key, auth)?;
        let mut chip = self.borrow_mut();
        let (writer, held) = chip.index.as_mut().ok_or("release index")?;
        assert_eq!(*writer, key.name);
        assert!(held.0 <= values.0 && held.1 <= values.1, "lowered");
        *held = values;
        Ok(())
    }

    fn define_revocation(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        index: &Index<'_>,
    ) -> Result<(), Failure> {
        self.borrow().works("define_revocation")?;
        self.borrow().signer(key, auth)?;
        assert_eq!(index.writer, key.name);
        let index = (index.handle, kept(index));
        self.borrow_mut().revocations.extend([index]);
        Ok(())
    }

    fn revocation_is_taken(&mut self, handle: u32) -> Result<bool, Failure> {
        self.borrow().works("revocation_is_taken")?;
        Ok(self.borrow().revocations.contains_key(&handle))
    }

    fn remove_revocation(&mut self, handle: u32) -> Result<(), Failure> {
        self.borrow().works("remove_revocation")?;
        self.borrow_mut().revocations.remove(&handle);
        Ok(())
    }

    fn define_counter(&mut self) -> Result<bool, Failure> {
        self.borrow().works("define_counter")?;
        Ok(*self.borrow_mut().counter.get_or_insert(0) == 0)
    }

    fn epoch(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.borrow().works("epoch")?;
        match self.borrow().counted(pinned)? {
            0 => Err("counter unreadable"),
            counted => Ok(counted),
        }
    }

    fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.borrow().works("advance")?;
        let counted = self.borrow().counted(pinned)?;
        let mut chip = self.borrow_mut();
        let moved = match counted {
            0 => chip.highest.checked_add(1),
            _ => counted.checked_add(1),
        }
        .unwrap();
        chip.counter = Some(moved);
        chip.highest = chip.highest.max(moved);
        Ok(moved)
    }

    fn lockout_owned(&mut self) -> Result<bool, Failure> {
        self.borrow().works("lockout_owned")?;
        Ok(self.borrow().lockout.is_some())
    }

    fn set_lockout_auth(&mut self, sealed: &[u8], auth: &Secret32) -> Result<(), Failure> {
        self.borrow().works("set_lockout_auth")?;
        let mut chip = self.borrow_mut();
        chip.loads(sealed)?;
        chip.lockout = Some(*auth.expose());
        Ok(())
    }
}

type Service<'w> = VolumeDesk<&'w Disk, &'w Kernel, &'w Chips>;

impl World {
    /// Starts the machine: PCR 15 is reset and the services start again.
    pub(super) fn boot(&self) -> Service<'_> {
        self.start(Some(&self.chip))
    }

    /// Starts the machine without a TPM.
    pub(super) fn boot_without_tpm(&self) -> Service<'_> {
        self.start(None)
    }

    pub(super) fn start<'w>(&'w self, tpm: Option<&'w Chips>) -> Service<'w> {
        self.disk.boot();
        self.begin(tpm)
    }

    /// [`Self::start`], with what the files service sent already.
    pub(super) fn begin<'w>(&'w self, tpm: Option<&'w Chips>) -> Service<'w> {
        self.chip.borrow_mut().capped = false;
        self.kernel.said.borrow_mut().clear();
        let mut desk = VolumeDesk::with_cost(&self.disk, &self.kernel, CHEAP);
        desk.begin(tpm);
        desk
    }

    /// Whether the console was told a line that holds `text`.
    pub(super) fn told(&self, text: &str) -> bool {
        self.kernel
            .said
            .borrow()
            .iter()
            .any(|line| line.contains(text))
    }

    /// Another TPM in the machine, or the same one cleared: what the old one
    /// held is gone.
    pub(super) fn replace_tpm(&self) {
        let mut chip = self.chip.borrow_mut();
        let primary = chip.primary.checked_add(1).unwrap();
        let keys = core::mem::take(&mut chip.keys);
        *chip = ChipState {
            primary,
            keys,
            ..ChipState::default()
        };
    }

    /// Makes `call` of the TPM answer `failure` until [`Self::mend`].
    pub(super) fn fail(&self, call: &'static str, failure: Failure) {
        self.chip.borrow_mut().broken.push((call, failure));
    }

    pub(super) fn mend(&self) {
        self.chip.borrow_mut().broken.clear();
    }
}
