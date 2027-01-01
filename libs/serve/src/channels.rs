//! The channels that `files` has open to directories and files: what each is
//! for, how many come from one, who has a file alone, and what changed in the
//! directories that are watched.
//!
//! Attack: `fuzz serve_directory`

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use adkos_abi::{CHANNEL_DEPTH, SERVICE_HANDLES, SERVICE_MESSAGES};
use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::ROOT;
use adkos_protocols::directory::{MAX_ENTRIES, Rights};
use adkos_protocols::open_file;

/// The channels of `files` that it always has: the shell, `users`, its staging
/// partition, the disk and the time.
const FIXED: usize = 5;

/// How many channels `files` lends at once, to every client: a quarter of its
/// messages, with the fixed ones. Up to half, it always has a message for each
/// channel that holds none, whatever its clients leave unread
/// ([`SERVICE_MESSAGES`]). It can hold all the memory that they may lend too.
pub const MAX_CHANNELS: usize = SERVICE_MESSAGES / 4 - FIXED;
const _: () = assert!((MAX_CHANNELS + FIXED) * 4 == SERVICE_MESSAGES);
const _: () = assert!((MAX_CHANNELS + FIXED) * (1 + MAX_REGIONS) <= SERVICE_HANDLES);

/// How many of them may come from one to a file, or to a directory that was
/// entered without saying how many. One that got such a channel and reads no
/// answer leaves less than half of the messages of `files` unread, so the
/// others may still have several each.
pub const MAX_FROM_ONE: usize = 6;
const _: () = assert!((MAX_FROM_ONE + 1) * CHANNEL_DEPTH < SERVICE_MESSAGES / 2);

/// How many of them are set apart for the users service, which has one open at
/// a time and another that closes meanwhile: programs that take all the rest
/// never keep anybody from an account.
pub const MAX_OF_USERS: usize = 2;

/// How many changed names a directory that is watched keeps until they are
/// taken.
pub const MAX_CHANGED: usize = 64;

/// How many regions of memory a channel to a file may have lent at once.
pub const MAX_REGIONS: usize = 8;

/// What a channel to a directory is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    pub channel: u64,
    pub owner: Owner,
    pub rights: Rights,
    /// Whether it is lent to the users service, whose tree is all that it
    /// reaches and nobody else does.
    pub is_users: bool,
}

/// What a channel to a file is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub channel: u64,
    pub owner: Owner,
    pub rights: open_file::Rights,
    pub aside: Option<Aside>,
    /// Another number each time that a file takes its place.
    pub version: u64,
}

/// What a channel to a file made aside may do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aside {
    /// Put it in the place of this file or, if absent, where there was none.
    For(Option<Owner>),
    /// Nothing: it comes from the channel that may.
    Lent,
}

/// A file to open.
#[derive(Debug, Clone, Copy)]
pub struct Opening<'n> {
    pub owner: Owner,
    /// Where it is or, if it is aside, is going to be.
    pub place: Place<'n>,
    pub rights: Rights,
    /// Whether nobody else may open it.
    pub alone: bool,
    pub aside: Option<Aside>,
}

/// The name of a file and the directory it is in.
pub type Place<'n> = (Owner, &'n str);

/// The names that changed in a directory, whether more did, and whether too
/// many did to tell them.
pub type Changes = (Vec<String>, bool, bool);

#[derive(Debug)]
struct Channel {
    owner: Owner,
    rights: Rights,
    is_users: bool,
    account: u64,
    what: What,
}

#[derive(Debug)]
enum What {
    Directory(Option<Watch>),
    File {
        directory: Owner,
        name: String,
        alone: bool,
        aside: Option<Aside>,
        version: u64,
        regions: Regions,
    },
}

/// What a channel that closed leaves to be let go of.
#[derive(Debug, Default)]
pub struct Closed {
    /// The memory that was lent on it.
    pub lent: Vec<u64>,
    /// The file made aside that no other channel is for.
    pub aside: Option<Owner>,
}

/// The memory lent on a channel to a file, by the number of each region.
#[derive(Debug, Default)]
struct Regions {
    lent: BTreeMap<u32, u64>,
    next: u32,
}

/// What changed in a directory and its client did not take yet.
#[derive(Debug, Default)]
struct Watch {
    names: VecDeque<String>,
    is_lost: bool,
    /// Whether the client has to be told, and whether it was since it last took
    /// what changed.
    is_due: bool,
    is_told: bool,
}

/// The channels that come from one, and how many more may.
#[derive(Debug)]
struct Account {
    free: u32,
    /// Its channels, and the accounts set apart from it.
    open: u32,
    from: Option<Origin>,
}

/// The account that another comes from.
#[derive(Debug, Clone, Copy)]
enum Origin {
    /// So many channels of it were set apart.
    Apart(u64, u32),
    /// Each channel is taken from it too.
    Shared(u64),
}

/// Every channel open, by its handle.
#[derive(Debug, Default)]
pub struct Channels {
    open: BTreeMap<u64, Channel>,
    accounts: BTreeMap<u64, Account>,
    next_account: u64,
    /// How many files were put in the place of another.
    placed: u64,
}

impl Channels {
    /// The two that `files` starts with, for the whole volume: that of the
    /// `shell`, but for the tree of the users service, and that of `users`, for
    /// that tree alone.
    #[must_use]
    pub fn of_volume(shell: u64, users: u64) -> Self {
        let mut channels = Self::default();
        for (channel, is_users, most) in [
            (shell, false, MAX_CHANNELS.saturating_sub(MAX_OF_USERS)),
            (users, true, MAX_OF_USERS),
        ] {
            let whole = Directory {
                channel,
                owner: ROOT,
                rights: Rights::ALL,
                is_users,
            };
            channels.lend(whole, u32::try_from(most).unwrap_or(0));
        }
        channels
    }

    /// Adds a channel to a directory that comes from no other, from which up to
    /// `most` may.
    pub fn lend(&mut self, directory: Directory, most: u32) {
        let account = self.add_account(most, None);
        self.add_directory(directory, account);
    }

    /// The channels open.
    pub fn ids(&self) -> impl Iterator<Item = u64> {
        self.open.keys().copied()
    }

    /// The directory that `channel` is for, if it is for one.
    #[must_use]
    pub fn directory(&self, channel: u64) -> Option<Directory> {
        let open = self.open.get(&channel)?;
        matches!(open.what, What::Directory(_)).then_some(Directory {
            channel,
            owner: open.owner,
            rights: open.rights,
            is_users: open.is_users,
        })
    }

    /// The file that `channel` is for, if it is for one.
    #[must_use]
    pub fn file(&self, channel: u64) -> Option<File> {
        let open = self.open.get(&channel)?;
        let What::File { aside, version, .. } = open.what else {
            return None;
        };
        Some(File {
            channel,
            owner: open.owner,
            rights: open_file::Rights(open.rights.0),
            aside,
            version,
        })
    }

    /// Whether another channel may come from `channel`, with `most` set apart
    /// for those that come from it.
    #[must_use]
    pub fn has_room(&self, channel: u64, most: Option<u32>) -> bool {
        let Some((needed, account)) = most.unwrap_or(0).checked_add(1).zip(self.account(channel))
        else {
            return false;
        };
        let has_room = |id| {
            let account = self.accounts.get(&id);
            account.is_some_and(|account| needed <= account.free)
        };
        [Some(account), self.shared(account)]
            .into_iter()
            .flatten()
            .all(has_room)
    }

    /// Adds a channel to a directory that comes from `from`, which has room.
    pub fn enter(&mut self, from: u64, directory: Directory, most: Option<u32>) {
        let Some(parent) = self.account(from) else {
            return;
        };
        let account = self.add_below(parent, most);
        self.add_directory(directory, account);
    }

    /// Adds `channel`, which comes from `from`, which has room, to a file.
    pub fn open(&mut self, (from, channel): (u64, u64), file: Opening<'_>) {
        let Some(parent) = self.account(from) else {
            return;
        };
        let account = self.add_below(parent, None);
        let what = What::File {
            directory: file.place.0,
            name: file.place.1.into(),
            alone: file.alone,
            aside: file.aside,
            version: self.version(file.owner),
            regions: Regions::default(),
        };
        let opened = Channel {
            owner: file.owner,
            rights: file.rights,
            is_users: false,
            account,
            what,
        };
        self.open.insert(channel, opened);
    }

    /// Adds `channel`, which comes from `from`, which has room, to the same file.
    pub fn lend_file(&mut self, from: u64, channel: u64, rights: open_file::Rights) {
        if let Some(file) = self.file(from) {
            let aside = file.aside.map(|_| Aside::Lent);
            self.lend_beside((file, channel), (file.owner, aside), rights);
        }
    }

    /// Adds `channel`, which comes from the one of `file`, which has room, to
    /// `made`, a file made aside for that one.
    pub fn lend_aside(&mut self, file: File, channel: u64, made: Owner) {
        let aside = Some(Aside::For(Some(file.owner)));
        self.lend_beside((file, channel), (made, aside), file.rights);
    }

    fn lend_beside(
        &mut self,
        (from, channel): (File, u64),
        (owner, aside): (Owner, Option<Aside>),
        rights: open_file::Rights,
    ) {
        if let Some(What::File {
            directory,
            name,
            alone,
            ..
        }) = self.what(from.channel)
        {
            let (directory, name, alone) = (*directory, name.clone(), *alone);
            let lent = Opening {
                owner,
                place: (directory, &name),
                rights: Rights(rights.0),
                alone,
                aside,
            };
            self.open((from.channel, channel), lent);
        }
    }

    /// Where the file of `channel` is or, if it is aside, is going to be.
    #[must_use]
    pub fn place(&self, channel: u64) -> Option<Place<'_>> {
        match &self.open.get(&channel)?.what {
            What::File {
                directory, name, ..
            } => Some((*directory, name)),
            What::Directory(_) => None,
        }
    }

    /// The version that channels to a file tell, which is a new one if none is
    /// open.
    fn version(&self, file: Owner) -> u64 {
        let mut versions = self.open.values().filter_map(|open| match open.what {
            What::File { version, .. } if open.owner == file => Some(version),
            _ => None,
        });
        versions.next().unwrap_or(self.placed)
    }

    /// Notes that the file made aside of `channel` took the place of `owner`,
    /// which the channel is for from now on.
    pub fn placed(&mut self, channel: u64, owner: Owner) {
        if let Some(open) = self.open.get_mut(&channel) {
            open.owner = owner;
            if let What::File { aside, .. } = &mut open.what {
                *aside = None;
            }
        }
        self.replaced(channel, Some(owner));
    }

    /// Notes that the file made aside of `channel` took the place of `file`, or
    /// of none, or that it may have.
    pub fn replaced(&mut self, channel: u64, file: Option<Owner>) {
        self.placed = self.placed.saturating_add(1);
        let placed = self.placed;
        for open in self.open.values_mut() {
            if let What::File { version, .. } = &mut open.what
                && Some(open.owner) == file
            {
                *version = placed;
            }
        }
        let place = self.place(channel);
        if let Some((directory, name)) = place.map(|(at, name)| (at, String::from(name))) {
            self.changed((directory, &name));
        }
    }

    /// Numbers `memory`, lent on `channel`, unless it has too many.
    pub fn lend_memory(&mut self, channel: u64, memory: u64) -> Option<u32> {
        let regions = self.regions(channel)?;
        if regions.lent.len() >= MAX_REGIONS {
            return None;
        }
        let region = regions.next;
        regions.next = region.checked_add(1)?;
        regions.lent.insert(region, memory);
        Some(region)
    }

    /// The memory of a region lent on `channel`.
    pub fn memory(&mut self, channel: u64, region: u32) -> Option<u64> {
        self.regions(channel)?.lent.get(&region).copied()
    }

    /// Forgets a region lent on `channel`, and gives its memory.
    pub fn take_back(&mut self, channel: u64, region: u32) -> Option<u64> {
        self.regions(channel)?.lent.remove(&region)
    }

    /// Forgets a channel that closed, and gives what it leaves. What was set
    /// apart for those that came from it is given back once the last of them
    /// closes.
    pub fn close(&mut self, channel: u64) -> Closed {
        let Some(open) = self.open.remove(&channel) else {
            return Closed::default();
        };
        self.give_back(open.account);
        let What::File { regions, aside, .. } = open.what else {
            return Closed::default();
        };
        let is_last = !self.open.values().any(|other| other.owner == open.owner);
        Closed {
            lent: regions.lent.into_values().collect(),
            aside: aside.filter(|_| is_last).map(|_| open.owner),
        }
    }

    fn give_back(&mut self, account: u64) {
        let mut closed = Some((account, 1));
        while let Some((id, given)) = closed {
            for id in [Some(id), self.shared(id)].into_iter().flatten() {
                if let Some(account) = self.accounts.get_mut(&id) {
                    account.free = account.free.saturating_add(given);
                }
            }
            let Some(account) = self.accounts.get_mut(&id) else {
                return;
            };
            account.open = account.open.saturating_sub(1);
            if account.open > 0 {
                return;
            }
            closed = match self.accounts.remove(&id).and_then(|account| account.from) {
                Some(Origin::Apart(id, taken)) => Some((id, taken)),
                Some(Origin::Shared(id)) => Some((id, 0)),
                None => None,
            };
        }
    }

    /// Whether a file cannot be opened, or not `alone`, because of who has it
    /// open.
    #[must_use]
    pub fn is_busy(&self, file: Owner, alone: bool) -> bool {
        self.open.values().any(|open| match open.what {
            What::File {
                alone: held, aside, ..
            } if alone || held => open.owner == file || aside == Some(Aside::For(Some(file))),
            _ => false,
        })
    }

    /// Notes that the content of a file changed. Of one made aside nobody is
    /// told.
    pub fn written(&mut self, file: Owner) {
        let place = self.open.values().find_map(|open| match &open.what {
            What::File {
                directory,
                name,
                aside: None,
                ..
            } if open.owner == file => Some((*directory, name.clone())),
            _ => None,
        });
        if let Some((directory, name)) = place {
            self.changed((directory, &name));
        }
    }

    /// Notes that `moved` went from a place to another.
    pub fn moved(&mut self, moved: Owner, from: Place<'_>, to: Place<'_>) {
        for open in self.open.values_mut() {
            if let What::File {
                directory,
                name,
                aside,
                ..
            } = &mut open.what
                && (open.owner == moved || *aside == Some(Aside::For(Some(moved))))
            {
                (*directory, *name) = (to.0, to.1.into());
            }
        }
        self.changed(from);
        self.changed(to);
    }

    /// Notes that what a name of a directory leads to changed.
    pub fn changed(&mut self, (directory, name): Place<'_>) {
        for watch in self.watches(directory) {
            watch.add(name);
        }
    }

    /// Notes that a directory was removed.
    pub fn removed(&mut self, directory: Owner) {
        for watch in self.watches(directory) {
            watch.tell();
        }
    }

    /// Watches what changes in the directory of `channel` from now on, or no
    /// longer.
    pub fn watch(&mut self, channel: u64, on: bool) {
        if let Some(What::Directory(watch)) = self.what(channel) {
            *watch = on.then(|| watch.take().unwrap_or_default());
        }
    }

    /// Takes the names that changed first in the directory of `channel`.
    pub fn take_changes(&mut self, channel: u64) -> Changes {
        let Some(What::Directory(Some(watch))) = self.what(channel) else {
            return Changes::default();
        };
        (watch.is_due, watch.is_told) = (false, false);
        let most = watch.names.len().min(MAX_ENTRIES);
        let names = watch.names.drain(..most).collect();
        let is_lost = core::mem::take(&mut watch.is_lost);
        (names, !watch.names.is_empty(), is_lost)
    }

    /// Tells with `tell` each client that has to know that something changed.
    /// One for which it gives false is told the next time, unless it took what
    /// changed by then. Gives whether all were told.
    pub fn tell(&mut self, mut tell: impl FnMut(u64) -> bool) -> bool {
        let mut is_done = true;
        for (channel, open) in &mut self.open {
            if let What::Directory(Some(watch)) = &mut open.what
                && watch.is_due
            {
                watch.is_due = !tell(*channel);
                is_done &= !watch.is_due;
            }
        }
        is_done
    }

    fn what(&mut self, channel: u64) -> Option<&mut What> {
        self.open.get_mut(&channel).map(|open| &mut open.what)
    }

    fn regions(&mut self, channel: u64) -> Option<&mut Regions> {
        match self.what(channel)? {
            What::File { regions, .. } => Some(regions),
            What::Directory(_) => None,
        }
    }

    fn account(&self, channel: u64) -> Option<u64> {
        self.open.get(&channel).map(|open| open.account)
    }

    fn watches(&mut self, directory: Owner) -> impl Iterator<Item = &mut Watch> {
        self.open.values_mut().filter_map(move |open| {
            let What::Directory(Some(watch)) = &mut open.what else {
                return None;
            };
            (open.owner == directory).then_some(watch)
        })
    }

    fn add_directory(&mut self, directory: Directory, account: u64) {
        let opened = Channel {
            owner: directory.owner,
            rights: directory.rights,
            is_users: directory.is_users,
            account,
            what: What::Directory(None),
        };
        self.open.insert(directory.channel, opened);
    }

    /// Takes from `parent` a channel and `most` more, or none; gives the
    /// account for those that come from that channel.
    fn add_below(&mut self, parent: u64, most: Option<u32>) -> u64 {
        let taken = most.unwrap_or(0).saturating_add(1);
        self.take(parent, taken);
        match most {
            Some(most) => self.add_account(most, Some(Origin::Apart(parent, taken))),
            None if self.shared(parent).is_some() => parent,
            None => {
                let most = u32::try_from(MAX_FROM_ONE).unwrap_or(0);
                self.add_account(most, Some(Origin::Shared(parent)))
            }
        }
    }

    /// The account that each channel of this one is taken from too.
    fn shared(&self, account: u64) -> Option<u64> {
        match self.accounts.get(&account)?.from {
            Some(Origin::Shared(from)) => Some(from),
            _ => None,
        }
    }

    fn add_account(&mut self, free: u32, from: Option<Origin>) -> u64 {
        let id = self.next_account;
        self.next_account = id.saturating_add(1);
        self.accounts.insert(
            id,
            Account {
                free,
                open: 1,
                from,
            },
        );
        id
    }

    fn take(&mut self, account: u64, taken: u32) {
        for id in [Some(account), self.shared(account)].into_iter().flatten() {
            if let Some(account) = self.accounts.get_mut(&id) {
                account.free = account.free.saturating_sub(taken);
            }
        }
        if let Some(account) = self.accounts.get_mut(&account) {
            account.open = account.open.saturating_add(1);
        }
    }
}

impl Watch {
    /// Adds a name, once until it is taken. When too many changed none is worth
    /// keeping, since the client lists the directory again.
    fn add(&mut self, name: &str) {
        self.tell();
        if self.is_lost || self.names.iter().any(|kept| kept == name) {
            return;
        }
        if self.names.len() < MAX_CHANGED {
            self.names.push_back(name.into());
        } else {
            self.names.clear();
            self.is_lost = true;
        }
    }

    fn tell(&mut self) {
        self.is_due |= !self.is_told;
        self.is_told = true;
    }
}
