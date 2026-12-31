//! The directory protocol, served by `files` over an `adkfs` volume, where each
//! change is on the disk once it is answered.
//!
//! Attack: `fuzz serve_directory`

use alloc::vec::Vec;

use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::{Files, Listed, ROOT};
use adkos_fs::v7::inode::{self, Inode};
use adkos_fs::v7::volume::{Device, Error};
use adkos_protocols::directory::{
    About, AboutRequest, AboutResponse, ChangesResponse, EnterRequest, EnterResponse, Entry,
    Failure, How, Kind, ListRequest, ListResponse, MAX_ENTRIES, MakeRequest, MakeResponse,
    MoveToRequest, MoveToResponse, Name, OpenRequest, OpenResponse, RemoveRequest, RemoveResponse,
    Request, Rights, SyncResponse, WatchRequest, WatchResponse,
};
use adkos_wire::{self as wire, Handle, Header, List, Text, Wire, status};

use crate::channels::{Aside, Changes, Channels, Directory, Opening, Place};
use crate::names::{PRIVATE, check_new};

/// Makes the channels that are given to clients.
pub trait Pairs {
    /// Both ends of a new channel, first the one that stays here.
    fn pair(&mut self) -> Option<[u64; 2]>;
    fn close(&mut self, end: u64);
}

/// What answers a request: the volume, its open channels and the date `now`.
#[expect(
    missing_debug_implementations,
    reason = "the volume it reaches holds keys"
)]
pub struct Service<'s, D: Device, P> {
    pub files: &'s mut Files<D>,
    pub channels: &'s mut Channels,
    pub pairs: &'s mut P,
    pub now: u64,
}

/// What a path leads to.
type Found = (Owner, Inode);

impl<D: Device, P: Pairs> Service<'_, D, P> {
    /// Answers `request`, which came with `header` on `channel`, at the level
    /// and into the bytes and handles of `answer`, and returns how many of each it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer(
        &mut self,
        (channel, header): (u64, &Header),
        request: &Request<'_>,
        answer: (u32, &mut [u8], &mut [u64]),
    ) -> Result<(usize, usize), wire::Error> {
        let here = match self.here(channel) {
            Ok(here) => here,
            Err(failure) => return reply::<SyncResponse>(header, &Err(failure), answer),
        };
        match request {
            Request::Open(open) => reply(header, &self.open(here, open), answer),
            Request::Enter(enter) => reply(header, &self.enter(here, enter), answer),
            Request::List(list) => {
                let listed = self.list(here, list);
                let told = listed.as_ref().map(entries).map_err(|failure| *failure);
                reply(header, &told, answer)
            }
            Request::About(about) => reply(header, &self.about(here, about), answer),
            Request::Make(make) => reply(header, &self.make(here, make), answer),
            Request::Remove(remove) => reply(header, &self.remove(here, remove), answer),
            Request::MoveTo(moved) => reply(header, &self.move_to(here, moved), answer),
            Request::Watch(watch) => reply(header, &self.watch(here, *watch), answer),
            Request::Changes(_) => {
                let changes = self.changes(here);
                let shown = changes.as_ref().map(shown).map_err(|failure| *failure);
                reply(header, &shown, answer)
            }
            Request::Sync(_) => reply(header, &Ok(SyncResponse::default()), answer),
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, answer.0, answer.1, answer.2)
            }
        }
    }

    /// The directory of `channel`, which is still there.
    fn here(&mut self, channel: u64) -> Result<Directory, Failure> {
        let here = self.channels.directory(channel).ok_or(Failure::Gone)?;
        match self.files.open(here.owner) {
            Ok(_) => Ok(here),
            Err(Error::NotFound) => Err(Failure::Gone),
            Err(error) => Err(failure(error)),
        }
    }

    fn open(&mut self, here: Directory, open: &OpenRequest<'_>) -> Result<OpenResponse, Failure> {
        let (how, rights) = (open.how, open.rights);
        let is_fresh = how.contains(How::FRESH);
        let is_for_file = rights == Rights::READ || rights.contains(Rights::WRITE);
        if (is_fresh && !how.contains(How::MAKE))
            || !is_for_file
            || rights.contains(Rights::ARRANGE)
        {
            return Err(Failure::BadValue);
        }
        allow(here, rights)?;
        let (alone, is_aside) = (how.contains(How::ALONE), how.contains(How::ASIDE));
        let is_emptied = how.contains(How::EMPTY);
        if is_aside && (alone || is_emptied) {
            return Err(Failure::BadValue);
        }
        if (alone || is_emptied || is_aside) && !rights.contains(Rights::WRITE) {
            return Err(Failure::Refused);
        }
        let place = self.place(here, open.path.0)?;
        let found = self.found(place)?;
        match &found {
            Some(_) if is_fresh => return Err(Failure::Exists),
            Some((_, inode)) if inode.kind == inode::Kind::Directory => {
                return Err(Failure::IsDirectory);
            }
            Some((file, _)) if self.channels.is_busy(*file, alone) => return Err(Failure::Busy),
            None if !how.contains(How::MAKE) => return Err(Failure::NotFound),
            None => {
                allow(here, Rights::ARRANGE)?;
                check_new(place.1).map_err(failure)?;
            }
            Some(_) => {}
        }
        let [end, given] = self.pair(here, None)?;
        let aside = is_aside.then(|| Aside::For(found.as_ref().map(|(file, _)| *file)));
        let ready = if is_aside {
            self.files.make_aside(self.now).map_err(failure)
        } else {
            self.make_ready(place, found, is_emptied)
        };
        let owner = match ready {
            Ok(file) => file,
            Err(failure) => {
                self.pairs.close(end);
                self.pairs.close(given);
                return Err(failure);
            }
        };
        let opening = Opening {
            owner,
            place,
            rights,
            alone,
            aside,
        };
        self.channels.open((here.channel, end), opening);
        Ok(OpenResponse::default().with_file(Handle::new(given)))
    }

    /// The file to open at `place`: the one that was found, now empty if
    /// `is_emptied`, or a new one.
    fn make_ready(
        &mut self,
        place: Place<'_>,
        found: Option<Found>,
        is_emptied: bool,
    ) -> Result<Owner, Failure> {
        let file = match found {
            Some((file, _)) if !is_emptied => return Ok(file),
            Some((file, _)) => self.files.replace(file, &[], self.now).map(|()| file),
            None => self.create(place, inode::Kind::File),
        };
        let file = file.map_err(failure)?;
        self.channels.changed(place);
        Ok(file)
    }

    fn enter(
        &mut self,
        here: Directory,
        enter: &EnterRequest<'_>,
    ) -> Result<EnterResponse, Failure> {
        allow(here, enter.rights)?;
        let (owner, inode) = self.reach(here, enter.path.0)?;
        if inode.kind != inode::Kind::Directory {
            return Err(Failure::NotDirectory);
        }
        let [channel, given] = self.pair(here, enter.most)?;
        let entered = Directory {
            channel,
            owner,
            rights: enter.rights,
            is_users: here.is_users,
        };
        self.channels.enter(here.channel, entered, enter.most);
        Ok(EnterResponse::default().with_directory(Handle::new(given)))
    }

    /// The names that follow in a directory, and whether more do. The tree of
    /// the users service is not told, nor what is beside it to that one.
    fn list(
        &mut self,
        here: Directory,
        list: &ListRequest<'_>,
    ) -> Result<(Vec<Listed>, bool), Failure> {
        allow(here, Rights::READ)?;
        allow_all_names(here)?;
        let most = MAX_ENTRIES.saturating_add(2);
        let after = list.after.0.as_bytes();
        let listed = self.files.list_after(here.owner, after, most);
        let mut listed = listed.map_err(failure)?;
        if here.owner == ROOT {
            listed.retain(|entry| entry.name != PRIVATE.as_bytes());
        }
        let more = listed.len() > MAX_ENTRIES;
        listed.truncate(MAX_ENTRIES);
        Ok((listed, more))
    }

    fn about(
        &mut self,
        here: Directory,
        about: &AboutRequest<'_>,
    ) -> Result<AboutResponse, Failure> {
        allow(here, Rights::READ)?;
        let (_, inode) = self.reach(here, about.path.0)?;
        let mut rights = here.rights;
        if inode.kind != inode::Kind::Directory {
            rights.0 &= !Rights::ARRANGE.0;
        }
        let told = told(Some(inode.kind), inode.size, inode.content_changed);
        Ok(AboutResponse::default()
            .with_about(told)
            .with_rights(rights))
    }

    fn make(&mut self, here: Directory, make: &MakeRequest<'_>) -> Result<MakeResponse, Failure> {
        allow(here, Rights::ARRANGE)?;
        let place = self.place(here, make.path.0)?;
        check_new(place.1).map_err(failure)?;
        self.create(place, inode::Kind::Directory)
            .map_err(failure)?;
        self.channels.changed(place);
        Ok(MakeResponse::default())
    }

    fn create(&mut self, (directory, name): Place<'_>, kind: inode::Kind) -> Result<Owner, Error> {
        let name = (directory, name.as_bytes());
        self.files.create_in(name, kind, self.now)
    }

    /// Removes what is at a path. What is damaged goes whichever kind was asked
    /// for, since nothing tells its own.
    fn remove(
        &mut self,
        here: Directory,
        remove: &RemoveRequest<'_>,
    ) -> Result<RemoveResponse, Failure> {
        allow(here, Rights::ARRANGE)?;
        let place = self.place(here, remove.path.0)?;
        let name = place.1.as_bytes();
        let removed = match self.files.lookup_in(place.0, name) {
            Err(Error::Refused(_)) => None,
            found => {
                let (owner, inode) = if here.is_users {
                    found.map_err(failure)?
                } else {
                    in_clear(found)?
                };
                match (inode.kind, remove.kind) {
                    (inode::Kind::Directory, Kind::File) => return Err(Failure::IsDirectory),
                    (kind, Kind::Directory) if kind != inode::Kind::Directory => {
                        return Err(Failure::NotDirectory);
                    }
                    _ => Some(owner),
                }
            }
        };
        self.files
            .remove_in(place.0, name, self.now)
            .map_err(failure)?;
        if let Some(removed) = removed {
            self.channels.removed(removed);
        }
        self.channels.changed(place);
        Ok(RemoveResponse::default())
    }

    fn move_to(
        &mut self,
        here: Directory,
        asked: &MoveToRequest<'_>,
    ) -> Result<MoveToResponse, Failure> {
        allow(here, Rights::ARRANGE)?;
        let (from, to) = (
            self.place(here, asked.path.0)?,
            self.place(here, asked.to.0)?,
        );
        let (moved, _) = self.child(from)?;
        if from == to {
            return Ok(MoveToResponse::default());
        }
        if from.1 != to.1 {
            check_new(to.1).map_err(failure)?;
        }
        if self.found(to)?.is_some() && !asked.replace {
            return Err(Failure::Exists);
        }
        self.files
            .rename_below(here.owner, asked.path.0, asked.to.0, self.now)
            .map_err(failure)?;
        self.channels.moved(moved, from, to);
        Ok(MoveToResponse::default())
    }

    fn watch(&mut self, here: Directory, watch: WatchRequest) -> Result<WatchResponse, Failure> {
        allow(here, Rights::READ)?;
        allow_all_names(here)?;
        self.channels.watch(here.channel, watch.on);
        Ok(WatchResponse::default())
    }

    fn changes(&mut self, here: Directory) -> Result<Changes, Failure> {
        allow(here, Rights::READ)?;
        Ok(self.channels.take_changes(here.channel))
    }

    /// Both ends of a channel that comes from `here`, which has room for it.
    fn pair(&mut self, here: Directory, most: Option<u32>) -> Result<[u64; 2], Failure> {
        let has_room = self.channels.has_room(here.channel, most);
        let pair = has_room.then(|| self.pairs.pair()).flatten();
        pair.ok_or(Failure::Full)
    }

    /// The directory that a path below `here` names last something in, and that
    /// name.
    fn place<'p>(&mut self, here: Directory, path: &'p str) -> Result<Place<'p>, Failure> {
        if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(Failure::BadName);
        }
        let (above, name) = path.rsplit_once('/').unwrap_or(("", path));
        let mut directory = here.owner;
        for part in above.split('/').filter(|part| !part.is_empty()) {
            directory = self.child(in_reach(here, (directory, part))?)?.0;
        }
        in_reach(here, (directory, name))
    }

    /// What is at a path below `here`, or that directory if it is empty.
    fn reach(&mut self, here: Directory, path: &str) -> Result<Found, Failure> {
        if path.is_empty() {
            let inode = self.files.open(here.owner).map_err(failure)?;
            return Ok((here.owner, inode));
        }
        let place = self.place(here, path)?;
        self.child(place)
    }

    /// What is at `place`, if anything is.
    fn found(&mut self, place: Place<'_>) -> Result<Option<Found>, Failure> {
        match self.child(place) {
            Ok(found) => Ok(Some(found)),
            Err(Failure::NotFound) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// What is at `place`.
    fn child(&mut self, place: Place<'_>) -> Result<Found, Failure> {
        in_clear(self.files.lookup_in(place.0, place.1.as_bytes()))
    }
}

/// Refuses to tell the users service the names beside its tree.
fn allow_all_names(here: Directory) -> Result<(), Failure> {
    if here.is_users && here.owner == ROOT {
        return Err(Failure::Refused);
    }
    Ok(())
}

/// Refuses the tree of the users service to all others, and all else to it.
fn in_reach(here: Directory, place: Place<'_>) -> Result<Place<'_>, Failure> {
    let is_theirs = place.0 != ROOT || (place.1 == PRIVATE) == here.is_users;
    is_theirs.then_some(place).ok_or(Failure::Refused)
}

/// What was found, unless it has a key of its own.
fn in_clear(found: Result<Found, Error>) -> Result<Found, Failure> {
    match found.map_err(failure)? {
        (_, inode) if inode.has_key() => Err(Failure::Refused),
        found => Ok(found),
    }
}

/// Refuses `rights` that the channel lacks.
fn allow(here: Directory, rights: Rights) -> Result<(), Failure> {
    if here.rights.contains(rights) {
        Ok(())
    } else {
        Err(Failure::Refused)
    }
}

/// What is told of a file or a directory. What is damaged is told as an empty
/// file, since nothing tells its kind.
fn told(kind: Option<inode::Kind>, size: u64, modified: u64) -> About {
    let told = About::default().with_modified(modified);
    if kind == Some(inode::Kind::Directory) {
        told.with_kind(Kind::Directory)
    } else {
        told.with_kind(Kind::File).with_size(size)
    }
}

fn entries((listed, more): &(Vec<Listed>, bool)) -> ListResponse<'_> {
    let mut entries = List::default();
    for entry in listed {
        let name = core::str::from_utf8(&entry.name).unwrap_or_default();
        let about = told(entry.kind, entry.size, entry.modified);
        let entry = Entry::default().with_name(Text(name)).with_about(about);
        let is_full = entries.push(entry).is_err();
        debug_assert!(!is_full, "no more names are taken than fit");
    }
    ListResponse::default()
        .with_entries(entries)
        .with_more(*more)
}

fn shown((names, more, lost): &Changes) -> ChangesResponse<'_> {
    let mut shown = List::default();
    for name in names {
        let is_full = shown.push(Name::default().with_name(Text(name))).is_err();
        debug_assert!(!is_full, "no more names are taken than fit");
    }
    ChangesResponse::default()
        .with_names(shown)
        .with_more(*more)
        .with_lost(*lost)
}

fn reply<'v, T: Wire<'v>>(
    header: &Header,
    result: &Result<T, Failure>,
    (level, bytes, handles): (u32, &mut [u8], &mut [u64]),
) -> Result<(usize, usize), wire::Error> {
    let result = result.as_ref().map_err(|failure| failure.value());
    wire::answer(header, result, level, bytes, handles)
}

pub(crate) const fn failure(error: Error) -> Failure {
    match error {
        Error::NotFound => Failure::NotFound,
        Error::Exists => Failure::Exists,
        Error::NotEmpty => Failure::NotEmpty,
        Error::Full => Failure::NoRoom,
        Error::TooManyAside => Failure::Full,
        Error::BadName => Failure::BadName,
        Error::NotDirectory => Failure::NotDirectory,
        Error::IsDirectory => Failure::IsDirectory,
        Error::ReadOnly => Failure::ReadOnly,
        Error::WrongContent => Failure::Refused,
        Error::Device | Error::Refused(_) | Error::OtherHandle | Error::TooLarge => Failure::Failed,
    }
}
