//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use adkos_user::app::{self, PARENT};
use adkos_user::files::{self, File, Rights};
use adkos_user::{Shared, protocol, say};

/// The most of the file that it reads.
const MOST: usize = 4096;

adkos_user::entry!(main);

fn main(_: u64) -> u64 {
    if reaches_others() {
        say!("shout reached a file it was not given");
        return 2;
    }
    say!("shout cannot reach other files");
    let Ok(dates) = app::dates() else {
        say!("shout was not told the time");
        return 5;
    };
    say!("shout was told the date {}", dates.now() / 1_000_000_000);
    let Ok(file) = app::file() else {
        say!("shout was given no file");
        return 1;
    };
    if app::file().is_ok() {
        say!("shout was given its file twice");
        return 4;
    }
    match shout(&file) {
        Ok(()) => {
            say!("shout wrote its file");
            0
        }
        Err(why) => {
            say!("shout {why}");
            1
        }
    }
}

/// Whether its parent hands it anything that its line does not name. It
/// waits little for an answer to what its parent does not speak.
fn reaches_others() -> bool {
    let enter = || files::enter(PARENT, "", Rights::READ);
    app::lent("/users/ana/key").is_ok() || protocol::within(100, enter).is_ok()
}

/// Writes the file in capitals and one more byte at its end.
fn shout(file: &File) -> Result<(), &'static str> {
    let mut text = file.whole(MOST).map_err(|_| "could not read")?;
    let before = file.copy().ok();
    let original = text.clone();
    text.make_ascii_uppercase();
    file.replace(&text).map_err(|_| "could not write")?;
    if let Some(before) = before {
        let after = file.copy().ok();
        if !holds(&before, &original) || !after.is_some_and(|after| holds(&after, &text)) {
            return Err("saw a wrong copy");
        }
        say!("shout mapped a copy of its file");
    }
    file.write_all(None, b"!").map_err(|_| "could not append")?;
    text.push(b'!');
    match file.whole(MOST) {
        Ok(now) if now == text => Ok(()),
        _ => Err("read back something else"),
    }
}

/// Whether a copy of a file holds what is `expected`.
fn holds((memory, size): &(Shared, usize), expected: &[u8]) -> bool {
    let mut bytes = alloc::vec![0; *size];
    memory.read_bytes(0, &mut bytes) == *size && bytes == expected
}
