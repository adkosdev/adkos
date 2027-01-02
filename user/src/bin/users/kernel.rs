//! What `users` asks of the kernel: its clock, channels, log and records.
//!
//! Attack: none, calls the kernel, with no logic

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_user::account_desk::System;
use adkos_user::client::{Client, Message};
use adkos_user::own_key::Boot;
use adkos_user::volume_desk::{Channels, Machine};
use adkos_user::{
    Error, MAX_MESSAGE, Text, block, boot_records, channel, clock, entropy, log, protocol, query,
    read_record, refusal, release, send, time, wait_any,
};

type Failure = &'static str;

const CONSOLE: u64 = 0;
/// The time service, which lets only `users` set the time.
const TIME: u64 = 3;
/// The kernel's records, granted with the TPM, for the release values the
/// loader enforced.
const NAMESPACE: u64 = 5;
/// The loader's copy of the TPM event log, granted with the TPM.
const EVENT_LOG: u64 = 6;
/// The loader the release signature covers, granted with the TPM.
const LOADER: u64 = 7;
/// The staging partition, served by `files` as a disk of its own; granted
/// with the TPM.
const STAGING: u64 = 8;
const STAGING_DISK: block::Client = block::Client::inline(STAGING);

#[derive(Clone)]
pub(super) struct Kernel;

impl System for Kernel {
    fn clock(&self) -> u64 {
        clock()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        channel().ok()
    }

    fn limit(&self, channel: u64, most: usize) {
        protocol::limit(channel, most);
    }

    fn release(&self, handle: u64) {
        release(handle);
    }

    fn say(&self, line: core::fmt::Arguments<'_>) {
        say(line);
    }
}

impl Boot for Kernel {
    fn secure_boot(&self) -> Option<u64> {
        sys_field("sys/secureboot", "enabled")
    }

    fn time(&self) -> Option<u64> {
        sys_field("sys/time", "boot")
    }

    fn loader(&self) -> Result<Vec<u8>, Failure> {
        read_whole(LOADER, adkos_bootinfo::MAX_LOADER)
    }

    fn event_log(&self) -> Result<Vec<u8>, Failure> {
        read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG)
    }

    fn sectors(&self) -> Option<u64> {
        STAGING_DISK.sectors()
    }

    fn read(&self, sector: u64, data: &mut [u8]) -> bool {
        STAGING_DISK.read_run(sector, data)
    }

    fn write(&self, sector: u64, data: &[u8]) -> bool {
        STAGING_DISK.write_run(sector, data)
    }

    fn flush(&self) -> bool {
        STAGING_DISK.flush()
    }

    fn report(&self, text: &str) {
        report(text);
    }
}

impl Machine for Kernel {
    fn entropy(&self, bytes: &mut [u8]) -> Result<(), Failure> {
        entropy(bytes).map(drop).map_err(|_| "entropy")
    }

    fn enforced_release(&self) -> Option<(u64, u64)> {
        Some((
            sys_field("sys/release", "keys")?,
            sys_field("sys/release", "floor")?,
        ))
    }

    fn named_mode(&self) -> Option<u64> {
        sys_field("sys/machine", "mode")
    }

    fn set_time(&self, nanoseconds: u64, at: u64) -> Result<(), Failure> {
        time::set(TIME, nanoseconds, at).map_err(refusal::unset)
    }
}

impl Channels for Kernel {
    type Channel = Channel;

    fn channel(&self, handle: u64) -> Channel {
        Channel(handle)
    }

    fn limit(&self, channel: u64, most: usize) {
        protocol::limit(channel, most);
    }

    fn ready(&self, channels: &[u64], until: u64) -> Result<Option<usize>, Error> {
        match wait_any(channels, until) {
            Err(Error::TimedOut) => Ok(None),
            ready => ready.map(Some),
        }
    }

    fn receive<'b>(
        &self,
        channel: u64,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<Message<'b>, Error> {
        protocol::receive_message(channel, buffer)
    }
}

/// The channel a request came on.
pub(super) struct Channel(pub(super) u64);

impl Client for Channel {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

/// The whole boot record on `handle`, refused past `limit` bytes.
fn read_whole(handle: u64, limit: usize) -> Result<Vec<u8>, Failure> {
    boot_records::read_whole(limit, |offset, chunk| {
        read_record(handle, offset, chunk).ok()
    })
}

/// The number in `field` of the kernel's record at `path`.
fn sys_field(path: &str, field: &str) -> Option<u64> {
    let mut reply = [0; MAX_MESSAGE];
    boot_records::field(query(NAMESPACE, path, &mut reply).ok()?, field)
}

/// Reports a line made up of parts, cut short past 96 bytes.
fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<96>::new();
    text.add(line);
    log(CONSOLE, text.as_bytes());
}

fn report(text: &str) {
    log(CONSOLE, text.as_bytes());
}
