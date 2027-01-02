//! The loop in which `users` answers the shell and the open sessions.
//!
//! Attack: `mutants user/src/volume_desk/serving.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_protocols::account::{MESSAGE_HANDLES, Request};
use zeroize::Zeroize;

use super::{Failure, Machine, Storage, VolumeDesk};
use crate::account_answers::{Answer, answer_message};
use crate::chip::Chip;
use crate::client::{Client, Message};
use crate::protocol::{self, patience};
use crate::{Error, MAX_MESSAGE, then_wiped};

/// The channels requests come on.
pub trait Channels {
    /// One of them, which takes the answers.
    type Channel: Client;
    fn channel(&self, handle: u64) -> Self::Channel;
    /// Lets a message to `channel` bring at most `most` handles.
    fn limit(&self, channel: u64, most: usize);
    /// Waits until one of `channels` holds a message or is closed, and says
    /// which; `None` once the clock reaches `until`.
    fn ready(&self, channels: &[u64], until: u64) -> Result<Option<usize>, Error>;
    /// The message on `channel`, which [`Self::ready`] named, with the handle
    /// it carried. It waits for nothing, so no session holds the others.
    fn receive<'b>(
        &self,
        channel: u64,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<Message<'b>, Error>;
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Serves the channel of the `shell` and every open session until the
    /// shell's fails, and hears `files` while its channel lasts, before all
    /// others, as it may have started again. A session whose peer closed it ends,
    /// which locks its account. The buffer is wiped after each message, which may carry a
    /// password or an item's text, and so is the stack that answering it
    /// used, where keys were moved and hashed. All that a request makes `users`
    /// wait for is bounded together, however many answers it takes. In between,
    /// the volume is anchored when it is due.
    pub fn serve(&mut self, channels: &impl Channels, shell: u64, files: u64) {
        channels.limit(shell, MESSAGE_HANDLES);
        let mut files = Some(files);
        let mut buffer = Secret::new([0; MAX_MESSAGE]);
        let mut wire = protocol::Session::default();
        loop {
            then_wiped(|| protocol::within(patience::VOLUME, || self.anchor_if_due()));
            let sessions = self.desk.sessions().iter().map(|session| session.channel);
            let served = core::iter::once(shell).chain(sessions);
            let open: Vec<_> = files.into_iter().chain(served).collect();
            let ready = match channels.ready(&open, self.next_anchor_check()) {
                Ok(Some(ready)) => ready,
                Ok(None) => continue,
                Err(_) => return,
            };
            let Some(ready) = ready.checked_sub(usize::from(files.is_some())) else {
                files = files.filter(|files| {
                    then_wiped(|| self.hears_files(channels, *files, buffer.expose_mut()))
                });
                buffer.expose_mut().zeroize();
                continue;
            };
            let answer = || match ready.checked_sub(1) {
                None => {
                    let serve = |desk: &mut Self, request: &Request<'_>| desk.handle(request);
                    self.serve_one(channels, shell, (&mut wire, buffer.expose_mut()), serve)
                }
                Some(session) => {
                    self.serve_session(channels, session, buffer.expose_mut());
                    Ok(())
                }
            };
            let served = then_wiped(|| protocol::within(patience::VOLUME, answer));
            buffer.expose_mut().zeroize();
            if served.is_err() {
                return;
            }
        }
    }

    /// Hears one message of `files` on `channel`; false once the channel failed.
    fn hears_files(
        &mut self,
        channels: &impl Channels,
        channel: u64,
        buffer: &mut [u8; MAX_MESSAGE],
    ) -> bool {
        match channels.receive(channel, buffer) {
            Ok(message) => {
                protocol::within(patience::VOLUME, || self.hear_files(message));
                true
            }
            Err(error) => matches!(error, Error::WouldBlock | Error::BadAddress),
        }
    }

    /// Answers one message of the open session `at`, or ends it when its
    /// channel failed.
    fn serve_session(
        &mut self,
        channels: &impl Channels,
        at: usize,
        buffer: &mut [u8; MAX_MESSAGE],
    ) {
        let Some(session) = self.desk.sessions().get(at) else {
            return;
        };
        let (channel, name, mut wire) = (session.channel, session.name.clone(), session.wire);
        let served = self.serve_one(channels, channel, (&mut wire, buffer), |desk, request| {
            desk.handle_session(&name, request)
        });
        if served.is_ok() {
            self.desk.agree(channel, wire);
        } else {
            self.desk.end_session(channel);
        }
    }

    /// Answers one message on `channel` with what `serve` answers it; an
    /// error means the channel failed. No request carries a handle, so one
    /// that does has it closed.
    fn serve_one(
        &mut self,
        channels: &impl Channels,
        channel: u64,
        (wire, buffer): (&mut protocol::Session, &mut [u8; MAX_MESSAGE]),
        serve: impl FnOnce(&mut Self, &Request<'_>) -> Result<Answer, Failure>,
    ) -> Result<(), Error> {
        let (header, body, handle) = channels.receive(channel, buffer)?;
        let client = channels.channel(channel);
        if let Some(handle) = handle {
            client.release(handle);
        }
        answer_message(&client, wire, (&header, body), |request| {
            serve(self, request)
        })
    }
}
