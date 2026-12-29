//! The first setup of a disk. The volume is made and sealed first and the
//! person is shown its recovery code; `files` gets it, and the disk its first
//! write, only once they typed the end of that code back. So a power loss
//! before that leaves a disk that asks for its setup again, and never one
//! that is in use with a recovery code nobody has.
//!
//! Attack: `mutants user/src/volume_desk/setup.rs`

use alloc::string::String;

use adkos_crypto::Secret;
use adkos_vault::account::manage::Owner;
use adkos_vault::account::valid;
use adkos_vault::disk_secret::{CODE, code_text, strong_pin};
use adkos_wire as wire;

use super::{Built, Disk, Failure, Machine, Storage, VolumeDesk, answers, fill_random, shown};
use crate::account_answers::Answer;
use crate::chip::Chip;
use crate::volume;

/// What the end of the recovery code typed back is not.
pub(super) const WRONG_CODE: Failure = "wrong code";

/// A disk that waits for its first setup: the request of `files` for the
/// volume of a partition of `partition` bytes, and that volume once it is
/// made and its code shown.
pub(super) struct New {
    pub request: wire::Header,
    pub partition: u64,
    pub made: Option<Made>,
}

/// A volume whose recovery `code`, as shown, the person has yet to type back,
/// and its first user, whose name is empty on a server.
pub(super) struct Made {
    built: Built,
    code: Secret<String>,
    name: String,
    password: Secret<String>,
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Makes the volume of a new disk for `name` and its password, or for a
    /// server when `name` is empty, and answers its recovery code. Nothing is
    /// written until [`Self::confirm`]; asked again before that, it makes
    /// another. The shell never sends an empty name: the server path is kept
    /// for the advanced install
    /// ([installer](../../../docs/installer.md#the-installer)).
    pub(super) fn setup(&mut self, name: &str, password: &str) -> Result<Answer, Failure> {
        let Disk::New(New {
            request, partition, ..
        }) = self.disk
        else {
            return Err("bad request");
        };
        let server = name.is_empty();
        if !server && !valid(name) {
            return Err("bad name");
        }
        if !server && !super::is_password(password) {
            return Err("weak password");
        }
        let made = self.server_secret(server).and_then(|secret| {
            let pin = secret.as_ref().map_or(password, |secret| secret.expose());
            let code = self.random_secret::<CODE>()?;
            let built = self.build_volume(pin.as_bytes(), code.expose(), partition)?;
            let code = code_text(code.expose());
            let made = Made {
                built,
                code: shown(code.expose())?,
                name: String::from(name),
                password: Secret::new(String::from(password)),
            };
            Ok((secret, code, made))
        });
        let (secret, code, made) = match made {
            Ok(made) => made,
            Err(failure) => {
                answers::refuse(&self.desk.files, &request);
                return self.fail(failure);
            }
        };
        self.disk = Disk::New(New {
            request,
            partition,
            made: Some(made),
        });
        Ok(Answer::Setup {
            recovery: shown(code.expose())?,
            secret: secret.unwrap_or_else(nothing_shown),
        })
    }

    /// Gives `files` the volume made, once `end` is the last group of its
    /// recovery code, then creates the first account and answers its recovery
    /// key, empty without one.
    pub(super) fn confirm(&mut self, end: &str) -> Result<Answer, Failure> {
        let Disk::New(New { request, made, .. }) = &mut self.disk else {
            return Err("bad request");
        };
        let request = *request;
        let made = made.take_if(|made| is_end(end, made.code.expose()));
        let Some(made) = made else {
            let waits = matches!(&self.disk, Disk::New(New { made: Some(_), .. }));
            return Err(if waits { WRONG_CODE } else { "bad request" });
        };
        let Made {
            built,
            name,
            password,
            ..
        } = made;
        let response = volume::NewResponse::default()
            .with_key(wire::Bytes(built.key.expose()))
            .with_epoch(built.epoch);
        let answered = answers::answer_new(
            &self.desk.files,
            &request,
            response,
            [&built.first, &built.finished],
        )
        .and_then(|()| self.desk.files.serving());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let machine = self.mounted(&built.sealed, built.auth.expose(), Ok(built.machine));
        if machine.is_ok() {
            self.set_lockout(&built.sealed, built.lockout);
        }
        self.finish(Disk::Open(built.header), machine);
        self.start_anchoring(built.epoch);
        Ok(Answer::Confirmed(
            self.create_first(&name, password.expose()),
        ))
    }

    /// Creates the account of the first user and answers its recovery key,
    /// empty when there is no `name` or it cannot be created.
    fn create_first(&mut self, name: &str, password: &str) -> Secret<String> {
        let (false, Ok(machine)) = (name.is_empty(), self.machine()) else {
            return nothing_shown();
        };
        let owner = Owner {
            name,
            password,
            machine: machine.expose(),
        };
        let (tpm, system) = (&mut self.tpm, &self.desk.system);
        let random = &mut |bytes: &mut [u8]| fill_random(system, tpm, bytes);
        self.desk
            .accounts(random)
            .create(owner)
            .map_or_else(|_| nothing_shown(), |(code, _)| code)
    }

    /// A random disk secret for a server, as shown, or `None` for a
    /// personal machine, whose password is the disk secret.
    pub(super) fn server_secret(
        &mut self,
        server: bool,
    ) -> Result<Option<Secret<String>>, Failure> {
        if !server {
            return Ok(None);
        }
        for _ in 0..4 {
            let code = self.random_secret::<CODE>()?;
            let text = code_text(code.expose());
            if strong_pin(text.expose()) {
                return shown(text.expose()).map(Some);
            }
        }
        Err("entropy")
    }
}

/// Whether `typed` is the last group of `code`, in either case.
pub(super) fn is_end(typed: &str, code: &str) -> bool {
    code.rsplit('-')
        .next()
        .is_some_and(|end| end.eq_ignore_ascii_case(typed))
}

/// What is answered in place of a code there is none of.
pub(super) const fn nothing_shown() -> Secret<String> {
    Secret::new(String::new())
}
