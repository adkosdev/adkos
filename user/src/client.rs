//! The answers a program sends in memory it wipes, to whoever asks it.
//!
//! Attack: `mutants user/src/client.rs`

use adkos_crypto::Secret;
use adkos_wire::{self as wire, Header, Wire};

use crate::{Error, MAX_MESSAGE};

/// A message in the buffer it was received into: its header, its body and the
/// handle it carried.
pub type Message<'b> = (Header, &'b [u8], Option<u64>);

/// A request and the level its answer is encoded at.
pub(crate) type Asked<'a> = (&'a Header, u32);

/// The other end of the channel a request came on.
pub trait Client {
    /// Sends `message`. A `handle` that goes with it stays here when this
    /// fails.
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error>;
    /// Closes `handle`.
    fn release(&self, handle: u64);
}

/// Answers `request` with `result` at `level`, and wipes the message, which
/// may hold a secret. The handle in it stays here when this fails, as it does
/// for a one-way request, which gets no answer.
pub(crate) fn answer<'a, T: Wire<'a>>(
    client: &impl Client,
    request: &Header,
    result: Result<&T, u32>,
    level: u32,
) -> Result<(), Error> {
    if request.transaction == 0 {
        return Err(Error::BadCall);
    }
    let mut message: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
    let mut handles = [0; 1];
    let bytes = message.expose_mut();
    let (len, count) =
        wire::answer(request, result, level, bytes, &mut handles).map_err(|_| Error::BadCall)?;
    let message = message.expose().get(..len).ok_or(Error::BadCall)?;
    client.answer(message, (count == 1).then_some(handles[0]))
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use adkos_wire::Kind;

    use super::*;

    struct Counted(Cell<u32>);

    impl Client for Counted {
        fn answer(&self, _: &[u8], _: Option<u64>) -> Result<(), Error> {
            self.0.set(self.0.get().wrapping_add(1));
            Ok(())
        }

        fn release(&self, _: u64) {}
    }

    #[test]
    fn a_one_way_request_gets_no_answer_and_the_caller_knows() {
        let client = Counted(Cell::new(0));
        let mut asked = Header {
            kind: Kind::Request,
            protocol: 1,
            method: 1,
            transaction: 0,
        };
        assert_eq!(answer(&client, &asked, Ok(&7_u32), 0), Err(Error::BadCall));
        assert_eq!(
            answer::<u32>(&client, &asked, Err(1), 0),
            Err(Error::BadCall)
        );
        assert_eq!(client.0.get(), 0);
        asked.transaction = 1;
        assert_eq!(answer(&client, &asked, Ok(&7_u32), 0), Ok(()));
        assert_eq!(client.0.get(), 1);
    }
}
