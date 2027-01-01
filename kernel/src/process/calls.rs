//! The system call entry: the call queue, and dispatching each call to the
//! system call that serves it.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use core::ops::Range;

use adkos_bytes::le;

use crate::lock::Locks;

use super::{
    CALLS, Call, Error, FOREVER, Outcome, PAGE_BYTES, Rights, System, UserAccess, VERSION, call,
    queue, speculation,
};

/// The call queue a running program placed, used only by its own thread. Its
/// entries are read and its results written outside the system's lock, so that
/// copying them never makes another CPU wait.
#[derive(Debug, Default, Clone, Copy)]
pub struct CallQueue {
    address: Option<u64>,
}

impl CallQueue {
    /// Serves system call `number`. `run` runs each call the program
    /// submitted, one at a time.
    pub fn enter<U: UserAccess>(
        &mut self,
        user: &mut U,
        number: u64,
        arguments: [u64; 4],
        run: impl FnMut(&mut U, u64, [u64; 4]) -> Outcome,
    ) -> Outcome {
        let number = known(number, user.own_calls());
        if !call::unused_are_zero(number, &arguments) {
            return Outcome::Return(Error::BadCall.code());
        }
        let result = match number {
            call::EXIT => return Outcome::Exit(arguments[0]),
            call::SUBMIT => return self.submit(user, run),
            call::QUEUE => self.place::<U>(arguments[0]),
            _ => Err(Error::BadCall),
        };
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn place<U: UserAccess>(&mut self, address: u64) -> Result<u64, Error> {
        if address == 0 || !address.is_multiple_of(PAGE_BYTES) || address >= U::USER_END {
            return Err(Error::BadAddress);
        }
        self.address = Some(address);
        Ok(0)
    }

    /// Whether the call would free the page the queue is on, which stays the
    /// program's until it ends.
    fn freed_by(self, number: u64, [address, bytes, ..]: [u64; 4]) -> bool {
        let end = address.saturating_add(bytes);
        number == call::FREE
            && self
                .address
                .is_some_and(|queue| (address..end).contains(&queue))
    }

    /// Runs the calls submitted, in order, until none is left, the completion
    /// queue is full, or a call yields, blocks, ends the program or cannot be
    /// read or answered. Each call it goes on after has taken a slot of the
    /// completion queue, so no header can make it run more than
    /// [`queue::SLOTS`] calls. It writes only its own two indices, and
    /// never undoes what the program wrote to the others.
    fn submit<U: UserAccess>(
        self,
        user: &mut U,
        mut run: impl FnMut(&mut U, u64, [u64; 4]) -> Outcome,
    ) -> Outcome {
        let bad = Outcome::Return(Error::BadAddress.code());
        let Some(base) = self.address else {
            return Outcome::Return(Error::BadCall.code());
        };
        let Some([submitted, mut taken, mut completed, read, reserved @ ..]) =
            read_words::<{ queue::HEADER_WORDS }>(user, base)
        else {
            return bad;
        };
        if reserved != [0; 4] {
            return Outcome::Return(Error::BadCall.code());
        }
        let mut done = 0_u64;
        let mut outcome = None;
        while submitted != taken && completed.wrapping_sub(read) < queue::SLOTS {
            let slot = (taken % queue::SLOTS).saturating_mul(queue::ENTRY_WORDS as u64);
            let entry = queue_word(base, queue::SUBMISSIONS.saturating_add(slot));
            let Some([tag, number, arguments @ ..]) =
                read_words::<{ queue::ENTRY_WORDS }>(user, entry)
            else {
                outcome = Some(bad);
                break;
            };
            let ran =
                if self.freed_by(number, arguments) && call::unused_are_zero(number, &arguments) {
                    Outcome::Return(Error::BadAddress.code())
                } else {
                    run(user, number, arguments)
                };
            let value = match ran {
                Outcome::Return(value) => value,
                Outcome::Yield => {
                    outcome = Some(Outcome::Yield);
                    0
                }
                Outcome::Block(until) => {
                    outcome = Some(Outcome::Block(until));
                    break;
                }
                end => return end,
            };
            let slot = (completed % queue::SLOTS).saturating_mul(2);
            let completion = queue_word(base, queue::COMPLETIONS.saturating_add(slot));
            if !write_words(user, completion, [tag, value]) {
                outcome = Some(bad);
                break;
            }
            taken = taken.wrapping_add(1);
            completed = completed.wrapping_add(1);
            done = done.saturating_add(1);
            if outcome.is_some() {
                break;
            }
        }
        let own = queue_word(base, queue::TAKEN);
        if !write_words(user, own, [taken, completed]) {
            return bad;
        }
        outcome.unwrap_or(Outcome::Return(done))
    }
}

/// `number` if it is of a call every architecture has or one of its `own`,
/// or else one no call has. It is masked to the range it was found in, so a
/// mispredicted check gives no other number either.
fn known(number: u64, own: Range<u64>) -> u64 {
    let count = own.end.saturating_sub(own.start);
    speculation::below(number.wrapping_sub(own.start), count)
        .map(|index| own.start.wrapping_add(index))
        .or_else(|| speculation::below(number, CALLS))
        .unwrap_or(u64::MAX)
}

/// Answers a call that needs nothing from the system's records, so that it
/// takes no lock; `None` for every other call, which [`System::run`] runs.
pub fn answer_alone(
    user: &mut impl UserAccess,
    number: u64,
    arguments: &[u64; 4],
) -> Option<Outcome> {
    let outcome = match number {
        call::YIELD => Outcome::Yield,
        call::VERSION => Outcome::Return(VERSION),
        call::CLOCK => Outcome::Return(user.clock()),
        _ => return None,
    };
    call::unused_are_zero(number, arguments).then_some(outcome)
}

impl<L: Locks> System<L> {
    /// Runs one call that process `id` submitted. A process being killed is
    /// stopped, and one with expired mappings loses them, before the call;
    /// `clock` is read before the expiries due are applied, so it never gives
    /// a time past one that is not.
    pub fn run(
        &mut self,
        id: u32,
        user: &mut impl UserAccess,
        number: u64,
        arguments: [u64; 4],
    ) -> Outcome {
        if self.doomed.contains(&id) || !self.unmap_revoked(&mut Call { id, user }) {
            return Outcome::Killed;
        }
        if !call::unused_are_zero(number, &arguments) {
            return Outcome::Return(Error::BadCall.code());
        }
        let mut call = Call { id, user };
        let alone = answer_alone(call.user, number, &arguments);
        if self.expiry != FOREVER {
            let now = call.user.clock();
            if now >= self.expiry {
                self.expire(&mut call, now);
            }
        }
        if let Some(outcome) = alone {
            return outcome;
        }
        let [first, second, third, fourth] = arguments;
        let number = known(number, call.user.own_calls());
        let result = match number {
            call::EXIT => return Outcome::Exit(first),
            call::WRITE => self.write(&mut call, first, (second, third), None),
            call::FILL => self.write(&mut call, first, (second, third), Some(fourth)),
            call::DUPLICATE => self.duplicate(&mut call, first, Rights(second), third),
            call::NARROW => self.narrow(&mut call, first, Rights(second), third),
            call::CLOSE => self.close(&mut call, first),
            call::SEND => self.send(&mut call, first, second, third, fourth),
            call::RECEIVE => self.receive(&mut call, first, second, third, fourth),
            call::DISCARD => self.discard_next(&mut call, first),
            call::ADMIT => self.limit_handles(&mut call, first, second),
            call::MAP => self.map(&mut call, first, second, third, fourth),
            call::DESCRIBE => self.describe(&mut call, first, second, third),
            call::PORT_IN => self.port(&mut call, first, second, third, None),
            call::PORT_OUT => self.port(&mut call, first, second, fourth, Some(third)),
            call::QUERY => self.query(&mut call, first, second, third, fourth),
            call::READ => self.read_record(&mut call, first, second, (third, fourth)),
            call::ENTROPY => match self.entropy(&mut call, first, second) {
                Err(Error::WouldBlock) => {
                    return Outcome::Block(call.user.clock().saturating_add(1));
                }
                result => result,
            },
            call::ALLOCATE => self.allocate(&mut call, first, second),
            call::FREE => self.free(&mut call, first, second),
            call::UNMAP => self.unmap(&mut call, first),
            call::SHARE => self.share(&mut call, first),
            call::SEAL => self.seal(&mut call, first),
            call::ENDORSE => self.endorse(&mut call, first, second, third, fourth),
            call::SPAWN => self.spawn(&mut call, first, second, third, fourth),
            call::LOAD => self.load(&mut call, first, second, third, fourth),
            call::CHANNEL => self.pair(&mut call),
            call::KILL => self.kill(&mut call, first),
            call::PRESSURE => self.pressure(&mut call, first),
            call::WAIT => match self.wait(&mut call, first, second, third) {
                Ok(None) => return Outcome::Block(self.next_unmap(id).min(third)),
                Ok(Some(index)) => Ok(index),
                Err(error) => Err(error),
            },
            call::CONFIRM => self.confirm(&mut call, first),
            call::WAIT_SET => self.wait_set(&mut call),
            call::REGISTER => self.register_source(&mut call, first, second),
            call::UNREGISTER => self.unregister_source(&mut call, first, second),
            call::COLLECT => match self.collect_events(&mut call, first, (second, third), fourth) {
                Ok(None) => return Outcome::Block(self.next_unmap(id).min(fourth)),
                Ok(Some(count)) => Ok(count),
                Err(error) => Err(error),
            },
            _ => Err(Error::BadCall),
        };
        let held = call.user.held();
        let tables = call.user.tables();
        self.admit(id, held, tables);
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    /// When the first mapping of process `id` that expires does, which it
    /// must be awake for.
    fn next_unmap(&self, id: u32) -> u64 {
        let mapped = self
            .processes
            .get(id)
            .into_iter()
            .flat_map(|process| process.mapped.iter().map(|mapping| mapping.until));
        mapped.fold(FOREVER, u64::min)
    }
}

/// The address of word `word` of the call queue at `base`, which is below
/// [`UserAccess::USER_END`].
const fn queue_word(base: u64, word: u64) -> u64 {
    base.saturating_add(word.saturating_mul(8))
}

fn read_words<const N: usize>(user: &mut impl UserAccess, address: u64) -> Option<[u64; N]> {
    const { assert!(N <= 8) };
    let mut bytes = [0; 64];
    let bytes = bytes.get_mut(..size_of::<[u64; N]>())?;
    if !user.read_into(address, bytes) {
        return None;
    }
    let mut words = [0; N];
    for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = le::u64(*chunk);
    }
    Some(words)
}

fn write_words<const N: usize>(user: &mut impl UserAccess, address: u64, words: [u64; N]) -> bool {
    let mut bytes = [0; 64];
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
        .get(..size_of::<[u64; N]>())
        .is_some_and(|bytes| user.write(address, bytes))
}
