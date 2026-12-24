//! The system call entry: the call queue, and dispatching each call to the
//! system call that serves it.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use crate::lock::Locks;

use super::{
    CALLS, Call, Error, FOREVER, Outcome, PAGE_BYTES, Rights, System, USER_END, UserAccess,
    VERSION, call, queue, speculation,
};

impl<L: Locks> System<L> {
    pub fn syscall(
        &mut self,
        id: u32,
        user: &mut impl UserAccess,
        number: u64,
        arguments: [u64; 4],
    ) -> Outcome {
        if self.doomed.contains(&id) || !self.unmap_revoked(&mut Call { id, user }) {
            return Outcome::Killed;
        }
        let number = speculation::below(number, CALLS).unwrap_or(u64::MAX);
        if !call::unused_are_zero(number, &arguments) {
            return Outcome::Return(Error::BadCall.code());
        }
        let result = match number {
            call::EXIT => return Outcome::Exit(arguments[0]),
            call::SUBMIT => return self.submit(id, user),
            call::QUEUE => self.place_queue(id, arguments[0]),
            _ => Err(Error::BadCall),
        };
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn place_queue(&mut self, id: u32, address: u64) -> Result<u64, Error> {
        if address == 0 || !address.is_multiple_of(PAGE_BYTES) || address >= USER_END {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get_mut(id).ok_or(Error::BadHandle)?;
        process.queue = Some(address);
        Ok(0)
    }

    fn submit(&mut self, id: u32, user: &mut impl UserAccess) -> Outcome {
        let bad = Outcome::Return(Error::BadAddress.code());
        let Some(base) = self.processes.get(id).and_then(|process| process.queue) else {
            return Outcome::Return(Error::BadCall.code());
        };
        let Some(mut header) = read_words::<{ queue::HEADER_WORDS }>(user, base) else {
            return bad;
        };
        let mut done = 0_u64;
        let mut outcome = None;
        while done < queue::SLOTS
            && header[0] != header[1]
            && header[2].wrapping_sub(header[3]) < queue::SLOTS
        {
            let slot = (header[1] % queue::SLOTS).saturating_mul(queue::ENTRY_WORDS as u64);
            let entry = queue_word(base, queue::SUBMISSIONS.saturating_add(slot));
            let Some([tag, number, arguments @ ..]) =
                read_words::<{ queue::ENTRY_WORDS }>(user, entry)
            else {
                outcome = Some(bad);
                break;
            };
            let value = match self.run(id, user, number, arguments) {
                Outcome::Return(value) => value,
                Outcome::Yield => {
                    outcome = Some(Outcome::Yield);
                    0
                }
                stop => {
                    outcome = Some(stop);
                    break;
                }
            };
            let slot = (header[2] % queue::SLOTS).saturating_mul(2);
            let completion = queue_word(base, queue::COMPLETIONS.saturating_add(slot));
            if !write_words(user, completion, [tag, value]) {
                outcome = Some(bad);
                break;
            }
            header[1] = header[1].wrapping_add(1);
            header[2] = header[2].wrapping_add(1);
            done = done.saturating_add(1);
            if outcome.is_some() {
                break;
            }
        }
        if !write_words(user, base, header) {
            return bad;
        }
        outcome.unwrap_or(Outcome::Return(done))
    }

    fn run(
        &mut self,
        id: u32,
        user: &mut impl UserAccess,
        number: u64,
        [first, second, third, fourth]: [u64; 4],
    ) -> Outcome {
        if self.doomed.contains(&id) {
            return Outcome::Killed;
        }
        if !call::unused_are_zero(number, &[first, second, third, fourth]) {
            return Outcome::Return(Error::BadCall.code());
        }
        let mut call = Call { id, user };
        if self.expiry != FOREVER {
            let now = call.user.clock();
            if now >= self.expiry {
                self.expire(&mut call, now);
            }
        }
        let number = speculation::below(number, CALLS).unwrap_or(u64::MAX);
        let result = match number {
            call::EXIT => return Outcome::Exit(first),
            call::YIELD => return Outcome::Yield,
            call::VERSION => Ok(VERSION),
            call::WRITE => self.write(&mut call, first, (second, third), None),
            call::FILL => self.write(&mut call, first, (second, third), Some(fourth)),
            call::DUPLICATE => self.duplicate(&mut call, first, Rights(second), third),
            call::CLOSE => self.close(&mut call, first),
            call::SEND => self.send(&mut call, first, second, third, fourth),
            call::RECEIVE => self.receive(&mut call, first, second, third, fourth),
            call::MAP => self.map(&mut call, first, second, third, fourth),
            call::DESCRIBE => self.describe(&mut call, first, second),
            call::PORT_IN => self.port(&mut call, first, second, third, None),
            call::PORT_OUT => self.port(&mut call, first, second, fourth, Some(third)),
            call::QUERY => self.query(&mut call, first, second, third, fourth),
            call::READ => self.read_record(&mut call, first, second, (third, fourth)),
            call::CLOCK => Ok(call.user.clock()),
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
            call::SPAWN => self.spawn(&mut call, first, second, third, fourth),
            call::LOAD => self.load(&mut call, first, second, third, fourth),
            call::CHANNEL => self.pair(&mut call),
            call::KILL => self.kill(&mut call, first),
            call::PRESSURE => self.pressure(&mut call, first),
            call::WAIT => match self.wait(&mut call, first, second, third) {
                Ok(Some(index)) => Ok(index),
                Ok(None) => {
                    let mapped = self
                        .processes
                        .get(id)
                        .into_iter()
                        .flat_map(|process| process.mapped.iter().map(|mapping| mapping.until));
                    return Outcome::Block(mapped.fold(third, u64::min));
                }
                Err(error) => Err(error),
            },
            _ => Err(Error::BadCall),
        };
        let held = call.user.held();
        let tables = call.user.tables();
        self.admit(id, held, tables);
        Outcome::Return(result.unwrap_or_else(Error::code))
    }
}

/// The address of word `word` of the call queue at `base`, which is below
/// `USER_END`.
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
        *word = u64::from_le_bytes(*chunk);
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
