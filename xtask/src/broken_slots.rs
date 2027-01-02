//! Bits flipped in the base slots, as a disk whose cells rot or an update
//! that went wrong leaves them: the loader refuses a damaged slot and starts
//! the other, and with none left it stops with an error.
//!
//! Attack: `chaos broken-slots`

use std::collections::BTreeSet;
use std::path::Path;

use adkos_gpt::Slot;

use crate::chaos::next;
use crate::qemu::{self, Machine};
use crate::scenarios::{self, slot};
use crate::{Result, build, slots};

/// The bits flipped are this power of two at most.
const MOST_BITS: u64 = 11;
/// One time in this many, both slots are damaged.
const BOTH_IN: u64 = 4;

/// Boots `machine` from an installed disk with an older base in one slot and
/// a newer one, confirmed or on trial, in the other, once the bits that
/// `draw` picks are flipped in the newer, or in both.
pub fn survives(machine: Machine, draw: u64) -> Result {
    let mut state = draw;
    let both = next(&mut state).is_multiple_of(BOTH_IN);
    let confirmed = next(&mut state).is_multiple_of(2);
    let machine = machine.installed().kept_disk();
    qemu::encrypted_installed_disk(machine.esp())?;
    let mut old = signed(machine.esp(), (1, 0))?;
    let mut new = signed(machine.esp(), (2, 2))?;
    let mut flipped = vec![told(&damages(&mut new, &mut state)?)];
    if both {
        flipped.push(told(&damages(&mut old, &mut state)?));
    }
    let newer = if confirmed {
        slot(2, 0, true)
    } else {
        slot(2, 2, false)
    };
    slots::write_slots(&machine.disk(), &[(&old, slot(1, 0, true)), (&new, newer)])?;
    starts_what_is_whole(&machine, both, newer)
        .map_err(|error| format!("after flipping {}: {error}", flipped.join(" and ")).into())
}

/// How many bits were `flipped` and the byte of the first, for a failure.
fn told(flipped: &BTreeSet<usize>) -> String {
    let first = flipped.first().copied().unwrap_or_default();
    format!("bits={} from byte={}", flipped.len(), first / 8)
}

/// The image of a slot with the base of the version and security floor of
/// `release`. The older one is below the floor of the newer, so it starts only
/// if the loader takes nothing from a slot it refuses.
fn signed(esp: &Path, release: (u64, u64)) -> Result<Vec<u8>> {
    build::sign_release(esp, &build::signing_seed()?, release)?;
    slots::image(esp)
}

/// Flips from 1 to 2 to the power of [`MOST_BITS`] bits of one part of the
/// slot `image`, and returns where they are.
fn damages(image: &mut [u8], state: &mut u64) -> Result<BTreeSet<usize>> {
    let parts = slots::parts(image)?;
    let part = &parts[usize::try_from(next(state) % parts.len() as u64)?];
    let flips = 1 << (next(state) % (MOST_BITS + 1));
    let bits = (part.len() * 8) as u64;
    let mut flipped = BTreeSet::new();
    for _ in 0..flips {
        flipped.insert(part.start * 8 + usize::try_from(next(state) % bits)?);
    }
    for bit in &flipped {
        image[bit / 8] ^= 1 << (bit % 8);
    }
    Ok(flipped)
}

/// The newer slot, written as `newer`, is refused, and stays so only if it was
/// on trial, for a read that fails once must not lose a confirmed one. The
/// older one starts and opens the disk, unless `both` are damaged.
fn starts_what_is_whole(machine: &Machine, both: bool, newer: Slot) -> Result {
    let mut session = machine.clone().boot()?;
    session.expect("adkos-boot: slot 2 refused: ")?;
    if both {
        session.expect("adkos-boot: slot 1 refused: ")?;
        session.expect("adkos-boot: error: no bootable base slot")?;
        session.expect("adkos-boot: stopped; returning to the firmware")?;
        session.reject("adkos-boot: base version=")?;
        session.reject("adkos: hello")?;
    } else {
        session.expect("adkos-boot: base version=1 floor=0")?;
        session.expect("adkos-boot: slot 1 confirmed")?;
        session.expect("adkos: drivers started")?;
        scenarios::opens_the_scratch_disk(&mut session)?;
        session.expect("files ok")?;
        session.reject("adkos-boot: base version=2")?;
        scenarios::lives_on(&session)?;
    }
    drop(session);
    let refused = if newer.successful {
        newer
    } else {
        slot(0, newer.tries - 1, false)
    };
    let left = slots::states(&machine.disk())?;
    if left != [slot(1, 0, true), refused] {
        return Err(format!("the slots were left as {left:?}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A slot image of parts that are all zero, with its lengths.
    fn blank() -> Vec<u8> {
        let mut image = vec![0; 4096 + 4 * 512];
        image[..16].copy_from_slice(&adkos_gpt::base_slot::MAGIC);
        for (at, length) in [(16, 700_u64), (24, 10), (48, 512)] {
            image[at..at + 8].copy_from_slice(&length.to_le_bytes());
        }
        image
    }

    #[test]
    fn every_part_is_damaged_within_its_bytes() {
        let whole = blank();
        let parts = slots::parts(&whole).expect("the parts of a slot");
        let mut hit = [false; 5];
        for draw in 0..200 {
            let mut image = whole.clone();
            let flipped = damages(&mut image, &mut { draw }).expect("bits flipped");
            assert_ne!(image, whole, "draw {draw}");
            let first = flipped.first().expect("one bit") / 8;
            let part = parts.iter().position(|part| part.contains(&first));
            let part = part.expect("a bit inside a part");
            assert!(flipped.iter().all(|bit| parts[part].contains(&(bit / 8))));
            hit[part] = true;
        }
        assert_eq!(hit, [true; 5]);
    }
}
