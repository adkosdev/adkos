//! Arithmetic modulo an odd number `m` of `N` 64-bit limbs, in Montgomery
//! form with `R = 2^(64N)`: the residue `x` is kept as `x * R mod m`. It
//! serves both a curve's prime field and its group order. `m` need not fill
//! its top limb: P-521's prime and order set only 9 bits of the ninth. No
//! step relies on `m > R / 2`: Montgomery multiplication of `a < R` by
//! `b < m` gives a result below `a * b / R + m < 2m`, so one conditional
//! subtraction ends it whatever the size of `m`.
//! Every operation runs in constant time, with masks instead of branches,
//! except the exponent walk of [`Modulus::invert`], whose exponent is public.

/// A number as `N` little-endian 64-bit limbs.
pub(crate) type Limbs<const N: usize> = [u64; N];

#[derive(Clone, Copy)]
pub(crate) struct Modulus<const N: usize> {
    value: Limbs<N>,
    /// `-1 / m mod 2^64`, the Montgomery reduction factor.
    factor: u64,
    /// `R mod m`, the Montgomery form of 1.
    one: Limbs<N>,
    /// `R^2 mod m`, which turns a number into its Montgomery form.
    squared_radix: Limbs<N>,
}

/// All ones for a `bit` of 1, zero for 0.
pub(crate) const fn mask(bit: u64) -> u64 {
    0u64.wrapping_sub(bit)
}

/// `yes` where `choice` is all ones, `no` where it is zero.
pub(crate) fn select<const N: usize>(choice: u64, yes: Limbs<N>, no: Limbs<N>) -> Limbs<N> {
    core::array::from_fn(|limb| (yes[limb] & choice) | (no[limb] & !choice))
}

/// `a + b` and the carry out of the top limb.
fn add_limbs<const N: usize>(a: Limbs<N>, b: Limbs<N>) -> (Limbs<N>, u64) {
    let mut carry = 0;
    let sum = core::array::from_fn(|limb| {
        let (step, over) = a[limb].overflowing_add(b[limb]);
        let (step, again) = step.overflowing_add(carry);
        carry = u64::from(over | again);
        step
    });
    (sum, carry)
}

/// `a - b` and the borrow out of the top limb.
fn subtract<const N: usize>(a: Limbs<N>, b: Limbs<N>) -> (Limbs<N>, u64) {
    let mut borrow = 0;
    let difference = core::array::from_fn(|limb| {
        let (step, under) = a[limb].overflowing_sub(b[limb]);
        let (step, again) = step.overflowing_sub(borrow);
        borrow = u64::from(under | again);
        step
    });
    (difference, borrow)
}

/// Newton's iteration for `1 / low mod 2^64`, which doubles the correct low
/// bits each round from the 3 that `low * low = 1 mod 8` gives, negated.
const fn reduction_factor(low: u64) -> u64 {
    let mut inverse = low;
    let mut round = 0;
    while round < 5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(low.wrapping_mul(inverse)));
        round += 1;
    }
    inverse.wrapping_neg()
}

pub(crate) fn is_zero<const N: usize>(value: &Limbs<N>) -> bool {
    value.iter().fold(0, |any, &limb| any | limb) == 0
}

/// Bit `index` of `value`, as 0 or 1.
pub(crate) const fn bit<const N: usize>(value: &Limbs<N>, index: usize) -> u64 {
    value[index / 64] >> (index % 64) & 1
}

/// The number written big-endian in `bytes`, or `None` unless `bytes` holds
/// exactly `N` limbs.
pub(crate) fn from_bytes<const N: usize>(bytes: &[u8]) -> Option<Limbs<N>> {
    if bytes.len() != N * 8 {
        return None;
    }
    let mut limbs = [0; N];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.rchunks_exact(8)) {
        let mut word = [0; 8];
        word.copy_from_slice(chunk);
        *limb = u64::from_be_bytes(word);
    }
    Some(limbs)
}

/// Writes `value` big-endian into `bytes`, which holds `N` limbs.
pub(crate) fn to_bytes<const N: usize>(value: &Limbs<N>, bytes: &mut [u8]) {
    for (limb, chunk) in value.iter().zip(bytes.rchunks_exact_mut(8)) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
}

/// `wide + high * R += a * digit`; returns the bit carried above `high`.
fn accumulate<const N: usize>(
    wide: &mut Limbs<N>,
    high: &mut u64,
    a: &Limbs<N>,
    digit: u64,
) -> u64 {
    let mut carry = 0u128;
    for (limb, &term) in wide.iter_mut().zip(a) {
        carry += u128::from(*limb) + u128::from(term) * u128::from(digit);
        *limb = carry as u64;
        carry >>= 64;
    }
    carry += u128::from(*high);
    *high = carry as u64;
    (carry >> 64) as u64
}

impl<const N: usize> Modulus<N> {
    /// A modulus `value` with its Montgomery constants `one = R mod m` and
    /// `squared_radix = R^2 mod m`, which the tests recompute.
    pub(crate) const fn new(value: Limbs<N>, one: Limbs<N>, squared_radix: Limbs<N>) -> Self {
        assert!(value[0] & 1 == 1 && value[N - 1] != 0);
        Self {
            value,
            factor: reduction_factor(value[0]),
            one,
            squared_radix,
        }
    }

    pub(crate) fn one(&self) -> Limbs<N> {
        self.one
    }

    /// Whether `value < m`.
    pub(crate) fn contains(&self, value: &Limbs<N>) -> bool {
        subtract(*value, self.value).1 == 1
    }

    /// `value mod m` for `value < 2m`, with `carry` the bit above its top limb.
    fn reduce_once(&self, value: Limbs<N>, carry: u64) -> Limbs<N> {
        let (less, borrow) = subtract(value, self.value);
        select(mask(carry | (borrow ^ 1)), less, value)
    }

    /// `value mod m` for any `N`-limb value, through the Montgomery form and
    /// back. One conditional subtraction would need `value < 2m`, which every
    /// `N`-limb value meets only when `m > R / 2`: not for P-521, whose order
    /// is near `2^521` in limbs that reach `2^576`.
    pub(crate) fn reduce(&self, value: Limbs<N>) -> Limbs<N> {
        self.plain(self.montgomery(value))
    }

    pub(crate) fn add(&self, a: Limbs<N>, b: Limbs<N>) -> Limbs<N> {
        let (sum, carry) = add_limbs(a, b);
        self.reduce_once(sum, carry)
    }

    pub(crate) fn sub(&self, a: Limbs<N>, b: Limbs<N>) -> Limbs<N> {
        let (difference, borrow) = subtract(a, b);
        let correction = self.value.map(|limb| limb & mask(borrow));
        add_limbs(difference, correction).0
    }

    /// Montgomery multiplication: `a * b / R mod m`, one limb of `b` per
    /// round, each followed by the reduction that clears the lowest limb.
    pub(crate) fn mul(&self, a: Limbs<N>, b: Limbs<N>) -> Limbs<N> {
        let mut wide = [0; N];
        let mut high = 0;
        for &digit in &b {
            let top = accumulate(&mut wide, &mut high, &a, digit);
            let factor = wide[0].wrapping_mul(self.factor);
            high = top + self.shift_out(&mut wide, high, factor);
        }
        self.reduce_once(wide, high)
    }

    /// `(wide + high * R + factor * m) / 2^64`, which is exact because
    /// `factor` clears the lowest limb; returns the new top bit.
    fn shift_out(&self, wide: &mut Limbs<N>, high: u64, factor: u64) -> u64 {
        let mut carry =
            (u128::from(wide[0]) + u128::from(factor) * u128::from(self.value[0])) >> 64;
        for limb in 1..N {
            carry += u128::from(wide[limb]) + u128::from(factor) * u128::from(self.value[limb]);
            wide[limb - 1] = carry as u64;
            carry >>= 64;
        }
        carry += u128::from(high);
        wide[N - 1] = carry as u64;
        (carry >> 64) as u64
    }

    /// The Montgomery form of `value`, reduced modulo `m` on the way: any
    /// `N`-limb value, as `squared_radix < m`.
    pub(crate) fn montgomery(&self, value: Limbs<N>) -> Limbs<N> {
        self.mul(value, self.squared_radix)
    }

    /// The plain number of a Montgomery form.
    pub(crate) fn plain(&self, value: Limbs<N>) -> Limbs<N> {
        let mut unit = [0; N];
        unit[0] = 1;
        self.mul(value, unit)
    }

    /// The inverse of a Montgomery form, as a Montgomery form, by Fermat's
    /// little theorem: `value^(m - 2)`, so `m` must be prime. Zero gives zero.
    pub(crate) fn invert(&self, value: Limbs<N>) -> Limbs<N> {
        let mut two = [0; N];
        two[0] = 2;
        let exponent = subtract(self.value, two).0;
        let mut result = self.one;
        for index in (0..64 * N).rev() {
            result = self.mul(result, result);
            if bit(&exponent, index) == 1 {
                result = self.mul(result, value);
            }
        }
        result
    }
}
