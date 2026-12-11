//! The NIST prime curves `y^2 = x^3 - 3x + b` (P-256, P-384 and P-521),
//! generic over the number of 64-bit limbs. Points are added with the
//! complete formulas of Renes, Costello and Batina (2015), which also double
//! and handle the point at infinity.
//!
//! Multiplication by a secret ([`Curve::public`], [`Curve::shared`]) runs in
//! constant time: one addition per scalar bit whatever the bit, chosen with
//! masks. Only the checks of the inputs (a secret out of range, a point off
//! the curve) return early, on values that are rejected.
//!
//! ECDSA verification ([`Curve::verify`], FIPS 186-5 section 6.4.2) works on
//! public data only, so it branches on the bits of its scalars.

mod field;

pub(crate) use field::{Limbs, Modulus};
use field::{bit, from_bytes, is_zero, mask, select, to_bytes};

pub(crate) struct Curve<const N: usize> {
    pub(crate) field: Modulus<N>,
    pub(crate) order: Modulus<N>,
    /// The constant `b`, in Montgomery form.
    pub(crate) b: Limbs<N>,
    /// The generator's affine coordinates `[x, y]`.
    pub(crate) generator: [Limbs<N>; 2],
}

/// A point in projective coordinates `(X : Y : Z)`, in Montgomery form; the
/// point at infinity has `Z = 0`.
#[derive(Clone, Copy)]
struct Point<const N: usize> {
    x: Limbs<N>,
    y: Limbs<N>,
    z: Limbs<N>,
}

impl<const N: usize> Point<N> {
    fn select(choice: u64, yes: Self, no: Self) -> Self {
        Self {
            x: select(choice, yes.x, no.x),
            y: select(choice, yes.y, no.y),
            z: select(choice, yes.z, no.z),
        }
    }
}

/// Writes the affine point `[x, y]` as `x || y`, big-endian, into `bytes`.
pub(crate) fn write_point<const N: usize>(point: &[Limbs<N>; 2], bytes: &mut [u8]) {
    let (x, y) = bytes.split_at_mut(N * 8);
    to_bytes(&point[0], x);
    to_bytes(&point[1], y);
}

impl<const N: usize> Curve<N> {
    fn infinity(&self) -> Point<N> {
        Point {
            x: [0; N],
            y: self.field.one(),
            z: [0; N],
        }
    }

    /// The point with plain affine coordinates `x` and `y`, unchecked.
    fn lift(&self, x: Limbs<N>, y: Limbs<N>) -> Point<N> {
        Point {
            x: self.field.montgomery(x),
            y: self.field.montgomery(y),
            z: self.field.one(),
        }
    }

    fn generator(&self) -> Point<N> {
        self.lift(self.generator[0], self.generator[1])
    }

    /// The point `x || y` (big-endian), or `None` when a coordinate is not
    /// below the prime or the point is not on the curve. The point at
    /// infinity has no such encoding, as `(0, 0)` is not on the curve.
    fn decode(&self, bytes: &[u8]) -> Option<Point<N>> {
        let (x, y) = bytes.split_at_checked(N * 8)?;
        let (x, y) = (from_bytes(x)?, from_bytes(y)?);
        if !(self.field.contains(&x) && self.field.contains(&y)) {
            return None;
        }
        let point = self.lift(x, y);
        let f = &self.field;
        let cube = f.mul(f.mul(point.x, point.x), point.x);
        let thrice = f.add(f.add(point.x, point.x), point.x);
        let right = f.add(f.sub(cube, thrice), self.b);
        (f.mul(point.y, point.y) == right).then_some(point)
    }

    /// The plain affine coordinates `[x, y]` of `point`, or `None` at
    /// infinity. The inversion runs whatever the point, so the time is the
    /// same for every finite point.
    fn affine(&self, point: Point<N>) -> Option<[Limbs<N>; 2]> {
        let f = &self.field;
        let inverse = f.invert(point.z);
        let x = f.plain(f.mul(point.x, inverse));
        let y = f.plain(f.mul(point.y, inverse));
        (!is_zero(&point.z)).then_some([x, y])
    }

    /// Algorithm 4 of Renes, Costello and Batina: complete for `a = -3`.
    fn add(&self, first: Point<N>, second: Point<N>) -> Point<N> {
        let f = &self.field;
        let add = |a, b| f.add(a, b);
        let sub = |a, b| f.sub(a, b);
        let mul = |a, b| f.mul(a, b);
        let (x1, y1, z1) = (first.x, first.y, first.z);
        let (x2, y2, z2) = (second.x, second.y, second.z);
        let mut t0 = mul(x1, x2);
        let mut t1 = mul(y1, y2);
        let mut t2 = mul(z1, z2);
        let mut t3 = mul(add(x1, y1), add(x2, y2));
        let mut t4 = add(t0, t1);
        t3 = sub(t3, t4);
        t4 = mul(add(y1, z1), add(y2, z2));
        let mut x3 = add(t1, t2);
        t4 = sub(t4, x3);
        x3 = mul(add(x1, z1), add(x2, z2));
        let mut y3 = sub(x3, add(t0, t2));
        let mut z3 = mul(self.b, t2);
        x3 = sub(y3, z3);
        z3 = add(x3, x3);
        x3 = add(x3, z3);
        z3 = sub(t1, x3);
        x3 = add(t1, x3);
        y3 = mul(self.b, y3);
        t1 = add(t2, t2);
        t2 = add(t1, t2);
        y3 = sub(sub(y3, t2), t0);
        t1 = add(y3, y3);
        y3 = add(t1, y3);
        t1 = add(t0, t0);
        t0 = sub(add(t1, t0), t2);
        t1 = mul(t4, y3);
        t2 = mul(t0, y3);
        y3 = add(mul(x3, z3), t2);
        x3 = sub(mul(x3, t3), t1);
        z3 = add(mul(t4, z3), mul(t3, t0));
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `scalar * point` in constant time: a double and an addition for every
    /// bit, the sum kept or dropped by a mask.
    fn times(&self, point: Point<N>, scalar: &Limbs<N>) -> Point<N> {
        let mut result = self.infinity();
        for index in (0..64 * N).rev() {
            result = self.add(result, result);
            let sum = self.add(result, point);
            result = Point::select(mask(bit(scalar, index)), sum, result);
        }
        result
    }

    /// `first * p + second * q` by Shamir's trick, in variable time.
    fn sum_of_multiples(
        &self,
        first: &Limbs<N>,
        p: Point<N>,
        second: &Limbs<N>,
        q: Point<N>,
    ) -> Point<N> {
        let both = self.add(p, q);
        let mut result = self.infinity();
        for index in (0..64 * N).rev() {
            result = self.add(result, result);
            match (bit(first, index), bit(second, index)) {
                (1, 1) => result = self.add(result, both),
                (1, _) => result = self.add(result, p),
                (_, 1) => result = self.add(result, q),
                _ => {}
            }
        }
        result
    }

    /// The big-endian scalar in `bytes`, or `None` unless `0 < scalar < n`.
    fn scalar(&self, bytes: &[u8]) -> Option<Limbs<N>> {
        let scalar = from_bytes(bytes)?;
        (self.order.contains(&scalar) & !is_zero(&scalar)).then_some(scalar)
    }

    /// The public point `secret * G`, or `None` when the secret is 0 or not
    /// below the group order.
    pub(crate) fn public(&self, secret: &[u8]) -> Option<[Limbs<N>; 2]> {
        let secret = self.scalar(secret)?;
        self.affine(self.times(self.generator(), &secret))
    }

    /// `secret * peer`, or `None` when the secret is out of range or `peer`
    /// (`x || y`, big-endian) is not a point on the curve.
    pub(crate) fn shared(&self, secret: &[u8], peer: &[u8]) -> Option<[Limbs<N>; 2]> {
        let secret = self.scalar(secret)?;
        self.affine(self.times(self.decode(peer)?, &secret))
    }

    /// Whether `(r, s)` is a valid ECDSA signature of `digest` under the
    /// public point `public` (`x || y`, big-endian). The digest, `r` and `s`
    /// are big-endian numbers of the curve's size.
    pub(crate) fn verify(&self, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool {
        self.signed_x(public, digest, r, s)
            .is_some_and(|(x, r)| self.order.reduce(x) == r)
    }

    /// The affine `x` of `u1 * G + u2 * Q`, where `u1 = e / s` and
    /// `u2 = r / s` modulo `n`, beside `r`; `None` when an input is out of
    /// range or the sum is the point at infinity. The digest `e` is reduced
    /// modulo `n` whatever its size, as [`Modulus::reduce`] does for any
    /// value.
    fn signed_x(
        &self,
        public: &[u8],
        digest: &[u8],
        r: &[u8],
        s: &[u8],
    ) -> Option<(Limbs<N>, Limbs<N>)> {
        let key = self.decode(public)?;
        let (r, s) = (self.scalar(r)?, self.scalar(s)?);
        let n = &self.order;
        let digest = n.reduce(from_bytes(digest)?);
        let inverse = n.invert(n.montgomery(s));
        let first = n.mul(digest, inverse);
        let second = n.mul(r, inverse);
        let sum = self.sum_of_multiples(&first, self.generator(), &second, key);
        let [x, _] = self.affine(sum)?;
        Some((x, r))
    }
}

/// Left out of Miri: this arithmetic has no `unsafe` for Miri to check, and
/// its vectors take hours there.
#[cfg(test)]
#[cfg(not(miri))]
mod tests;
