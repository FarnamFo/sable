//! Fixed-operation GF(256) arithmetic. Only public indices and sizes drive loops.
use crate::crypto::Locked;
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ShareError {
    #[error("require 2 <= threshold <= shares <= 255")]
    Parameters,
    #[error("share index out of range")]
    Index,
    #[error("duplicate share index")]
    Duplicate,
    #[error("insufficient or inconsistent shares")]
    Count,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quorum {
    pub(crate) k: u8,
    pub(crate) n: u8,
}
impl Quorum {
    pub fn new(k: usize, n: usize) -> Result<Self, ShareError> {
        if !(2..=255).contains(&k) || k > n || n > 255 {
            return Err(ShareError::Parameters);
        }
        Ok(Self {
            k: k as u8,
            n: n as u8,
        })
    }
    pub fn check(self, x: u8, seen: &[u8]) -> Result<(), ShareError> {
        if x == 0 || x > self.n {
            return Err(ShareError::Index);
        }
        if seen.contains(&x) {
            return Err(ShareError::Duplicate);
        }
        Ok(())
    }
}
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    r
}
fn gf256_inv(a: u8) -> u8 {
    let sq = |x| gf256_mul(x, x);
    let x3 = gf256_mul(sq(a), a);
    let x7 = gf256_mul(sq(x3), a);
    let x56 = sq(sq(sq(x7)));
    let x63 = gf256_mul(x56, x7);
    sq(gf256_mul(sq(x63), a))
}
// One locked allocation for all rows, including at the 255-share limit.
pub fn split_secret(secret: &[u8; 32], q: Quorum) -> anyhow::Result<Locked> {
    let mut coefficients = Locked::new(32 * (q.k as usize - 1))?;
    OsRng.try_fill_bytes(&mut coefficients)?;
    let mut rows = Locked::new(32 * q.n as usize)?;
    for (i, row) in rows.chunks_exact_mut(32).enumerate() {
        let x = (i + 1) as u8;
        for c in coefficients
            .chunks_exact(32)
            .rev()
            .chain(std::iter::once(secret.as_slice()))
        {
            for (v, &a) in row.iter_mut().zip(c) {
                *v = gf256_mul(*v, x) ^ a;
            }
        }
    }
    Ok(rows)
}
pub fn combine_shares(q: Quorum, indices: &[u8], rows: &[u8]) -> anyhow::Result<Locked> {
    if indices.len() != q.k as usize || rows.len() != 32 * indices.len() {
        return Err(ShareError::Count.into());
    }
    // Validate the entire public input before performing any interpolation.
    for (i, &x) in indices.iter().enumerate() {
        q.check(x, &indices[..i])?;
    }
    let mut key = Locked::new(32)?;
    for (i, &x) in indices.iter().enumerate() {
        let mut weight = 1;
        for (j, &y) in indices.iter().enumerate() {
            if i != j {
                weight = gf256_mul(weight, gf256_mul(y, gf256_inv(y ^ x)));
            }
        }
        for (v, &b) in key.iter_mut().zip(&rows[32 * i..]) {
            *v ^= gf256_mul(b, weight);
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    #[test]
    fn field_and_limits() {
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf256_inv(0), 0);
        for x in 1..=255 {
            assert_eq!(gf256_mul(x, gf256_inv(x)), 1)
        }
        for (k, n) in [(0, 0), (1, 2), (3, 2), (2, 256)] {
            assert!(Quorum::new(k, n).is_err())
        }
        let q = Quorum::new(2, 3).unwrap();
        for xs in [[0, 2], [1, 1], [2, 4]] {
            assert!(combine_shares(q, &xs, &[0; 64]).is_err())
        }
        let max = Quorum::new(255, 255).unwrap();
        let rows = split_secret(&[37; 32], max).unwrap();
        assert_eq!(
            &combine_shares(max, &(1..=255).collect::<Vec<_>>(), &rows).unwrap()[..],
            &[37; 32]
        );
    }
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn every_subset(
            secret in any::<[u8; 32]>(),
            (k, n) in (2usize..=7).prop_flat_map(|n| (2..=n, Just(n)))
        ) {
            let q = Quorum::new(k, n).unwrap();
            let all = split_secret(&secret, q).unwrap();
            for mask in 0usize..(1 << n) {
                let size = mask.count_ones() as usize;
                if size != k && size != k - 1 {
                    continue;
                }
                let mut xs = vec![];
                let mut rows = vec![];
                for i in 0..n {
                    if mask & (1 << i) != 0 {
                        xs.push((i + 1) as u8);
                        rows.extend_from_slice(&all[i * 32..][..32]);
                    }
                }
                let result = combine_shares(q, &xs, &rows);
                if size < k {
                    prop_assert!(result.is_err());
                } else {
                    let recovered = result.unwrap();
                    prop_assert_eq!(&recovered[..], &secret);
                }
            }
        }
    }
}

#[test]
fn independent_polynomial_vectors_and_invalid_shapes() {
    // For f(x) = 0x42 + 0x19*x + 0x03*x^2, low indices need no reduction.
    // f(1)=0x58, f(2)=0x7c, f(3)=0x66, f(4)=0x16.
    let q = Quorum::new(3, 4).unwrap();
    let rows = [[0x16; 32], [0x58; 32], [0x66; 32]].concat();
    let secret = combine_shares(q, &[4, 1, 3], &rows).unwrap();
    assert_eq!(&secret[..], &[0x42; 32]);
    for xs in [
        &[1, 2][..],
        &[1, 2, 2],
        &[1, 2, 0],
        &[1, 2, 5],
        &[1, 2, 3, 4],
    ] {
        assert!(combine_shares(q, xs, &rows).is_err());
    }
    for size in [0, 32, 95, 97, 128] {
        assert!(combine_shares(q, &[1, 2, 3], &vec![0; size]).is_err());
    }
}
