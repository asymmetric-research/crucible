use libafl_bolts::rands::Rand;
use std::num::NonZeroUsize;

use crate::dictionary::{self, Dictionary};

/// Helper: call rng.below() with a usize, handling the NonZeroUsize requirement.
/// Returns 0 if n == 0.
#[inline]
pub fn rand_below<R: Rand>(rng: &mut R, n: usize) -> usize {
    match NonZeroUsize::new(n) {
        Some(nz) => rng.below(nz),
        None => 0,
    }
}

/// Take a value from the auto-dictionary half the time, if there is one (`pick` may still find
/// none in range). Without a dictionary it returns before the coin flip, so it draws nothing from
/// `rng`.
#[inline]
fn dict_draw<R: Rand, T>(
    dictionary: Option<&Dictionary>,
    rng: &mut R,
    pick: impl FnOnce(&Dictionary, &mut R) -> Option<T>,
) -> Option<T> {
    let dictionary = dictionary?;
    if rand_below(rng, 2) == 0 {
        pick(dictionary, rng)
    } else {
        None
    }
}

/// Generate a random u64 in [lo, hi) using LibAFL's Rand trait.
pub fn gen_range_u64<R: Rand>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let range = hi - lo;
    lo + (rng.next() % range)
}

/// Generate a random usize in [lo, hi) using LibAFL's Rand trait.
pub fn gen_range_usize<R: Rand>(rng: &mut R, lo: usize, hi: usize) -> usize {
    if hi <= lo {
        return lo;
    }
    lo + rand_below(rng, hi - lo)
}

/// A random offset in `[0, span]` from one RNG draw. `span + 1` overflows only for the full `u64`
/// range, where each draw is already a valid offset.
#[inline]
fn rand_offset<R: Rand>(rng: &mut R, span: u64) -> u64 {
    match span.checked_add(1) {
        Some(n) => rng.next() % n,
        None => rng.next(),
    }
}

/// Pick a random interesting u64 value in [lo, hi] without heap allocation.
/// Returns None if no interesting values fall in range.
#[inline]
fn pick_interesting_u64<R: Rand>(lo: u64, hi: u64, rng: &mut R) -> Option<u64> {
    const STATIC_CANDIDATES: [u64; 11] = [
        0,
        1,
        2,
        u64::MAX,
        u64::MAX / 2,
        1 << 8,
        1 << 16,
        1 << 32,
        (1u64 << 8) - 1,
        (1u64 << 16) - 1,
        (1u64 << 32) - 1,
    ];
    // Dynamic candidates depend on lo/hi
    let dynamic: [u64; 3] = [lo, hi, 1u64 << 63];

    // Count in-range candidates (stack only)
    let mut count = 0u32;
    for &v in &STATIC_CANDIDATES {
        if v >= lo && v <= hi {
            count += 1;
        }
    }
    for &v in &dynamic {
        if v >= lo && v <= hi {
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }

    // Pick random index, walk again to find it
    let target = rand_below(rng, count as usize) as u32;
    let mut seen = 0u32;
    for &v in STATIC_CANDIDATES.iter().chain(&dynamic) {
        if v >= lo && v <= hi {
            if seen == target {
                return Some(v);
            }
            seen += 1;
        }
    }
    None
}

/// Generate a u64 in [lo, hi) with 25% boundary bias.
/// It cannot give `u64::MAX`; [`gen_u64_inclusive`] can.
pub fn gen_u64<R: Rand>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    gen_u64_inclusive(rng, lo, hi - 1)
}

/// Generate a u64 in [lo, hi] with 25% boundary bias.
/// Reuses `pick_interesting_u64` for boundary values.
pub fn gen_u64_inclusive<R: Rand>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi < lo {
        return lo;
    }
    if rand_below(rng, 4) == 0 {
        if let Some(v) = dict_draw(dictionary::get(), rng, |d, r| d.pick_u64(lo, hi, r)) {
            return v;
        }
        if let Some(v) = pick_interesting_u64(lo, hi, rng) {
            return v;
        }
    }
    lo + rand_offset(rng, hi - lo)
}

/// Generate a usize in [lo, hi) with 25% boundary bias.
pub fn gen_usize<R: Rand>(rng: &mut R, lo: usize, hi: usize) -> usize {
    gen_u64(rng, lo as u64, hi as u64) as usize
}

/// Generate a usize in [lo, hi] with 25% boundary bias.
pub fn gen_usize_inclusive<R: Rand>(rng: &mut R, lo: usize, hi: usize) -> usize {
    gen_u64_inclusive(rng, lo as u64, hi as u64) as usize
}

/// Generate an i64 in [lo, hi) with 25% boundary bias.
/// It cannot give `i64::MAX`; [`gen_i64_inclusive`] can.
pub fn gen_i64<R: Rand>(rng: &mut R, lo: i64, hi: i64) -> i64 {
    if hi <= lo {
        return lo;
    }
    gen_i64_inclusive(rng, lo, hi - 1)
}

/// Generate an i64 in [lo, hi] with 25% boundary bias.
pub fn gen_i64_inclusive<R: Rand>(rng: &mut R, lo: i64, hi: i64) -> i64 {
    if hi < lo {
        return lo;
    }
    if rand_below(rng, 4) == 0 {
        if let Some(v) = dict_draw(dictionary::get(), rng, |d, r| d.pick_i64(lo, hi, r)) {
            return v;
        }
        if let Some(v) = pick_interesting_i64(lo, hi, rng) {
            return v;
        }
    }
    let span = (hi as u64).wrapping_sub(lo as u64);
    lo.wrapping_add(rand_offset(rng, span) as i64)
}

/// Mutate a u64 value within [lo, hi).
/// It cannot give `u64::MAX`; [`mutate_u64_inclusive`] can.
pub fn mutate_u64<R: Rand>(val: &mut u64, lo: u64, hi: u64, rng: &mut R) {
    if hi <= lo {
        return;
    }
    mutate_u64_inclusive(val, lo, hi - 1, rng);
}

/// Mutate a u64 value within [lo, hi].
/// - 40% interesting values
/// - 30% arithmetic (+/-1, +/-small)
/// - 30% random in range
pub fn mutate_u64_inclusive<R: Rand>(val: &mut u64, lo: u64, hi: u64, rng: &mut R) {
    if hi < lo {
        return;
    }
    let choice = rand_below(rng, 100);
    if choice < 40 {
        // Interesting value (zero-alloc)
        if let Some(v) = dict_draw(dictionary::get(), rng, |d, r| d.pick_u64(lo, hi, r)) {
            *val = v;
        } else if let Some(v) = pick_interesting_u64(lo, hi, rng) {
            *val = v;
        } else {
            *val = lo + rand_offset(rng, hi - lo);
        }
    } else if choice < 70 {
        // Arithmetic mutation
        let delta_choices: &[i64] = &[-1, 1, -2, 2, -4, 4, -8, 8, -16, 16, -32, 32];
        let idx = rand_below(rng, delta_choices.len());
        let delta = delta_choices[idx];
        let new_val = (*val as i128 + delta as i128).clamp(lo as i128, hi as i128) as u64;
        *val = new_val;
    } else {
        // Random in range
        *val = lo + rand_offset(rng, hi - lo);
    }
}

/// Mutate a usize value within [lo, hi).
pub fn mutate_usize<R: Rand>(val: &mut usize, lo: usize, hi: usize, rng: &mut R) {
    let mut v64 = *val as u64;
    mutate_u64(&mut v64, lo as u64, hi as u64, rng);
    *val = v64 as usize;
}

/// Mutate a usize value within [lo, hi].
pub fn mutate_usize_inclusive<R: Rand>(val: &mut usize, lo: usize, hi: usize, rng: &mut R) {
    let mut v64 = *val as u64;
    mutate_u64_inclusive(&mut v64, lo as u64, hi as u64, rng);
    *val = v64 as usize;
}

/// Mutate a bool value (flip with some probability).
pub fn mutate_bool<R: Rand>(val: &mut bool, rng: &mut R) {
    // 50% chance to flip
    if rand_below(rng, 2) == 0 {
        *val = !*val;
    }
}

/// Pick a random interesting i64 value in [lo, hi] without heap allocation.
#[inline]
fn pick_interesting_i64<R: Rand>(lo: i64, hi: i64, rng: &mut R) -> Option<i64> {
    let candidates: [i64; 7] = [lo, hi, 0, 1, -1, lo / 2, hi / 2];
    let mut count = 0u32;
    for &v in &candidates {
        if v >= lo && v <= hi {
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    let target = rand_below(rng, count as usize) as u32;
    let mut seen = 0u32;
    for &v in &candidates {
        if v >= lo && v <= hi {
            if seen == target {
                return Some(v);
            }
            seen += 1;
        }
    }
    None
}

/// Mutate an i64 value within [lo, hi).
/// It cannot give `i64::MAX`; [`mutate_i64_inclusive`] can.
pub fn mutate_i64<R: Rand>(val: &mut i64, lo: i64, hi: i64, rng: &mut R) {
    if hi <= lo {
        return;
    }
    mutate_i64_inclusive(val, lo, hi - 1, rng);
}

/// Mutate an i64 value within [lo, hi].
pub fn mutate_i64_inclusive<R: Rand>(val: &mut i64, lo: i64, hi: i64, rng: &mut R) {
    if hi < lo {
        return;
    }
    // Compute the span as u64 to avoid signed overflow (e.g., lo=i64::MIN, hi=0)
    let span = (hi as u64).wrapping_sub(lo as u64);
    let choice = rand_below(rng, 100);
    if choice < 40 {
        // Boundary values (zero-alloc)
        if let Some(v) = dict_draw(dictionary::get(), rng, |d, r| d.pick_i64(lo, hi, r)) {
            *val = v;
        } else if let Some(v) = pick_interesting_i64(lo, hi, rng) {
            *val = v;
        } else {
            *val = lo.wrapping_add(rand_offset(rng, span) as i64);
        }
    } else if choice < 70 {
        let delta_choices: &[i64] = &[-1, 1, -2, 2, -4, 4, -8, 8];
        let idx = rand_below(rng, delta_choices.len());
        let delta = delta_choices[idx];
        *val = (*val as i128 + delta as i128).clamp(lo as i128, hi as i128) as i64;
    } else {
        *val = lo.wrapping_add(rand_offset(rng, span) as i64);
    }
}

/// Generate a random u128 in [lo, hi) using LibAFL's Rand trait.
pub fn gen_range_u128<R: Rand>(rng: &mut R, lo: u128, hi: u128) -> u128 {
    if hi <= lo {
        return lo;
    }
    let range = hi - lo;
    let raw = ((rng.next() as u128) << 64) | (rng.next() as u128);
    lo + (raw % range)
}

/// Pick a random interesting u128 value in [lo, hi) without heap allocation.
#[inline]
fn pick_interesting_u128<R: Rand>(lo: u128, hi: u128, rng: &mut R) -> Option<u128> {
    const STATIC_CANDIDATES: [u128; 15] = [
        0,
        1,
        2,
        u128::MAX,
        u128::MAX / 2,
        1 << 8,
        1 << 16,
        1 << 32,
        1 << 64,
        (1u128 << 8) - 1,
        (1u128 << 16) - 1,
        (1u128 << 32) - 1,
        (1u128 << 64) - 1,
        u64::MAX as u128,
        (u64::MAX as u128) + 1,
    ];
    let dynamic: [u128; 2] = [lo, hi.saturating_sub(1)];

    let mut count = 0u32;
    for &v in &STATIC_CANDIDATES {
        if v >= lo && v < hi {
            count += 1;
        }
    }
    for &v in &dynamic {
        if v >= lo && v < hi {
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }

    let target = rand_below(rng, count as usize) as u32;
    let mut seen = 0u32;
    for &v in STATIC_CANDIDATES.iter().chain(&dynamic) {
        if v >= lo && v < hi {
            if seen == target {
                return Some(v);
            }
            seen += 1;
        }
    }
    None
}

/// Generate a u128 in [lo, hi) with 25% boundary bias.
pub fn gen_u128<R: Rand>(rng: &mut R, lo: u128, hi: u128) -> u128 {
    if hi <= lo {
        return lo;
    }
    if rand_below(rng, 4) == 0 {
        if let Some(v) = pick_interesting_u128(lo, hi, rng) {
            return v;
        }
    }
    gen_range_u128(rng, lo, hi)
}

/// Generate an i128 in [lo, hi) with 25% boundary bias.
pub fn gen_i128<R: Rand>(rng: &mut R, lo: i128, hi: i128) -> i128 {
    if hi <= lo {
        return lo;
    }
    if rand_below(rng, 4) == 0 {
        let candidates: [i128; 7] = [lo, hi - 1, 0, 1, -1, lo / 2, (hi - 1) / 2];
        let mut count = 0u32;
        for &v in &candidates {
            if v >= lo && v < hi {
                count += 1;
            }
        }
        if count > 0 {
            let target = rand_below(rng, count as usize) as u32;
            let mut seen = 0u32;
            for &v in &candidates {
                if v >= lo && v < hi {
                    if seen == target {
                        return v;
                    }
                    seen += 1;
                }
            }
        }
    }
    let range = (hi as u128).wrapping_sub(lo as u128);
    let raw = ((rng.next() as u128) << 64) | (rng.next() as u128);
    lo.wrapping_add((raw % range) as i128)
}

/// Mutate a u128 value within [lo, hi).
/// - 40% interesting values
/// - 30% arithmetic (+/-1, +/-small)
/// - 30% random in range
pub fn mutate_u128<R: Rand>(val: &mut u128, lo: u128, hi: u128, rng: &mut R) {
    if hi <= lo {
        return;
    }
    let choice = rand_below(rng, 100);
    if choice < 40 {
        if let Some(v) = pick_interesting_u128(lo, hi, rng) {
            *val = v;
        } else {
            *val = gen_range_u128(rng, lo, hi);
        }
    } else if choice < 70 {
        // Arithmetic mutation — stay in u128 space to avoid i128 wrapping
        // when val or lo/hi are in the upper half of u128 (> i128::MAX).
        let delta_abs_choices: &[u128] = &[1, 2, 4, 8, 16, 32];
        let idx = rand_below(rng, delta_abs_choices.len());
        let delta_abs = delta_abs_choices[idx];
        let max_val = hi - 1;
        if rand_below(rng, 2) == 0 {
            // Subtract
            *val = val.saturating_sub(delta_abs).max(lo);
        } else {
            // Add
            *val = val.saturating_add(delta_abs).min(max_val);
        }
        // Clamp into [lo, hi) in case val started outside the range
        *val = (*val).max(lo).min(max_val);
    } else {
        *val = gen_range_u128(rng, lo, hi);
    }
}

/// Mutate an i128 value within [lo, hi).
pub fn mutate_i128<R: Rand>(val: &mut i128, lo: i128, hi: i128, rng: &mut R) {
    if hi <= lo {
        return;
    }
    let range = (hi as u128).wrapping_sub(lo as u128);
    let choice = rand_below(rng, 100);
    if choice < 40 {
        let candidates: [i128; 7] = [lo, hi - 1, 0, 1, -1, lo / 2, (hi - 1) / 2];
        let mut count = 0u32;
        for &v in &candidates {
            if v >= lo && v < hi {
                count += 1;
            }
        }
        if count > 0 {
            let target = rand_below(rng, count as usize) as u32;
            let mut seen = 0u32;
            for &v in &candidates {
                if v >= lo && v < hi {
                    if seen == target {
                        *val = v;
                        return;
                    }
                    seen += 1;
                }
            }
        }
        let raw = ((rng.next() as u128) << 64) | (rng.next() as u128);
        *val = lo.wrapping_add((raw % range) as i128);
    } else if choice < 70 {
        let delta_choices: &[i64] = &[-1, 1, -2, 2, -4, 4, -8, 8];
        let idx = rand_below(rng, delta_choices.len());
        let delta = delta_choices[idx] as i128;
        *val = val.saturating_add(delta).max(lo).min(hi - 1);
    } else {
        let raw = ((rng.next() as u128) << 64) | (rng.next() as u128);
        *val = lo.wrapping_add((raw % range) as i128);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;

    #[test]
    fn inclusive_bounds_reach_the_type_maximum() {
        let mut rng = StdRand::with_seed(3);
        let (mut u, mut i) = (0u64, 0i64);
        let (mut mutated_u, mut mutated_i) = (false, false);
        for _ in 0..10_000 {
            mutate_u64_inclusive(&mut u, 0, u64::MAX, &mut rng);
            mutate_i64_inclusive(&mut i, i64::MIN, i64::MAX, &mut rng);
            mutated_u |= u == u64::MAX;
            mutated_i |= i == i64::MAX;
        }
        assert!(mutated_u && mutated_i);
        assert!((0..10_000).any(|_| gen_u64_inclusive(&mut rng, 0, u64::MAX) == u64::MAX));
        assert!((0..10_000).any(|_| gen_i64_inclusive(&mut rng, i64::MIN, i64::MAX) == i64::MAX));
        assert!((0..10_000).any(|_| gen_usize_inclusive(&mut rng, 0, usize::MAX) == usize::MAX));
    }

    #[test]
    fn inclusive_bounds_keep_to_the_range() {
        let mut rng = StdRand::with_seed(4);
        for (lo, hi) in [(5, 5), (10, 13), (u64::MAX - 2, u64::MAX)] {
            let mut v = lo;
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..2_000 {
                seen.insert(gen_u64_inclusive(&mut rng, lo, hi));
                mutate_u64_inclusive(&mut v, lo, hi, &mut rng);
                seen.insert(v);
            }
            assert_eq!(seen, (lo..=hi).collect(), "each value of {lo}..={hi}");
        }
        for (lo, hi) in [(-2, 1), (i64::MAX - 1, i64::MAX), (i64::MIN, i64::MIN + 1)] {
            let mut v = lo;
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..2_000 {
                seen.insert(gen_i64_inclusive(&mut rng, lo, hi));
                mutate_i64_inclusive(&mut v, lo, hi, &mut rng);
                seen.insert(v);
            }
            assert_eq!(seen, (lo..=hi).collect(), "each value of {lo}..={hi}");
        }
    }

    #[test]
    fn no_dictionary_no_rng_draw() {
        let mut rng = StdRand::with_seed(9);
        let mut twin = rng;
        assert_eq!(dict_draw(None, &mut rng, |_, _| Some(5)), None);
        assert_eq!(rng.next(), twin.next());
    }
}
