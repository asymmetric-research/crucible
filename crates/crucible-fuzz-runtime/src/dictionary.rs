//! Auto-dictionary: values the target compares against, for the integer mutator.
//!
//! Off unless `FUZZ_DICT` is set. Then the harness seeds it once with the comparison constants of
//! the loaded programs, after `setup()` and before any worker starts, and `gen_*`/`mutate_*` draw
//! from it (see `dict_draw`). After the seed it is read-only, so readers take no lock.

use libafl_bolts::rands::Rand;
use std::sync::OnceLock;

use crate::mutators::primitives::rand_below;

/// The seeded values, sorted as `u64` for unsigned parameters and as `i64` for signed ones.
pub struct Dictionary {
    unsigned: Vec<u64>,
    signed: Vec<i64>,
}

static DICTIONARY: OnceLock<Dictionary> = OnceLock::new();

/// Whether the dictionary is on (`FUZZ_DICT` is set). Read once.
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("FUZZ_DICT").is_some())
}

/// Set the dictionary. Only the first call has an effect.
pub fn seed(values: impl IntoIterator<Item = u64>) {
    DICTIONARY.get_or_init(|| Dictionary::new(values));
}

/// The dictionary, if a seed put at least one value in it.
pub fn get() -> Option<&'static Dictionary> {
    DICTIONARY.get().filter(|d| !d.unsigned.is_empty())
}

impl Dictionary {
    /// The distinct values, sorted once as `u64` and once as signed numbers (`signed_readings`).
    pub fn new(values: impl IntoIterator<Item = u64>) -> Self {
        let mut unsigned: Vec<u64> = values.into_iter().collect();
        unsigned.sort_unstable();
        unsigned.dedup();
        let mut signed: Vec<i64> = unsigned.iter().copied().flat_map(signed_readings).collect();
        signed.sort_unstable();
        signed.dedup();
        Dictionary { unsigned, signed }
    }

    /// A value in `[lo, hi]`, or None.
    pub fn pick_u64<R: Rand>(&self, lo: u64, hi: u64, rng: &mut R) -> Option<u64> {
        pick(&self.unsigned, lo, hi, rng)
    }

    /// A signed reading in `[lo, hi]`, or None.
    pub fn pick_i64<R: Rand>(&self, lo: i64, hi: i64, rng: &mut R) -> Option<i64> {
        pick(&self.signed, lo, hi, rng)
    }
}

/// Find the values in `[lo, hi]` by binary search and take one with one RNG draw, so the same
/// seed gives the same picks.
fn pick<T: Copy + Ord, R: Rand>(sorted: &[T], lo: T, hi: T, rng: &mut R) -> Option<T> {
    let from = sorted.partition_point(|&v| v < lo);
    let to = sorted.partition_point(|&v| v <= hi);
    (from < to).then(|| sorted[from + rand_below(rng, to - from)])
}

/// `v` as an `i64` and, if it fits in 8, 16 or 32 bits, as a signed number of that width. A program
/// can load a narrow signed field without sign extension and compare it with the bit pattern: for
/// an `i8`, `-7` as `0xf9`.
fn signed_readings(v: u64) -> impl Iterator<Item = i64> {
    [
        Some(v as i64),
        u8::try_from(v).ok().map(|n| n as i8 as i64),
        u16::try_from(v).ok().map(|n| n as i16 as i64),
        u32::try_from(v).ok().map(|n| n as i32 as i64),
    ]
    .into_iter()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;

    #[test]
    fn keeps_each_value_once_in_both_orders() {
        let d = Dictionary::new([42, u64::MAX, 7, 42]);
        assert_eq!(d.unsigned, [7, 42, u64::MAX]);
        assert_eq!(d.signed, [-1, 7, 42]);
    }

    #[test]
    fn picks_include_both_bounds() {
        let d = Dictionary::new([99, 100, 150, 200, 201]);
        let mut rng = StdRand::with_seed(2);
        let picks: std::collections::BTreeSet<u64> = (0..100)
            .map(|_| d.pick_u64(100, 200, &mut rng).unwrap())
            .collect();
        assert_eq!(picks, [100, 150, 200].into());
    }

    #[test]
    fn picks_the_type_maximum() {
        // `amount == u64::MAX` is a common "use the full balance" check.
        let d = Dictionary::new([u64::MAX, i64::MAX as u64]);
        let mut rng = StdRand::with_seed(2);
        assert_eq!(d.pick_u64(u64::MAX, u64::MAX, &mut rng), Some(u64::MAX));
        assert_eq!(d.pick_i64(i64::MAX, i64::MAX, &mut rng), Some(i64::MAX));
    }

    #[test]
    fn no_value_in_range_gives_none() {
        let d = Dictionary::new([100, 5_000]);
        assert_eq!(d.pick_u64(200, 300, &mut StdRand::with_seed(2)), None);
    }

    #[test]
    fn signed_picks_read_the_values_as_i64() {
        let d = Dictionary::new([100, (-5_000i64) as u64]);
        assert_eq!(
            d.pick_i64(-10_000, 0, &mut StdRand::with_seed(2)),
            Some(-5_000)
        );
    }

    #[test]
    fn narrow_values_also_give_their_signed_reading() {
        // -7 as an i8, -300 as an i16, -5000 as an i32. A value wider than 32 bits gives no
        // narrow reading: 0x1_0000_ffff does not give -1.
        let d = Dictionary::new([0xf9, 0xfed4, 0xffff_ec78, 0x1_0000_ffff]);
        assert_eq!(
            d.signed,
            [-5_000, -300, -7, 0xf9, 0xfed4, 0xffff_ec78, 0x1_0000_ffff]
        );
    }
}
