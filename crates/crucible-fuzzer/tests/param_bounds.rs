//! The values that a `#[fuzz_fixture]` action parameter can take, through the generated code.
//!
//! A value goes from the mutator to the action in three steps: generate or mutate, serialize and
//! deserialize (the corpus holds bytes), and `constrain_in_place`. Each test runs all of them, so
//! it sees what the action sees.

use crucible_fuzzer::*;
use std::collections::BTreeSet;

const MIN_AMOUNT: u64 = 10_000;
const MAX_AMOUNT: u64 = 5_000_000_000;

#[derive(Clone)]
#[allow(dead_code)]
struct Bounds {
    ctx: TestContext,
}

#[fuzz_fixture]
#[allow(dead_code, unused_variables)]
impl Bounds {
    pub fn setup() -> Self {
        Self {
            ctx: TestContext::new(),
        }
    }
    // No range: all of the type.
    pub fn action_plain(&mut self, u: u64, i: i64, n: usize, b: u8, s: i8) {}
    pub fn action_list(&mut self, v: Vec<u64>) {}
    pub fn action_optional(&mut self, v: Option<u64>, n: Option<usize>, b: Option<u8>) {}
    // Inclusive ranges that end at the maximum of the type.
    pub fn action_full(
        &mut self,
        #[range(0..=u64::MAX)] path: u64,
        #[range(0..=18446744073709551615)] literal: u64,
        #[range(i64::MIN..=i64::MAX)] signed: i64,
        #[range(0..=255)] small: u8,
        #[range(0..256)] small_exclusive: u8,
    ) {
    }
    pub fn action_optional_full(&mut self, #[range(0..=u64::MAX)] v: Option<u64>) {}
    // Ranges that do not start at 0.
    pub fn action_offset(
        &mut self,
        #[range(1..=1_000_000_000)] literal: u64,
        #[range(MIN_AMOUNT..MAX_AMOUNT)] constant: u64,
        #[range(-100..100)] signed: i64,
        #[range(5..=9)] optional: Option<u32>,
        #[range(5..=9)] list: Vec<u16>,
    ) {
    }
    pub fn action_exclusive(&mut self, #[range(0..u64::MAX)] v: u64) {}
}

use __bounds_fuzz::BoundsActions as Actions;

/// `n` values of the variant `name`: a new one and then mutations of it, as the fuzzer makes them.
fn values(name: &str, n: usize, mut check: impl FnMut(&Actions)) {
    let mut rng = StdRand::with_seed(7);
    let idx = (0..Actions::variant_count())
        .find(|&i| FuzzAction::action_name(&Actions::random_variant(i, &mut rng)) == name)
        .unwrap();
    let mut action = Actions::random_variant(idx, &mut rng);
    for i in 0..n {
        if i % 4 == 0 {
            action = Actions::random_variant(idx, &mut rng);
        } else {
            action.mutate(&mut rng);
        }
        check(&action);
    }
}

/// What the action gets for `action`: its bytes, decoded and constrained.
fn received(action: &Actions) -> Actions {
    let mut bytes = Vec::new();
    action.serialize_fields(&mut bytes);
    let mut decoded =
        Actions::deserialize_fields(action.variant_index(), &bytes, &mut 0).expect("decodes");
    decoded.constrain_in_place();
    decoded
}

#[test]
fn the_action_gets_the_value_that_the_mutator_picked() {
    for name in [
        "plain",
        "list",
        "optional",
        "full",
        "optional_full",
        "offset",
        "exclusive",
    ] {
        values(name, 20_000, |a| {
            assert_eq!(format!("{:?}", received(a)), format!("{a:?}"));
        });
    }
}

#[test]
fn parameters_without_a_range_reach_the_type_maximum() {
    let mut seen = [false; 6];
    values("plain", 20_000, |a| {
        let Actions::Plain { u, i, n, b, s } = received(a) else {
            unreachable!()
        };
        seen[0] |= u == u64::MAX;
        seen[1] |= i == i64::MAX;
        seen[2] |= n == usize::MAX;
        seen[3] |= b == u8::MAX;
        seen[4] |= s == i8::MAX;
    });
    values("list", 20_000, |a| {
        let Actions::List { v } = received(a) else {
            unreachable!()
        };
        seen[5] |= v.contains(&u64::MAX);
    });
    assert_eq!(seen, [true; 6], "u64, i64, usize, u8, i8, Vec<u64>");
}

#[test]
fn inclusive_ranges_reach_the_type_maximum() {
    let mut seen = [false; 5];
    let mut distinct = BTreeSet::new();
    values("full", 20_000, |a| {
        let Actions::Full {
            path,
            literal,
            signed,
            small,
            small_exclusive,
        } = received(a)
        else {
            unreachable!()
        };
        seen[0] |= path == u64::MAX;
        seen[1] |= literal == u64::MAX;
        seen[2] |= signed == i64::MAX;
        seen[3] |= small == u8::MAX;
        seen[4] |= small_exclusive == u8::MAX;
        distinct.insert(path);
    });
    assert_eq!(seen, [true; 5]);
    // `0..=u64::MAX` gave only 0 when `end + 1` wrapped.
    assert!(distinct.len() > 1_000, "{} values", distinct.len());
}

#[test]
fn an_optional_parameter_does_not_turn_the_maximum_into_none() {
    // `None` is stored as `u64::MAX`, so `Some(u64::MAX)` would decode as `None`.
    let (mut some, mut none) = (0, 0);
    for name in ["optional", "optional_full"] {
        values(name, 20_000, |a| {
            let v = match a {
                Actions::Optional { v, n, .. } => {
                    assert_ne!(*n, Some(usize::MAX));
                    *v
                }
                Actions::OptionalFull { v } => *v,
                _ => unreachable!(),
            };
            assert_ne!(v, Some(u64::MAX));
            match v {
                Some(_) => some += 1,
                None => none += 1,
            }
        });
    }
    assert!(some > 1_000 && none > 1_000, "{some} Some, {none} None");
}

#[test]
fn an_exclusive_range_excludes_its_end() {
    let mut largest = 0;
    values("exclusive", 20_000, |a| {
        let Actions::Exclusive { v } = received(a) else {
            unreachable!()
        };
        largest = largest.max(v);
    });
    assert_eq!(largest, u64::MAX - 1);
}

#[test]
fn values_from_elsewhere_still_wrap_into_the_range() {
    // Such as a corpus from before the range changed.
    let offset = |literal, constant, signed, small: u32| {
        let a = Actions::Offset {
            literal,
            constant,
            signed,
            optional: Some(small),
            list: vec![small as u16, 7],
        };
        let Actions::Offset {
            literal,
            constant,
            signed,
            optional,
            list,
        } = received(&a)
        else {
            unreachable!()
        };
        (literal, constant, signed, optional, list)
    };
    // start + (value mod size), and 7 is in `5..=9` already.
    assert_eq!(
        offset(0, 0, 150, 0),
        (1, MIN_AMOUNT, 50, Some(5), vec![5, 7])
    );
    assert_eq!(
        offset(1_000_000_001, MAX_AMOUNT, -150, 12),
        (2, MIN_AMOUNT + 10_000, -50, Some(7), vec![7, 7])
    );
    for v in [0, 1, 4, 10, 11, u64::MAX / 3, u64::MAX] {
        for s in [i64::MIN, -101, 100, i64::MAX] {
            let (literal, constant, signed, optional, list) = offset(v, v, s, v as u32);
            assert!((1..=1_000_000_000).contains(&literal));
            assert!((MIN_AMOUNT..MAX_AMOUNT).contains(&constant));
            assert!((-100..100).contains(&signed), "{s} gave {signed}");
            assert!((5..=9).contains(&optional.unwrap()));
            assert!(list.iter().all(|e| (5..=9).contains(e)));
        }
    }
}
