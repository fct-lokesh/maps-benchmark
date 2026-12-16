//! # Comparison Mask Logic
//!
//! This module implements compact branchless-style comparison evaluation using
//! bitmasks.
//!
//! Primitive comparison relations are encoded into individual bits:
//!
//! - `Eq` => `001`
//! - `Gt` => `010`
//! - `Lt` => `100`
//! - `Ne` => `1000`
//!
//! Compound operations are derived from primitive relations:
//!
//! - `Gte` => `Eq | Gt`
//! - `Lte` => `Eq | Lt`
//!
//! During evaluation, primitive comparison results are computed once and packed
//! into a small bitmask.
//!
//! Example:
//!
//! ```text
//! src = 5
//! target = 3
//!
//! Eq = 0
//! Gt = 1
//! Lt = 0
//! Ne = 1
//! Result Mask = 1010
//! ```
//!
//! The requested comparison operation is then checked using a bitwise AND:
//!
//! ```text
//! (cond & result) != 0
//! ```
//!
//! Example:
//!
//! ```text
//! cond   = Gte = 0011
//! result =       1010
//!
//! 0011 & 1010 => 0010 != 0
//! ```
//!
//! This structure avoids recomputing compound comparison relations while keeping
//! predicate evaluation compact and composable.
//!
//! Suitable for:
//!
//! - Predicate evaluation systems
//! - Filtering pipelines
//! - Query engines
//! - Branch-sensitive hot paths
//!
//! Floating-point `NaN` behavior follows standard `PartialOrd` semantics where
//! all comparisons return `false`.

use serde::{Deserialize, Serialize};

pub const EQ_IDX: u8 = 0;
pub const GT_IDX: u8 = 1;
pub const LT_IDX: u8 = 2;
pub const NE_IDX: u8 = 3;
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum CmpOp {
    Eq = 1 << EQ_IDX,
    Gt = 1 << GT_IDX,
    Lt = 1 << LT_IDX,
    Gte = (1 << EQ_IDX) | (1 << GT_IDX),
    Lte = (1 << EQ_IDX) | (1 << LT_IDX),
    Ne = 1 << NE_IDX,
}

pub trait CompareExt: PartialOrd + Copy {
    #[inline(always)]
    fn cmp_expr(&self, target: Self, cond: CmpOp) -> bool {
        let src = *self;
        let mut result = 0u8;
        result |= ((src == target) as u8) << EQ_IDX;
        result |= ((!result) & 1) << NE_IDX;
        result |= ((src > target) as u8) << GT_IDX;
        result |= ((src < target) as u8) << LT_IDX;
        ((cond as u8) & result) > 0
    }
}
impl CompareExt for u8 {}
impl CompareExt for i8 {}
impl CompareExt for u16 {}
impl CompareExt for i16 {}
impl CompareExt for u32 {}
impl CompareExt for i32 {}
impl CompareExt for u64 {}
impl CompareExt for i64 {}
impl CompareExt for f32 {}
impl CompareExt for f64 {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_u8_eq() {
        assert!(5u8.cmp_expr(5, CmpOp::Eq));
        assert!(!5u8.cmp_expr(4, CmpOp::Eq));
    }

    #[test]
    fn test_u8_gt() {
        assert!(5u8.cmp_expr(4, CmpOp::Gt));
        assert!(!4u8.cmp_expr(5, CmpOp::Gt));
        assert!(!5u8.cmp_expr(5, CmpOp::Gt));
    }

    #[test]
    fn test_u8_lt() {
        assert!(4u8.cmp_expr(5, CmpOp::Lt));
        assert!(!5u8.cmp_expr(4, CmpOp::Lt));
        assert!(!5u8.cmp_expr(5, CmpOp::Lt));
    }

    #[test]
    fn test_u8_gte() {
        assert!(5u8.cmp_expr(5, CmpOp::Gte));
        assert!(6u8.cmp_expr(5, CmpOp::Gte));

        assert!(!4u8.cmp_expr(5, CmpOp::Gte));
    }

    #[test]
    fn test_u8_lte() {
        assert!(5u8.cmp_expr(5, CmpOp::Lte));
        assert!(4u8.cmp_expr(5, CmpOp::Lte));

        assert!(!6u8.cmp_expr(5, CmpOp::Lte));
    }

    #[test]
    fn test_i8_negative_values() {
        assert!((-1i8).cmp_expr(-2, CmpOp::Gt));
        assert!((-2i8).cmp_expr(-1, CmpOp::Lt));

        assert!((-5i8).cmp_expr(-5, CmpOp::Eq));

        assert!((-5i8).cmp_expr(-5, CmpOp::Gte));
        assert!((-5i8).cmp_expr(-5, CmpOp::Lte));
    }

    #[test]
    fn test_i8_min_max() {
        assert!(i8::MAX.cmp_expr(i8::MIN, CmpOp::Gt));
        assert!(i8::MIN.cmp_expr(i8::MAX, CmpOp::Lt));

        assert!(i8::MAX.cmp_expr(i8::MAX, CmpOp::Eq));
        assert!(i8::MIN.cmp_expr(i8::MIN, CmpOp::Eq));
    }

    #[test]
    fn exhaustive_u8_relationships_small_range() {
        for a in 0u8..=50 {
            for b in 0u8..=50 {
                assert_eq!(a.cmp_expr(b, CmpOp::Eq), a == b, "Eq failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Gt), a > b, "Gt failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Lt), a < b, "Lt failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Gte), a >= b, "Gte failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Lte), a <= b, "Lte failed for {a} {b}");
            }
        }
    }

    #[test]
    fn exhaustive_i8_relationships() {
        for a in -100i8..=100 {
            for b in -100i8..=100 {
                assert_eq!(a.cmp_expr(b, CmpOp::Eq), a == b, "Eq failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Gt), a > b, "Gt failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Lt), a < b, "Lt failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Gte), a >= b, "Gte failed for {a} {b}");

                assert_eq!(a.cmp_expr(b, CmpOp::Lte), a <= b, "Lte failed for {a} {b}");
            }
        }
    }

    #[test]
    fn test_float_normal_behavior() {
        assert!(5.0f32.cmp_expr(4.0, CmpOp::Gt));
        assert!(4.0f32.cmp_expr(5.0, CmpOp::Lt));
        assert!(5.0f32.cmp_expr(5.0, CmpOp::Eq));
    }

    #[test]
    fn test_float_nan_behavior() {
        let nan = f32::NAN;

        assert!(!nan.cmp_expr(5.0, CmpOp::Eq));
        assert!(!nan.cmp_expr(5.0, CmpOp::Gt));
        assert!(!nan.cmp_expr(5.0, CmpOp::Lt));
        assert!(!nan.cmp_expr(5.0, CmpOp::Gte));
        assert!(!nan.cmp_expr(5.0, CmpOp::Lte));

        assert!(!5.0f32.cmp_expr(nan, CmpOp::Eq));
        assert!(!5.0f32.cmp_expr(nan, CmpOp::Gt));
        assert!(!5.0f32.cmp_expr(nan, CmpOp::Lt));
    }

    #[test]
    fn test_only_one_primary_relation_can_exist() {
        for a in -50i8..=50 {
            for b in -50i8..=50 {
                let result = (((a == b) as u8) << EQ_IDX)
                    | (((a > b) as u8) << GT_IDX)
                    | (((a < b) as u8) << LT_IDX);

                let count = result.count_ones();

                assert_eq!(count, 1, "More than one relation active for {a} {b}");
            }
        }
    }

    #[test]
    fn test_cmp_masks_are_correct() {
        assert_eq!(CmpOp::Eq as u8, 0b001);
        assert_eq!(CmpOp::Gt as u8, 0b010);
        assert_eq!(CmpOp::Lt as u8, 0b100);

        assert_eq!(CmpOp::Gte as u8, 0b011);
        assert_eq!(CmpOp::Lte as u8, 0b101);
    }

    #[test]
    fn test_transitivity_examples() {
        assert!(10u8.cmp_expr(5, CmpOp::Gt));
        assert!(5u8.cmp_expr(1, CmpOp::Gt));
        assert!(10u8.cmp_expr(1, CmpOp::Gt));

        assert!(1u8.cmp_expr(5, CmpOp::Lt));
        assert!(5u8.cmp_expr(10, CmpOp::Lt));
        assert!(1u8.cmp_expr(10, CmpOp::Lt));
    }

    #[test]
    fn test_zero_behavior() {
        assert!(0u8.cmp_expr(0, CmpOp::Eq));
        assert!(0u8.cmp_expr(1, CmpOp::Lt));
        assert!(1u8.cmp_expr(0, CmpOp::Gt));
    }
    #[test]
    fn test_float_signed_zero() {
        assert!((-0.0f32).cmp_expr(0.0f32, CmpOp::Eq));
        assert!(0.0f32.cmp_expr(-0.0f32, CmpOp::Eq));
        assert!(!(-0.0f32).cmp_expr(0.0f32, CmpOp::Lt));
    }

    #[test]
    fn test_float_infinity() {
        let inf = f32::INFINITY;
        let neg_inf = f32::NEG_INFINITY;

        assert!(inf.cmp_expr(f32::MAX, CmpOp::Gt));
        assert!(neg_inf.cmp_expr(f32::MIN, CmpOp::Lt));
        assert!(inf.cmp_expr(inf, CmpOp::Eq));
        assert!(inf.cmp_expr(neg_inf, CmpOp::Gt));
    }

    #[test]
    fn test_ne_basic_integers() {
        // Unsigned
        assert!(10u8.cmp_expr(5, CmpOp::Ne), "10 != 5 should be true");
        assert!(!10u8.cmp_expr(10, CmpOp::Ne), "10 != 10 should be false");

        // Signed
        assert!((-5i32).cmp_expr(5, CmpOp::Ne), "-5 != 5 should be true");
        assert!(!(-5i32).cmp_expr(-5, CmpOp::Ne), "-5 != -5 should be false");
    }

    #[test]
    fn test_ne_boundaries() {
        // Min/Max limits
        assert!(i64::MAX.cmp_expr(i64::MIN, CmpOp::Ne), "MAX != MIN should be true");
        assert!(!i64::MAX.cmp_expr(i64::MAX, CmpOp::Ne), "MAX != MAX should be false");

        // Zeroes
        assert!(!0u32.cmp_expr(0, CmpOp::Ne), "0 != 0 should be false");
    }

    #[test]
    fn test_ne_floats_normal() {
        assert!(3.14f64.cmp_expr(2.71, CmpOp::Ne), "3.14 != 2.71 should be true");
        assert!(!3.14f64.cmp_expr(3.14, CmpOp::Ne), "3.14 != 3.14 should be false");
    }

    #[test]
    fn test_ne_floats_signed_zero() {
        // In standard IEEE 754, negative zero and positive zero are considered equal.
        // Therefore, -0.0 != 0.0 must evaluate to FALSE.
        assert!(!(-0.0f32).cmp_expr(0.0, CmpOp::Ne), "-0.0 != 0.0 should be false");
        assert!(!0.0f32.cmp_expr(-0.0, CmpOp::Ne), "0.0 != -0.0 should be false");
    }

    #[test]
    fn test_ne_floats_infinity() {
        let inf = f32::INFINITY;
        let neg_inf = f32::NEG_INFINITY;

        // Opposites are not equal
        assert!(inf.cmp_expr(neg_inf, CmpOp::Ne), "inf != -inf should be true");

        // Same infinities are equal (so Ne is false)
        assert!(!inf.cmp_expr(inf, CmpOp::Ne), "inf != inf should be false");
        assert!(!neg_inf.cmp_expr(neg_inf, CmpOp::Ne), "-inf != -inf should be false");
    }

    #[test]
    fn test_ne_floats_nan() {
        let nan = f32::NAN;

        // In standard IEEE 754, NaN is unordered and is NOT equal to anything.
        // Because it is never equal to anything, the NOT EQUAL (!=) operator must always return TRUE.
        assert!(nan.cmp_expr(5.0, CmpOp::Ne), "NaN != 5.0 must be true");
        assert!(5.0f32.cmp_expr(nan, CmpOp::Ne), "5.0 != NaN must be true");

        // Crucially, NaN is not even equal to itself.
        assert!(nan.cmp_expr(nan, CmpOp::Ne), "NaN != NaN must be true");
    }
}
