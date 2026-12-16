use std::{
    mem::transmute,
    num::NonZeroU8,
    ops::{Add, BitOr},
};

use serde::{Serialize, Serializer};

pub const MON_IDX: u8 = 0;
pub const TUE_IDX: u8 = 1;
pub const WED_IDX: u8 = 2;
pub const THU_IDX: u8 = 3;
pub const FRI_IDX: u8 = 4;
pub const SAT_IDX: u8 = 5;
pub const SUN_IDX: u8 = 6;

#[repr(u8)]
#[derive(Debug, PartialEq, PartialOrd, Clone, Copy, Serialize)]
pub enum WeekDay {
    Monday = 1 << MON_IDX,
    Tuesday = 1 << TUE_IDX,
    Wednesday = 1 << WED_IDX,
    Thursday = 1 << THU_IDX,
    Friday = 1 << FRI_IDX,
    Saturday = 1 << SAT_IDX,
    Sunday = 1 << SUN_IDX,
}

impl WeekDay {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "mon" | "monday" => Some(WeekDay::Monday),
            "tue" | "tuesday" => Some(WeekDay::Tuesday),
            "wed" | "wednesday" => Some(WeekDay::Wednesday),
            "thu" | "thursday" => Some(WeekDay::Thursday),
            "fri" | "friday" => Some(WeekDay::Friday),
            "sat" | "saturday" => Some(WeekDay::Saturday),
            "sun" | "sunday" => Some(WeekDay::Sunday),
            _ => None,
        }
    }
}

#[repr(transparent)]
#[derive(PartialEq, PartialOrd, Clone, Copy, Debug)]
pub struct MergedWeek(NonZeroU8);
impl Serialize for MergedWeek {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let iter = self.into_iter();

        serializer.collect_seq(iter)
    }
}

impl MergedWeek {
    pub const INTERNAL_NULL_INDICATOR: u8 = 1 << 7;

    #[inline(always)]
    pub const fn empty() -> Self {
        unsafe { Self(NonZeroU8::new_unchecked(Self::INTERNAL_NULL_INDICATOR)) }
    }

    #[inline(always)]
    pub const fn from_day(day: WeekDay) -> Self {
        unsafe { Self(NonZeroU8::new_unchecked(Self::INTERNAL_NULL_INDICATOR | (day as u8))) }
    }

    #[inline(always)]
    pub const fn contains(&self, day: WeekDay) -> bool {
        (day as u8 & self.0.get()) != 0
    }

    #[inline(always)]
    pub fn union(self, rhs: Self) -> Self {
        MergedWeek(self.0 | rhs.0)
    }

    #[inline(always)]
    pub const fn append(&mut self, day: WeekDay) {
        unsafe { *self = MergedWeek(NonZeroU8::new_unchecked(self.0.get() | (day as u8))) }
    }

    #[inline(always)]
    pub fn extend(&mut self, rhs: Self) {
        *self = Self::union(*self, rhs);
    }

    #[inline(always)]
    pub const fn remove(&mut self, day: WeekDay) {
        self.0 = unsafe {
            NonZeroU8::new_unchecked(
                self.0.get() & (!(day as u8)) | MergedWeek::INTERNAL_NULL_INDICATOR,
            )
        };
    }

    #[inline(always)]
    pub const fn pop_one(&mut self) -> Option<WeekDay> {
        let idx = self.0.trailing_zeros();
        if idx < 7 {
            let day = unsafe { transmute::<_, WeekDay>(1u8 << idx) };
            self.remove(day);
            return Some(day);
        }
        None
    }

    #[inline(always)]
    pub const fn week_bits(&self) -> u8 {
        self.0.get() & 0x7F
    }

    #[inline(always)]
    pub const fn n_days(&self) -> u8 {
        self.week_bits().count_ones() as _
    }

    pub fn expand_weekday_range(start: WeekDay, end: WeekDay) -> Self {
        let mut m_week = Self::empty();
        let all_days = [
            WeekDay::Monday,
            WeekDay::Tuesday,
            WeekDay::Wednesday,
            WeekDay::Thursday,
            WeekDay::Friday,
            WeekDay::Saturday,
            WeekDay::Sunday,
        ];

        let start_idx = all_days.iter().position(|d| *d == start).unwrap_or(0);
        let end_idx = all_days.iter().position(|d| *d == end).unwrap_or(6);

        if start_idx <= end_idx {
            all_days[start_idx..=end_idx].iter().for_each(|d| m_week.append(*d));
        } else {
            // Wrap around (e.g., fri..mon)
            all_days[start_idx..].iter().for_each(|d| m_week.append(*d));
            all_days[..=end_idx].iter().for_each(|d| m_week.append(*d));
        }
        m_week
    }
}

impl Add for WeekDay {
    type Output = MergedWeek;
    fn add(self, rhs: Self) -> Self::Output {
        unsafe {
            MergedWeek(NonZeroU8::new_unchecked(
                (self as u8) | (rhs as u8) | MergedWeek::INTERNAL_NULL_INDICATOR,
            ))
        }
    }
}

impl Add for MergedWeek {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        MergedWeek(self.0 | rhs.0)
    }
}

impl BitOr for WeekDay {
    type Output = MergedWeek;
    fn bitor(self, rhs: Self) -> Self::Output {
        unsafe {
            MergedWeek(NonZeroU8::new_unchecked(
                (self as u8) | (rhs as u8) | MergedWeek::INTERNAL_NULL_INDICATOR,
            ))
        }
    }
}

impl Iterator for MergedWeek {
    type Item = WeekDay;

    fn next(&mut self) -> Option<Self::Item> {
        self.pop_one()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty() {
        let week = MergedWeek::empty();

        assert_eq!(week.week_bits(), 0);
        assert_eq!(week.n_days(), 0);

        assert!(!week.contains(WeekDay::Monday));
        assert!(!week.contains(WeekDay::Sunday));
    }

    #[test]
    fn test_from_day() {
        let week = MergedWeek::from_day(WeekDay::Wednesday);

        assert!(week.contains(WeekDay::Wednesday));
        assert!(!week.contains(WeekDay::Monday));

        assert_eq!(week.week_bits(), WeekDay::Wednesday as u8);
        assert_eq!(week.n_days(), 1);
    }

    #[test]
    fn test_add_weekdays() {
        let week = WeekDay::Monday + WeekDay::Friday;

        assert!(week.contains(WeekDay::Monday));
        assert!(week.contains(WeekDay::Friday));

        assert!(!week.contains(WeekDay::Tuesday));

        assert_eq!(week.n_days(), 2);
    }

    #[test]
    fn test_bitor_weekdays() {
        let week = WeekDay::Tuesday | WeekDay::Sunday;

        assert!(week.contains(WeekDay::Tuesday));
        assert!(week.contains(WeekDay::Sunday));

        assert!(!week.contains(WeekDay::Wednesday));

        assert_eq!(week.n_days(), 2);
    }

    #[test]
    fn test_union() {
        let lhs = WeekDay::Monday | WeekDay::Tuesday;
        let rhs = WeekDay::Friday | WeekDay::Sunday;

        let merged = lhs.union(rhs);

        assert!(merged.contains(WeekDay::Monday));
        assert!(merged.contains(WeekDay::Tuesday));
        assert!(merged.contains(WeekDay::Friday));
        assert!(merged.contains(WeekDay::Sunday));

        assert_eq!(merged.n_days(), 4);
    }

    #[test]
    fn test_remove() {
        let mut week = WeekDay::Monday | WeekDay::Wednesday;

        week.remove(WeekDay::Monday);

        assert!(!week.contains(WeekDay::Monday));
        assert!(week.contains(WeekDay::Wednesday));

        assert_eq!(week.n_days(), 1);
    }

    #[test]
    fn test_remove_last_day() {
        let mut week = MergedWeek::from_day(WeekDay::Saturday);

        week.remove(WeekDay::Saturday);

        assert_eq!(week.week_bits(), 0);
        assert_eq!(week.n_days(), 0);

        assert!(!week.contains(WeekDay::Saturday));
    }

    #[test]
    fn test_pop_one_single() {
        let mut week = MergedWeek::from_day(WeekDay::Thursday);

        let day = week.pop_one();

        assert_eq!(day, Some(WeekDay::Thursday));

        assert_eq!(week.week_bits(), 0);
        assert_eq!(week.n_days(), 0);
    }

    #[test]
    fn test_pop_one_multiple() {
        let mut week = WeekDay::Monday | WeekDay::Wednesday;
        week.append(WeekDay::Friday);

        assert_eq!(week.pop_one(), Some(WeekDay::Monday));
        assert_eq!(week.pop_one(), Some(WeekDay::Wednesday));
        assert_eq!(week.pop_one(), Some(WeekDay::Friday));

        assert_eq!(week.pop_one(), None);

        assert_eq!(week.n_days(), 0);
    }

    #[test]
    fn test_iterator() {
        let mut week = WeekDay::Tuesday | WeekDay::Thursday;
        week.append(WeekDay::Sunday);

        let collected: Vec<_> = week.collect();

        assert_eq!(collected, vec![WeekDay::Tuesday, WeekDay::Thursday, WeekDay::Sunday]);
    }

    #[test]
    fn test_internal_null_indicator_preserved() {
        let mut week = MergedWeek::empty();

        week.remove(WeekDay::Monday);

        assert_eq!(week.0.get(), MergedWeek::INTERNAL_NULL_INDICATOR);
    }

    #[test]
    fn test_all_days() {
        let mut week = (WeekDay::Monday | WeekDay::Tuesday)
            .union(WeekDay::Wednesday | WeekDay::Thursday)
            .union(WeekDay::Friday | WeekDay::Saturday);
        week.append(WeekDay::Sunday);

        assert_eq!(week.n_days(), 7);

        for _ in 0..7 {
            assert!(week.pop_one().is_some());
        }

        assert_eq!(week.pop_one(), None);
        assert_eq!(week.n_days(), 0);
    }
}
