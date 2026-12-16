use std::{
    num::ParseIntError,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use chrono::{DateTime, FixedOffset};
use serde::{de::Visitor, Deserialize, Serialize};

use crate::collections::weeks::WeekDay;

#[derive(Debug, Hash, Clone, Copy, PartialEq, PartialOrd, Eq)]
#[repr(transparent)]
pub struct RuleId(pub u32);
impl RuleId {
    pub const fn null() -> Self {
        Self(0)
    }

    pub const fn is_null(&self) -> bool {
        self.0 == 0
    }
}

impl Serialize for RuleId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u32(self.0)
    }
}

struct RuleIdVisitor;
impl<'de> Visitor<'de> for RuleIdVisitor {
    type Value = RuleId;
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("Expecting U32")
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let value = u32::try_from(value).map_err(|_| E::custom("rule ID exceeds u32::MAX"))?;

        Ok(RuleId(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        let value = u32::try_from(value)
            .map_err(|_| E::custom("rule ID must be between 0 and u32::MAX"))?;

        Ok(RuleId(value))
    }
}
impl<'de> Deserialize<'de> for RuleId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_u32(RuleIdVisitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Hash, Eq, Ord)]
#[repr(transparent)]
pub struct GroupId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize)]
#[repr(transparent)]
pub struct ListId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize)]
#[repr(transparent)]
pub struct RegexId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Eq, Ord, Serialize)]
#[repr(transparent)]
pub struct EpochSec(pub u64);

impl EpochSec {
    /// Number of seconds in a single day.
    ///
    /// ```text
    /// 24 * 60 * 60 = 86400
    /// ```
    const SECONDS_IN_DAYS: u64 = 86400;

    /// Number of days in a week.
    const DAYS_IN_WEEK: u64 = 7;

    /// Number of seconds in a single hour.
    const SECONDS_IN_HOURS: u64 = 3600;

    /// Number of seconds in a single minute.
    const SECONDS_IN_MINUTES: u64 = 60;

    /// Number of hours in a day.
    const HOURS_IN_DAY: u64 = 24;

    /// Number of minutes in an hour.
    const MINUTES_IN_HOUR: u64 = 60;

    /// Units
    const MILLISECONDS_IN_SECOND: u64 = 1_000;
    const MICROSECONDS_IN_SECOND: u64 = 1_000_000;
    const NANOSECONDS_IN_SECOND: u64 = 1_000_000_000;

    /// coverage Units
    const MILLIS_THRESHOLD: u64 = 1_000_000_000_000;
    const MICROS_THRESHOLD: u64 = 1_000_000_000_000_000;
    const NANOS_THRESHOLD: u64 = 1_000_000_000_000_000_000;

    /// Weeks Starts from Thrusday as val 0 =  Thursday, January 1, 1970 at 12:00:00 AM UTC
    /// for more understanding refer:(https://en.wikipedia.org/wiki/Epoch_(computing))
    const WEEKS: [WeekDay; Self::DAYS_IN_WEEK as usize] = [
        WeekDay::Thursday,
        WeekDay::Friday,
        WeekDay::Saturday,
        WeekDay::Sunday,
        WeekDay::Monday,
        WeekDay::Tuesday,
        WeekDay::Wednesday,
    ];

    /// Returns the current Unix epoch timestamp in seconds.
    ///
    /// The returned value represents:
    ///
    /// ```text
    /// Seconds elapsed since:
    /// 1970-01-01 00:00:00 UTC
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if the system clock is earlier than the Unix epoch.
    ///
    /// This can theoretically occur due to:
    ///
    /// - clock drift
    /// - invalid system time configuration
    /// - VM/container clock rollback
    ///
    /// # Example
    ///
    /// ```rust
    /// let ts = EpochSec::now();
    ///
    /// println!("{:?}", ts);
    /// ```
    #[inline(always)]
    pub fn now() -> Self {
        let ts =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("Time went backwards").as_secs();

        Self(ts)
    }

    /// Computes the wrapping difference between two timestamps.
    ///
    /// This performs arithmetic using `u64::wrapping_sub`,
    /// meaning overflow wraps around instead of panicking.
    ///
    /// Useful in:
    ///
    /// - timer systems
    /// - elapsed duration tracking
    /// - overflow-safe timestamp comparisons
    /// - low-level runtime systems
    ///
    /// # Example
    ///
    /// ```rust
    /// let a = EpochSec(100);
    /// let b = EpochSec(50);
    ///
    /// assert_eq!(a.wrapping_diff(&b), 50);
    /// ```
    #[inline(always)]
    pub fn wrapping_diff(&self, rhs: &Self) -> u64 {
        self.0.wrapping_sub(rhs.0)
    }

    /// Returns the weekday corresponding to the timestamp.
    ///
    /// Weekday calculation is based on the Unix epoch:
    ///
    /// ```text
    /// 1970-01-01 => Thursday
    /// ```
    ///
    /// The implementation computes:
    ///
    /// ```text
    /// elapsed_days % 7
    /// ```
    ///
    /// and maps the result to the corresponding weekday.
    ///
    /// # Example
    ///
    /// ```rust
    /// let ts = EpochSec::now();
    ///
    /// println!("{:?}", ts.weekday());
    /// ```
    #[inline(always)]
    pub fn weekday(self) -> WeekDay {
        let week = (self.days() % Self::DAYS_IN_WEEK) as u8;

        Self::WEEKS[week as usize]
    }

    /// Returns the total number of elapsed days since the Unix epoch.
    ///
    ///    #[inline(always)]
    /// The calculation truncates partial days.
    ///
    /// # Example
    ///
    /// ```rust
    /// let ts = EpochSec(172800);
    ///
    /// assert_eq!(ts.days(), 2);
    /// ```
    #[inline(always)]
    pub fn days(self) -> u64 {
        self.0 / Self::SECONDS_IN_DAYS
    }

    #[inline(always)]
    pub fn absalute_diff(&self, rhs: &Self) -> u64 {
        // I got bored
        // Eat FiveStar Do Nothing!!!!!
        #[cfg(feature = "eat-five-star")]
        {
            let is_self_gt_mask = (-((self.0 > rhs.0) as i64)) as u64;
            (self.0.wrapping_sub(rhs.0) & is_self_gt_mask)
                | ((!is_self_gt_mask) & rhs.0.wrapping_sub(self.0))
        }

        #[cfg(not(feature = "eat-five-star"))]
        self.0.abs_diff(rhs.0)
    }

    /// Returns the total number of elapsed hours since the Unix epoch.
    ///
    /// The calculation truncates partial hours.
    ///
    /// # Example
    ///
    /// ```rust
    /// let ts = EpochSec(7200);
    /// assert_eq!(ts.hours(), 2);
    /// ```
    #[inline(always)]
    pub fn hours(self) -> u64 {
        self.0 / Self::SECONDS_IN_HOURS
    }

    /// Returns the total number of elapsed minutes since the Unix epoch.
    ///
    /// The calculation truncates partial minutes.
    ///
    /// # Example
    ///
    /// ```rust
    /// let ts = EpochSec(3600);
    /// assert_eq!(ts.minutes(), 60);
    /// ```
    #[inline(always)]
    pub fn minutes(self) -> u64 {
        self.0 / Self::SECONDS_IN_MINUTES
    }

    /// Returns the UTC hour of the day (0–23).
    #[inline(always)]
    pub fn hour(self) -> u8 {
        (self.hours() % Self::HOURS_IN_DAY) as u8
    }

    /// Returns the UTC minute of the hour (0–59).
    #[inline(always)]
    pub fn minute(self) -> u8 {
        (self.minutes() % Self::MINUTES_IN_HOUR) as u8
    }

    /// Returns the UTC second of the minute (0–59).
    #[inline(always)]
    pub fn second(self) -> u8 {
        (self.0 % Self::SECONDS_IN_MINUTES) as u8
    }

    /// Converts a Unix millisecond timestamp into epoch seconds.
    #[inline(always)]
    pub const fn from_millis(value: u64) -> Self {
        Self(value / Self::MILLISECONDS_IN_SECOND)
    }

    /// Converts a Unix microsecond timestamp into epoch seconds.
    #[inline(always)]
    pub const fn from_micros(value: u64) -> Self {
        Self(value / Self::MICROSECONDS_IN_SECOND)
    }

    /// Converts a Unix nanosecond timestamp into epoch seconds.
    #[inline(always)]
    pub const fn from_nanos(value: u64) -> Self {
        Self(value / Self::NANOSECONDS_IN_SECOND)
    }

    /// Automatically infers epoch precision based on its magnitude
    /// and normalizes the timestamp into epoch seconds.
    ///
    /// Intended for contemporary Unix timestamps.
    #[inline(always)]
    pub const fn from_auto(value: u64) -> Self {
        match value {
            v if v >= Self::NANOS_THRESHOLD => Self::from_nanos(v),
            v if v >= Self::MICROS_THRESHOLD => Self::from_micros(v),
            v if v >= Self::MILLIS_THRESHOLD => Self::from_millis(v),
            v => Self(v),
        }
    }
}

#[derive(Debug)]
pub enum EpochSecParseError {
    Int(ParseIntError),
    DateTime(chrono::ParseError),
}

impl From<ParseIntError> for EpochSecParseError {
    #[inline]
    fn from(err: ParseIntError) -> Self {
        Self::Int(err)
    }
}

impl From<chrono::ParseError> for EpochSecParseError {
    #[inline]
    fn from(err: chrono::ParseError) -> Self {
        Self::DateTime(err)
    }
}

impl FromStr for EpochSec {
    type Err = EpochSecParseError;

    /// Parses an [`EpochSec`] from:
    ///
    /// - raw Unix epoch seconds
    /// - RFC3339 / ISO-8601 datetime strings
    ///
    /// # Supported Formats
    ///
    /// ## Epoch Seconds
    ///
    /// ```text
    /// 1748343434
    /// ```
    ///
    /// ## ISO-8601 / RFC3339
    ///
    /// ```text
    /// 2026-05-12T15:59:06+0530
    /// 2026-05-12T15:59:06+05:30
    /// 2026-05-12T10:29:06Z
    /// ```
    ///
    /// # Example
    ///
    /// ```rust
    /// use std::str::FromStr;
    ///
    /// let ts = EpochSec::from_str("2026-05-12T15:59:06+0530").unwrap();
    ///
    /// println!("{:?}", ts);
    /// ```
    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();

        // Fast path for raw epoch seconds
        if let Ok(epoch) = u64::from_str(s) {
            return Ok(Self(epoch));
        }

        // RFC3339 with colon timezone
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return Ok(Self(dt.timestamp() as u64));
        }

        // RFC3339 without colon timezone (+0530)
        let dt = DateTime::<FixedOffset>::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z")?;

        Ok(Self(dt.timestamp() as u64))
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_now_returns_non_zero_timestamp() {
        let ts = EpochSec::now();

        assert!(ts.0 > 0);
    }

    #[test]
    fn test_now_is_monotonic_enough() {
        let ts1 = EpochSec::now();
        let ts2 = EpochSec::now();

        assert!(ts2 >= ts1);
    }

    #[test]
    fn test_days_zero() {
        let ts = EpochSec(0);

        assert_eq!(ts.days(), 0);
    }

    #[test]
    fn test_days_single_day() {
        let ts = EpochSec(86_400);

        assert_eq!(ts.days(), 1);
    }

    #[test]
    fn test_days_multiple_days() {
        let ts = EpochSec(86400 * 30);

        assert_eq!(ts.days(), 30);
    }

    #[test]
    fn test_days_truncates_partial_days() {
        let ts = EpochSec(86_400 + 123);

        assert_eq!(ts.days(), 1);
    }

    #[test]
    fn test_wrapping_diff_normal_case() {
        let lhs = EpochSec(100);
        let rhs = EpochSec(40);

        assert_eq!(lhs.wrapping_diff(&rhs), 60);
    }

    #[test]
    fn test_wrapping_diff_zero() {
        let lhs = EpochSec(500);
        let rhs = EpochSec(500);

        assert_eq!(lhs.wrapping_diff(&rhs), 0);
    }

    #[test]
    fn test_wrapping_diff_wraparound() {
        let lhs = EpochSec(0);
        let rhs = EpochSec(1);

        assert_eq!(lhs.wrapping_diff(&rhs), u64::MAX);
    }

    #[test]
    fn test_weekday_epoch_is_thursday() {
        let ts = EpochSec(0);

        assert_eq!(ts.weekday(), WeekDay::Thursday);
    }

    #[test]
    fn test_weekday_friday() {
        let ts = EpochSec(86_400);

        assert_eq!(ts.weekday(), WeekDay::Friday);
    }

    #[test]
    fn test_weekday_saturday() {
        let ts = EpochSec(86_400 * 2);

        assert_eq!(ts.weekday(), WeekDay::Saturday);
    }

    #[test]
    fn test_weekday_sunday() {
        let ts = EpochSec(86_400 * 3);

        assert_eq!(ts.weekday(), WeekDay::Sunday);
    }

    #[test]
    fn test_weekday_monday() {
        let ts = EpochSec(86_400 * 4);

        assert_eq!(ts.weekday(), WeekDay::Monday);
    }

    #[test]
    fn test_weekday_tuesday() {
        let ts = EpochSec(86_400 * 5);

        assert_eq!(ts.weekday(), WeekDay::Tuesday);
    }

    #[test]
    fn test_weekday_wednesday() {
        let ts = EpochSec(86_400 * 6);

        assert_eq!(ts.weekday(), WeekDay::Wednesday);
    }

    #[test]
    fn test_weekday_wraps_back_to_thursday() {
        let ts = EpochSec(86_400 * 7);

        assert_eq!(ts.weekday(), WeekDay::Thursday);
    }

    #[test]
    fn test_copy_semantics() {
        let ts1 = EpochSec(123);
        let ts2 = ts1;

        assert_eq!(ts1, ts2);
    }

    #[test]
    fn test_ordering() {
        let a = EpochSec(10);
        let b = EpochSec(20);

        assert!(a < b);
        assert!(b > a);
    }

    #[test]
    fn test_equality() {
        let a = EpochSec(999);
        let b = EpochSec(999);

        assert_eq!(a, b);
    }

    #[test]
    fn test_repr_transparent_layout() {
        use std::mem::{align_of, size_of};

        assert_eq!(size_of::<EpochSec>(), size_of::<u64>());
        assert_eq!(align_of::<EpochSec>(), align_of::<u64>());
    }

    #[test]
    fn test_large_timestamp_days() {
        let ts = EpochSec(u64::MAX);

        assert_eq!(ts.days(), u64::MAX / 86_400);
    }

    #[test]
    fn test_weekday_large_timestamp_does_not_panic() {
        let ts = EpochSec(u64::MAX);

        let _ = ts.weekday();
    }

    #[test]
    fn test_debug_format() {
        let ts = EpochSec(42);

        let dbg = format!("{:?}", ts);

        assert!(dbg.contains("42"));
    }

    #[test]
    fn test_clone() {
        let ts1 = EpochSec(777);
        let ts2 = ts1.clone();

        assert_eq!(ts1, ts2);
    }
}

#[cfg(test)]
mod from_str_tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_parse_epoch_seconds() {
        let ts = EpochSec::from_str("1748343434").unwrap();

        assert_eq!(ts.0, 1748343434);
    }

    #[test]
    fn test_parse_rfc3339_zulu() {
        let ts = EpochSec::from_str("2026-05-12T10:29:06Z").unwrap();

        assert!(ts.0 > 0);
    }

    #[test]
    fn test_parse_rfc3339_offset_colon() {
        let ts = EpochSec::from_str("2026-05-12T15:59:06+05:30").unwrap();

        assert!(ts.0 > 0);
    }

    #[test]
    fn test_parse_rfc3339_offset_no_colon() {
        let ts = EpochSec::from_str("2026-05-12T15:59:06+0530").unwrap();

        assert!(ts.0 > 0);
    }

    #[test]
    fn test_parse_trimmed_input() {
        let ts = EpochSec::from_str(" 1748343434 ").unwrap();

        assert_eq!(ts.0, 1748343434);
    }

    #[test]
    fn test_parse_invalid_string() {
        assert!(EpochSec::from_str("banana").is_err());
    }

    #[test]
    fn test_parse_invalid_datetime() {
        assert!(EpochSec::from_str("2026-99-99T99:99:99Z").is_err());
    }

    #[test]
    fn test_parse_empty() {
        assert!(EpochSec::from_str("").is_err());
    }

    #[test]
    fn test_serialize_rule_id() {
        let id = RuleId(100401);

        let serialized = serde_json::to_string(&id).unwrap();

        assert_eq!(serialized, "100401");
    }

    #[test]
    fn test_deserialize_rule_id() {
        let id: RuleId = serde_json::from_str("100401").unwrap();

        assert_eq!(id, RuleId(100401));
    }

    #[test]
    fn test_deserialize_zero() {
        let id: RuleId = serde_json::from_str("0").unwrap();

        assert_eq!(id, RuleId::null());
        assert!(id.is_null());
    }

    #[test]
    fn test_deserialize_u32_max() {
        let id: RuleId = serde_json::from_str("4294967295").unwrap();

        assert_eq!(id.0, u32::MAX);
    }

    #[test]
    fn test_reject_u32_overflow() {
        let result = serde_json::from_str::<RuleId>("4294967296");

        assert!(result.is_err());
    }

    #[test]
    fn test_reject_negative_value() {
        let result = serde_json::from_str::<RuleId>("-1");

        assert!(result.is_err());
    }

    #[test]
    fn test_reject_float() {
        let result = serde_json::from_str::<RuleId>("100.5");

        assert!(result.is_err());
    }

    #[test]
    fn test_reject_string() {
        let result = serde_json::from_str::<RuleId>("\"100401\"");

        assert!(result.is_err());
    }
}
