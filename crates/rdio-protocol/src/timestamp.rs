//! UTC timestamp backed by `time::OffsetDateTime` that always serializes as RFC 3339.

use std::{
    fmt,
    ops::{Add, Sub},
    time::SystemTime,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime, UtcOffset};

/// A UTC point in time that always serializes and deserializes as an RFC 3339 string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// Returns the current UTC timestamp.
    #[must_use]
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    /// Parses an RFC 3339 timestamp string and normalizes it to UTC.
    pub fn parse_rfc3339(raw: &str) -> Result<Self, time::error::Parse> {
        let parsed = OffsetDateTime::parse(raw, &Rfc3339)?;
        Ok(Self(parsed.to_offset(UtcOffset::UTC)))
    }

    /// Constructs a UTC timestamp from Unix seconds.
    pub fn from_unix_timestamp(secs: i64) -> Result<Self, time::error::ComponentRange> {
        Ok(Self(OffsetDateTime::from_unix_timestamp(secs)?))
    }

    /// Returns a new timestamp advanced by `secs` seconds (saturating on overflow).
    #[must_use]
    pub fn add_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(Duration::seconds(secs)))
    }

    /// Formats this timestamp as an RFC 3339 UTC string matching `chrono::DateTime<Utc>::to_rfc3339`
    /// byte-for-byte (`+00:00` suffix, fractional precision of 0, 3, 6, or 9 digits).
    ///
    /// Signed owner attestations, delegation grants, and owner key endorsements hash this exact
    /// string, so changing its format would invalidate existing signatures.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.format_chrono_rfc3339(false)
    }

    fn format_chrono_rfc3339(self, use_z: bool) -> String {
        let dt = self.0;
        let suffix = if use_z { "Z" } else { "+00:00" };
        let year = dt.year();
        let month = u8::from(dt.month());
        let day = dt.day();
        let hour = dt.hour();
        let minute = dt.minute();
        let second = dt.second();
        let nanos = dt.nanosecond();
        if nanos == 0 {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{suffix}")
        } else if nanos % 1_000_000 == 0 {
            let millis = nanos / 1_000_000;
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}{suffix}"
            )
        } else if nanos % 1_000 == 0 {
            let micros = nanos / 1_000;
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}{suffix}"
            )
        } else {
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}{suffix}"
            )
        }
    }

    /// Formats UTC time of day as `HH:MM:SS`.
    #[must_use]
    pub fn format_hms(self) -> String {
        format!(
            "{:02}:{:02}:{:02}",
            self.0.hour(),
            self.0.minute(),
            self.0.second()
        )
    }

    /// Formats UTC calendar date as `YYYY-MM-DD`.
    #[must_use]
    pub fn format_ymd(self) -> String {
        format!(
            "{:04}-{:02}-{:02}",
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day()
        )
    }

    /// Formats UTC year and month as `YYYY-MM`.
    #[must_use]
    pub fn format_ym(self) -> String {
        format!("{:04}-{:02}", self.0.year(), u8::from(self.0.month()))
    }

    /// Whole seconds since the Unix epoch.
    #[must_use]
    pub fn timestamp(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// Whole milliseconds since the Unix epoch.
    #[must_use]
    pub fn timestamp_millis(self) -> i64 {
        i64::try_from(self.0.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
    }

    /// Whole microseconds since the Unix epoch.
    #[must_use]
    pub fn timestamp_micros(self) -> i64 {
        i64::try_from(self.0.unix_timestamp_nanos() / 1_000).unwrap_or(i64::MAX)
    }

    /// Whole nanoseconds since the Unix epoch, if representable in `i64`.
    #[must_use]
    pub fn timestamp_nanos_opt(self) -> Option<i64> {
        i64::try_from(self.0.unix_timestamp_nanos()).ok()
    }

    /// Signed duration elapsed from `earlier` to `self`.
    #[must_use]
    pub fn signed_duration_since(self, earlier: Self) -> Duration {
        self.0 - earlier.0
    }

    /// Subtracts `duration`, returning `None` if the result would overflow `OffsetDateTime`.
    #[must_use]
    pub fn checked_sub_duration(self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration).map(Self)
    }

    /// Adds `duration`, returning `None` if the result would overflow `OffsetDateTime`.
    #[must_use]
    pub fn checked_add_duration(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }
}

impl From<SystemTime> for Timestamp {
    fn from(value: SystemTime) -> Self {
        Self(OffsetDateTime::from(value).to_offset(UtcOffset::UTC))
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        Self(self.0.saturating_add(rhs))
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self::Output {
        Self(self.0.saturating_sub(rhs))
    }
}

impl Sub<Self> for Timestamp {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Self::Output {
        self.0 - rhs.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.format_chrono_rfc3339(true))
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let dt = time::serde::rfc3339::deserialize(deserializer)?;
        Ok(Self(dt.to_offset(UtcOffset::UTC)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trip_and_offset_normalization() {
        let z = Timestamp::parse_rfc3339("2026-12-28T21:15:09.123456Z").unwrap();
        let plus = Timestamp::parse_rfc3339("2026-12-28T16:15:09.123456-05:00").unwrap();
        assert_eq!(z, plus);
        assert_eq!(z.format_hms(), "21:15:09");
        assert_eq!(z.format_ymd(), "2026-12-28");
        assert_eq!(z.format_ym(), "2026-12");

        let json = serde_json::to_string(&z).unwrap();
        assert_eq!(json, "\"2026-12-28T21:15:09.123456Z\"");
        let back: Timestamp = serde_json::from_str(&json).unwrap();
        assert_eq!(back, z);

        let opt_back: Option<Timestamp> =
            serde_json::from_str("\"2026-12-28T21:15:09+00:00\"").unwrap();
        assert_eq!(opt_back.unwrap().format_hms(), "21:15:09");
    }

    #[test]
    fn matches_chrono_rfc3339_and_json_for_all_four_fractional_lengths() {
        let cases = [
            (
                "2026-12-28T21:15:09Z",
                "2026-12-28T21:15:09+00:00",
                "\"2026-12-28T21:15:09Z\"",
            ),
            (
                "2026-12-28T21:15:09.12Z",
                "2026-12-28T21:15:09.120+00:00",
                "\"2026-12-28T21:15:09.120Z\"",
            ),
            (
                "2026-12-28T21:15:09.12345Z",
                "2026-12-28T21:15:09.123450+00:00",
                "\"2026-12-28T21:15:09.123450Z\"",
            ),
            (
                "2026-12-28T21:15:09.12345678Z",
                "2026-12-28T21:15:09.123456780+00:00",
                "\"2026-12-28T21:15:09.123456780Z\"",
            ),
        ];
        for (input, expected_rfc3339, expected_json) in cases {
            let ts = Timestamp::parse_rfc3339(input).unwrap();
            assert_eq!(ts.to_rfc3339(), expected_rfc3339, "to_rfc3339 for {input}");
            assert_eq!(
                serde_json::to_string(&ts).unwrap(),
                expected_json,
                "JSON for {input}"
            );
            let round_trip: Timestamp = serde_json::from_str(expected_json).unwrap();
            assert_eq!(round_trip, ts);
        }
    }
}
