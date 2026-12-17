//! UTC instants in signed messages, stored records and API responses.
//! Keep the wire representation independent of time's default serde format.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt,
    ops::{Add, AddAssign, Sub},
    str::FromStr,
};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime, UtcOffset};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    pub const UNIX_EPOCH: Self = Self(OffsetDateTime::UNIX_EPOCH);

    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }
    pub fn from_seconds(seconds: i64) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp(seconds).ok().map(Self)
    }
    pub fn from_millis(ms: i64) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
            .ok()
            .map(Self)
    }
    pub fn unix_timestamp(self) -> i64 {
        self.0.unix_timestamp()
    }
    pub fn unix_millis(self) -> i64 {
        self.unix_timestamp() * 1000 + i64::from(self.0.millisecond())
    }
    pub fn as_utc(self) -> OffsetDateTime {
        self.0
    }

    // Fixed precision is required for lexically ordered SQLite timestamps.
    pub fn utc_seconds(self) -> String {
        self.render(0, "Z")
    }
    pub fn utc_millis(self) -> String {
        self.render(3, "Z")
    }
    pub fn utc_micros(self) -> String {
        self.render(6, "Z")
    }
    pub fn rfc3339_offset(self) -> String {
        self.render(self.precision(), "+00:00")
    }

    fn precision(self) -> usize {
        let nanos = self.0.nanosecond();
        if nanos == 0 {
            0
        } else if nanos.is_multiple_of(1_000_000) {
            3
        } else if nanos.is_multiple_of(1000) {
            6
        } else {
            9
        }
    }
    fn render(self, digits: usize, suffix: &str) -> String {
        let t = self.0;
        let mut s = format!(
            "{}T{:02}:{:02}:{:02}",
            t.date(),
            t.hour(),
            t.minute(),
            t.second()
        );
        if digits != 0 {
            s.push('.');
            s.push_str(&format!("{:09}", t.nanosecond())[..digits]);
        }
        s.push_str(suffix);
        s
    }
}

impl FromStr for Timestamp {
    type Err = time::error::Parse;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let value = OffsetDateTime::parse(s, &Rfc3339)?;
        value
            .checked_to_offset(UtcOffset::UTC)
            .map(Self)
            .ok_or_else(|| time::error::ParseFromDescription::InvalidComponent("offset").into())
    }
}

impl From<OffsetDateTime> for Timestamp {
    fn from(value: OffsetDateTime) -> Self {
        Self(value.to_offset(UtcOffset::UTC))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(self.precision(), "Z"))
    }
}
impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;
    fn add(self, rhs: Duration) -> Self {
        Self(self.0 + rhs)
    }
}
impl AddAssign<Duration> for Timestamp {
    fn add_assign(&mut self, rhs: Duration) {
        self.0 += rhs;
    }
}
impl Sub<Duration> for Timestamp {
    type Output = Self;
    fn sub(self, rhs: Duration) -> Self {
        Self(self.0 - rhs)
    }
}
impl Sub for Timestamp {
    type Output = Duration;
    fn sub(self, rhs: Self) -> Duration {
        self.0 - rhs.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_precision_and_offsets_are_stable() {
        for fraction in ["", ".010", ".123400", ".000000001"] {
            let old = format!("1970-01-01T00:00:00{fraction}Z");
            let at: Timestamp = format!("1970-01-01T03:00:00{fraction}+03:00")
                .parse()
                .unwrap();
            assert_eq!(serde_json::to_value(at).unwrap(), old);
            assert_eq!(serde_json::from_value::<Timestamp>(old.into()).unwrap(), at);
        }
        let before: Timestamp = "1969-12-31T23:59:59.999999999Z".parse().unwrap();
        assert_eq!(before.unix_millis(), -1);
        assert_eq!(before.utc_micros(), "1969-12-31T23:59:59.999999Z");
        assert_eq!(
            Timestamp::from_millis(-1).unwrap().utc_millis(),
            before.utc_millis()
        );
        assert!(Timestamp::from_millis(i64::MAX).is_none());
        assert!("2026-02-30T10:00:00Z".parse::<Timestamp>().is_err());
    }
}
