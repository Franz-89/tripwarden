//! Times as they are written for people and scripts.

use crate::event::Timestamp;

impl Timestamp {
    /// UTC as RFC 3339 with milliseconds; `None` outside the years 0 to 9999, which it cannot
    /// write.
    ///
    /// ```
    /// use tripwarden_core::Timestamp;
    ///
    /// let at = Timestamp(1_700_000_060_123);
    /// assert_eq!(at.rfc3339().unwrap(), "2023-11-14T22:14:20.123Z");
    /// assert_eq!(at.utc_text(), "2023-11-14 22:14:20 UTC");
    /// ```
    pub fn rfc3339(self) -> Option<String> {
        let (seconds, millis) = (self.0.div_euclid(1000), self.0.rem_euclid(1000));
        let (day, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        // The civil calendar from the number of days, counting years from 1 March.
        let shifted = day + 719_468;
        let era = shifted.div_euclid(146_097);
        let in_era = shifted.rem_euclid(146_097);
        let year_of_era = (in_era - in_era / 1460 + in_era / 36_524 - in_era / 146_096) / 365;
        let day_of_year = in_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day_of_month = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        (0..=9999).contains(&year).then(|| {
            format!(
                "{year:04}-{month:02}-{day_of_month:02}T{:02}:{:02}:{:02}.{millis:03}Z",
                time / 3600,
                time / 60 % 60,
                time % 60
            )
        })
    }

    /// `2023-11-14 22:14:20 UTC`, or `unknown time` for one that [`rfc3339`](Self::rfc3339)
    /// cannot write.
    pub fn utc_text(self) -> String {
        self.rfc3339().map_or_else(
            || "unknown time".to_owned(),
            |text| format!("{} {} UTC", &text[..10], &text[11..19]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right_at_the_limits() {
        for (ms, wanted) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (-1, "1969-12-31T23:59:59.999Z"),
            (-86_400_000, "1969-12-31T00:00:00.000Z"),
            // 1900 had no 29 February, 2000 and 2024 had one.
            (-2_203_891_200_001, "1900-02-28T23:59:59.999Z"),
            (-2_203_891_200_000, "1900-03-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
            (-62_167_219_200_000, "0000-01-01T00:00:00.000Z"),
        ] {
            assert_eq!(Timestamp(ms).rfc3339().as_deref(), Some(wanted), "{ms}");
        }
        for ms in [253_402_300_800_000, -62_167_219_200_001, i64::MAX, i64::MIN] {
            assert_eq!(Timestamp(ms).rfc3339(), None, "{ms}");
            assert_eq!(Timestamp(ms).utc_text(), "unknown time", "{ms}");
        }
        assert_eq!(Timestamp(-1).utc_text(), "1969-12-31 23:59:59 UTC");
    }
}
