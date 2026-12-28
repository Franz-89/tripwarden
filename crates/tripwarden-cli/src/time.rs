//! Times as scripts read them.

use tripwarden_core::Timestamp;

/// UTC as RFC 3339 with milliseconds; `None` outside the years it can write.
pub(crate) fn rfc3339(at: Timestamp) -> Option<String> {
    let (seconds, millis) = (at.0.div_euclid(1000), at.0.rem_euclid(1000));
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
