//! Durations as the developer types them, and times as they read them.

use std::time::{SystemTime, UNIX_EPOCH};

pub const MINUTE: u64 = 60;
pub const HOUR: u64 = 3600;

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// `8h`, `90m`, `1h30m` or `45s` to seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let bad = || format!("{s:?} is not a duration such as 15m, 1h or 1h30m");
    let mut total: u64 = 0;
    let mut digits = String::new();
    let mut any = false;
    for c in s.trim().chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            'h' => HOUR,
            'm' => MINUTE,
            's' => 1,
            _ => return Err(bad()),
        };
        let n: u64 = digits.parse().map_err(|_| bad())?;
        total = n.checked_mul(unit).and_then(|v| total.checked_add(v)).ok_or_else(bad)?;
        digits.clear();
        any = true;
    }
    if !digits.is_empty() || !any || total == 0 {
        return Err(bad());
    }
    Ok(total)
}

/// Seconds in words: "8 hours", "1 hour 30 minutes", "45 minutes".
pub fn duration_words(secs: u64) -> String {
    let (h, m) = (secs / HOUR, (secs % HOUR).div_ceil(MINUTE));
    let (h, m) = if m == 60 { (h + 1, 0) } else { (h, m) };
    let unit = |n: u64, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
    match (h, m) {
        (0, 0) => "under a minute".to_owned(),
        (0, m) => unit(m, "minute"),
        (h, 0) => unit(h, "hour"),
        (h, m) => format!("{} {}", unit(h, "hour"), unit(m, "minute")),
    }
}

fn local(unix: u64) -> Option<libc::tm> {
    let t = libc::time_t::try_from(unix).ok()?;
    // SAFETY: `tm` is plain data that localtime_r fills; both pointers are
    // valid for the call.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            None
        } else {
            Some(tm)
        }
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// A local clock time: "22:32".
pub fn clock(unix: u64) -> String {
    match local(unix) {
        Some(tm) => format!("{:02}:{:02}", tm.tm_hour, tm.tm_min),
        None => format!("{unix}"),
    }
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// algorithm, the inverse of the one `model::rfc3339_utc` uses).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// A time as the decision log and the findings log write it, RFC 3339 in
/// UTC such as `2026-11-18T21:32:05.000123Z`, in milliseconds since the
/// epoch. None for anything else, or a time before 1970.
pub fn unix_ms(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    let digits = |from: usize, to: usize| -> Option<u32> {
        let part = b.get(from..to)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || !ts.ends_with('Z') {
        return None;
    }
    let (y, mo, d, h, mi, s) = (digits(0, 4)?, digits(5, 7)?, digits(8, 10)?, digits(11, 13)?, digits(14, 16)?, digits(17, 19)?);
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let ms = match &b[19..b.len() - 1] {
        [] => 0,
        [b'.', frac @ ..] if !frac.is_empty() && frac.iter().all(u8::is_ascii_digit) => {
            frac.iter().take(3).chain(std::iter::repeat(&b'0')).take(3).fold(0u64, |n, c| n * 10 + u64::from(c - b'0'))
        }
        _ => return None,
    };
    let days = days_from_civil(i64::from(y), mo, d);
    let secs = days * 86_400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s);
    u64::try_from(secs).ok().map(|s| s * 1000 + ms)
}

/// A local date and time: "18 Nov 21:32:05".
pub fn stamp(unix: u64) -> String {
    match local(unix) {
        Some(tm) => format!(
            "{} {} {:02}:{:02}:{:02}",
            tm.tm_mday,
            MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("?"),
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        ),
        None => format!("{unix}"),
    }
}

/// A local date with its year, and the time: "18 Nov 2026 21:32", for a
/// file's modification time, which can be years old.
pub fn date(unix: i64) -> String {
    match u64::try_from(unix).ok().and_then(local) {
        Some(tm) => format!(
            "{} {} {} {:02}:{:02}",
            tm.tm_mday,
            MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("?"),
            tm.tm_year + 1900,
            tm.tm_hour,
            tm.tm_min
        ),
        None => format!("{unix}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_as_typed() {
        assert_eq!(parse_duration("8h"), Ok(8 * HOUR));
        assert_eq!(parse_duration("90m"), Ok(90 * MINUTE));
        assert_eq!(parse_duration("1h30m"), Ok(90 * MINUTE));
        assert_eq!(parse_duration("45s"), Ok(45));
        for bad in ["", "8", "h", "8x", "0m", "-1h", "1.5h", "99999999999999999999h"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn durations_read_as_words() {
        assert_eq!(duration_words(8 * HOUR), "8 hours");
        assert_eq!(duration_words(HOUR + 30 * MINUTE), "1 hour 30 minutes");
        assert_eq!(duration_words(15 * MINUTE), "15 minutes");
        assert_eq!(duration_words(61), "2 minutes");
        assert_eq!(duration_words(59 * MINUTE + 30), "1 hour");
        assert_eq!(duration_words(0), "under a minute");
    }

    /// The logs' times read back as the instants `model::rfc3339_utc` wrote,
    /// and anything else is no time at all.
    #[test]
    fn log_times_read_back_to_the_millisecond() {
        // `model`'s own test pins 2026-11-09T19:30:00Z at 1_794_252_600;
        // nine days, 2 hours, 2 minutes and 5 seconds on.
        assert_eq!(unix_ms("2026-11-09T19:30:00.000123Z"), Some(1_794_252_600_000));
        assert_eq!(unix_ms("2026-11-18T21:32:05.000000Z"), Some(1_795_037_525_000));
        assert_eq!(unix_ms("2026-11-09T19:30:00.987654Z"), Some(1_794_252_600_987));
        assert_eq!(unix_ms("2026-11-09T19:30:00Z"), Some(1_794_252_600_000));
        assert_eq!(unix_ms("2026-11-09T19:30:00.5Z"), Some(1_794_252_600_500));
        assert_eq!(unix_ms("1970-01-01T00:00:00.000000Z"), Some(0));
        assert_eq!(unix_ms("2024-02-29T00:00:00.000000Z"), Some(1_709_164_800_000));
        for now in [std::time::SystemTime::now(), UNIX_EPOCH + std::time::Duration::from_millis(4_102_444_799_999)] {
            let ms = now.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
            assert_eq!(unix_ms(&model::rfc3339_utc(now)), Some(ms));
        }
        for bad in [
            "",
            "2026-11-09",
            "2026-11-09T19:30:00",
            "2026-11-09T19:30:00.Z",
            "2026-13-09T19:30:00Z",
            "2026-11-09T24:30:00Z",
            "2026-11-09T19:30:00+01:00",
            "20x6-11-09T19:30:00Z",
            "2026-11-09T19:30:00.12a4Z",
            "1969-12-31T23:59:59Z",
            "2026-11-09T19:30:00.000000Z\n",
        ] {
            assert_eq!(unix_ms(bad), None, "{bad:?}");
        }
    }

    /// The fuzzer's failing input: a day its month does not have, read as a
    /// day of the next.
    #[test]
    fn a_day_the_month_does_not_have_is_no_time() {
        assert_eq!(unix_ms("2025-02-29T00:00:00.000000Z"), None);
        for bad in ["2026-02-31T00:00:00Z", "2026-04-31T00:00:00Z", "2100-02-29T00:00:00Z", "2026-11-00T00:00:00Z"] {
            assert_eq!(unix_ms(bad), None, "{bad}");
        }
        assert!(unix_ms("2000-02-29T00:00:00Z").is_some() && unix_ms("2026-12-31T23:59:59Z").is_some());
    }

    #[test]
    fn local_times_have_their_shape() {
        assert_eq!(clock(1_794_259_925).len(), 5);
        assert!(stamp(1_794_259_925).contains("Nov"));
        // Mid-month and mid-year, so the date is the same in every time zone.
        assert!(date(1_794_259_925).contains(" Nov 2026 "), "{}", date(1_794_259_925));
        assert_eq!(date(-1), "-1");
    }
}
