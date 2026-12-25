//! Standard 5-field UTC cron expression parser and matcher (§14.1, §18.2).
//!
//! Pure `no_std` implementation without external dependencies so cluster
//! configuration validation and daemon scheduling share one implementation.

use core::fmt;

/// A parsed 5-field UTC cron schedule (`min hour dom month dow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronExpr {
    /// Minutes `0..=59` (bit `m`).
    min: u64,
    /// Hours `0..=23` (bit `h`).
    hour: u32,
    /// Day of month `1..=31` (bit `d`).
    dom: u32,
    /// Month `1..=12` (bit `m`).
    month: u16,
    /// Day of week `0..=6` where `0 = Sunday` (bit `w`).
    dow: u8,
    /// Whether `dom` was explicitly restricted (not `*` / `*/1`).
    dom_restricted: bool,
    /// Whether `dow` was explicitly restricted (not `*` / `*/1`).
    dow_restricted: bool,
}

/// Error returned when a cron expression cannot be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronError(&'static str);

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for CronError {}

/// Broken-down UTC calendar timestamp (minute resolution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    /// `0 = Sunday ..= 6 = Saturday`.
    pub dow: u8,
}

impl CronExpr {
    /// Parse a 5-field cron expression (`min hour dom month dow`) or a
    /// standard macro (`@hourly`, `@daily`, `@midnight`, `@weekly`,
    /// `@monthly`).
    pub fn parse(input: &str) -> Result<Self, CronError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(CronError("empty cron expression"));
        }
        let expanded = match s {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            _ => s,
        };
        let mut fields = expanded.split_ascii_whitespace();
        let f_min = fields
            .next()
            .ok_or(CronError("expected 5 cron fields: min hour dom month dow"))?;
        let f_hour = fields
            .next()
            .ok_or(CronError("expected 5 cron fields: min hour dom month dow"))?;
        let f_dom = fields
            .next()
            .ok_or(CronError("expected 5 cron fields: min hour dom month dow"))?;
        let f_month = fields
            .next()
            .ok_or(CronError("expected 5 cron fields: min hour dom month dow"))?;
        let f_dow = fields
            .next()
            .ok_or(CronError("expected 5 cron fields: min hour dom month dow"))?;
        if fields.next().is_some() {
            return Err(CronError("expected 5 cron fields: min hour dom month dow"));
        }

        let (min, _) = parse_field(f_min, 0, 59, false)?;
        let (hour, _) = parse_field(f_hour, 0, 23, false)?;
        let (dom, dom_restricted) = parse_field(f_dom, 1, 31, false)?;
        let (month, _) = parse_field(f_month, 1, 12, false)?;
        let (dow, dow_restricted) = parse_field(f_dow, 0, 7, true)?;

        Ok(Self {
            min,
            hour: hour as u32,
            dom: dom as u32,
            month: month as u16,
            dow: dow as u8,
            dom_restricted,
            dow_restricted,
        })
    }

    /// Whether `dt` matches this schedule.
    ///
    /// Follows standard Vixie cron semantics: when both day-of-month and
    /// day-of-week are explicitly restricted, either matching triggers the
    /// schedule; otherwise both must match.
    pub fn matches(&self, dt: UtcDateTime) -> bool {
        if (self.min & (1u64 << dt.minute)) == 0 {
            return false;
        }
        if (self.hour & (1u32 << dt.hour)) == 0 {
            return false;
        }
        if (self.month & (1u16 << dt.month)) == 0 {
            return false;
        }
        let dom_ok = (self.dom & (1u32 << dt.day)) != 0;
        let dow_ok = (self.dow & (1u8 << dt.dow)) != 0;
        if self.dom_restricted && self.dow_restricted {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    /// Whether Unix timestamp `unix_secs` (seconds since 1970-01-01T00:00:00Z)
    /// matches this schedule.
    pub fn matches_unix(&self, unix_secs: u64) -> bool {
        self.matches(unix_secs_to_utc(unix_secs))
    }
}

/// Convert Unix epoch seconds to UTC date/time fields (Howard Hinnant's
/// `civil_from_days` algorithm).
pub fn unix_secs_to_utc(unix_secs: u64) -> UtcDateTime {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = (rem / 3_600) as u8;
    let minute = ((rem % 3_600) / 60) as u8;
    // 1970-01-01 was Thursday (dow = 4).
    let dow = ((days + 4).rem_euclid(7)) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if m <= 2 {
        y += 1;
    }

    UtcDateTime {
        year: y as i32,
        month: m as u8,
        day: d as u8,
        hour,
        minute,
        dow,
    }
}

fn parse_field(
    field: &str,
    min: u32,
    max: u32,
    fold_sunday: bool,
) -> Result<(u64, bool), CronError> {
    if field.is_empty() {
        return Err(CronError("empty cron field"));
    }
    let restricted = field != "*";
    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(CronError("empty item in cron field"));
        }
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                if s.contains('/') {
                    return Err(CronError("invalid step in cron field"));
                }
                let st = parse_u32(s)?;
                if st == 0 {
                    return Err(CronError("cron step must be positive"));
                }
                (b, st)
            }
            None => (part, 1),
        };
        let (start, end) = if base == "*" {
            (min, if fold_sunday { 6 } else { max })
        } else if let Some((a, b)) = base.split_once('-') {
            if b.contains('-') {
                return Err(CronError("invalid range in cron field"));
            }
            let s = parse_u32(a)?;
            let e = parse_u32(b)?;
            if s < min || e > max || s > e {
                return Err(CronError("cron range out of bounds"));
            }
            (s, e)
        } else {
            let v = parse_u32(base)?;
            if v < min || v > max {
                return Err(CronError("cron value out of bounds"));
            }
            if part.contains('/') {
                (v, if fold_sunday { 6 } else { max })
            } else {
                (v, v)
            }
        };
        let mut cur = start;
        while cur <= end {
            let bit = if fold_sunday && cur == 7 { 0 } else { cur };
            mask |= 1u64 << bit;
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    if mask == 0 {
        return Err(CronError("cron field matched no values"));
    }
    Ok((mask, restricted))
}

fn parse_u32(s: &str) -> Result<u32, CronError> {
    if s.is_empty() {
        return Err(CronError("missing number in cron field"));
    }
    let mut val = 0u32;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(CronError("invalid number in cron field"));
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or(CronError("cron number overflow"))?;
    }
    Ok(val)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn utc_conversion_known_dates() {
        assert_eq!(
            unix_secs_to_utc(0),
            UtcDateTime {
                year: 1970,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                dow: 4, // Thursday
            }
        );
        // 2024-02-29T23:59:00Z (leap year Thursday)
        assert_eq!(
            unix_secs_to_utc(1_709_251_140),
            UtcDateTime {
                year: 2024,
                month: 2,
                day: 29,
                hour: 23,
                minute: 59,
                dow: 4,
            }
        );
        // 2026-03-01T03:00:00Z (Sunday)
        assert_eq!(
            unix_secs_to_utc(1_772_334_000),
            UtcDateTime {
                year: 2026,
                month: 3,
                day: 1,
                hour: 3,
                minute: 0,
                dow: 0,
            }
        );
    }

    #[test]
    fn monthly_and_macros() {
        let monthly = CronExpr::parse("0 3 1 * *").unwrap();
        assert!(monthly.matches_unix(1_772_334_000)); // 2026-03-01T03:00:00Z
        assert!(!monthly.matches_unix(1_772_334_060)); // 03:01
        assert!(!monthly.matches_unix(1_772_420_400)); // 2026-03-02T03:00:00Z

        let m2 = CronExpr::parse("@monthly").unwrap();
        assert_eq!(m2, CronExpr::parse("0 0 1 * *").unwrap());
        assert_eq!(
            CronExpr::parse("@weekly").unwrap(),
            CronExpr::parse("0 0 * * 7").unwrap()
        );
        assert_eq!(
            CronExpr::parse("@daily").unwrap(),
            CronExpr::parse("@midnight").unwrap()
        );
        assert_eq!(
            CronExpr::parse("@hourly").unwrap(),
            CronExpr::parse("0 * * * *").unwrap()
        );
    }

    #[test]
    fn ranges_lists_steps_and_dom_dow_or() {
        let e = CronExpr::parse("*/15 2-4,22 1,15 * 0").unwrap();
        // Matches dom=15 even on Wednesday (dow=3), because both dom and dow are restricted.
        assert!(e.matches(UtcDateTime {
            year: 2026,
            month: 4,
            day: 15,
            hour: 3,
            minute: 30,
            dow: 3,
        }));
        // Matches dow=0 (Sunday) even on day=12.
        assert!(e.matches(UtcDateTime {
            year: 2026,
            month: 4,
            day: 12,
            hour: 22,
            minute: 45,
            dow: 0,
        }));
        // Neither dom nor dow matches.
        assert!(!e.matches(UtcDateTime {
            year: 2026,
            month: 4,
            day: 14,
            hour: 2,
            minute: 0,
            dow: 2,
        }));
    }

    #[test]
    fn rejects_invalid_expressions() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-2 * * * *",
            "1,,2 * * * *",
            "foo * * * *",
            "@yearly",
        ] {
            assert!(CronExpr::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }
}
