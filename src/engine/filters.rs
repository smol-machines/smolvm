//! The `filters` query parameter every list endpoint takes.

use std::collections::{BTreeMap, HashMap};

/// Parsed filters: each key with the values a client gave for it. A value
/// matches when ANY of its key's values matches; every key must match.
#[derive(Debug, Default, Clone)]
pub(crate) struct Filters {
    map: HashMap<String, Vec<String>>,
    name_patterns: Vec<regex::Regex>,
}

impl Filters {
    /// Parse the JSON a client sends: `{"label":{"a=b":true}}`, or the older
    /// `{"label":["a=b"]}`.
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
            return Ok(Self::default());
        };
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|e| format!("invalid filters: {e}"))?;
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        let Some(object) = value.as_object() else {
            return Err("invalid filters: not an object".into());
        };
        for (key, values) in object {
            let entry = map.entry(key.clone()).or_default();
            match values {
                serde_json::Value::Object(set) => {
                    for (v, on) in set {
                        if on.as_bool().unwrap_or(true) {
                            entry.push(v.clone());
                        }
                    }
                }
                serde_json::Value::Array(list) => {
                    entry.extend(list.iter().filter_map(|v| v.as_str().map(str::to_string)));
                }
                serde_json::Value::String(s) => entry.push(s.clone()),
                _ => {}
            }
        }
        // Compile once per request rather than once for every listed container.
        // Docker ignores malformed name expressions instead of rejecting the
        // request or treating the expression as a substring.
        let name_patterns = map
            .get("name")
            .into_iter()
            .flatten()
            .filter_map(|pattern| regex::Regex::new(pattern).ok())
            .collect();
        Ok(Self { map, name_patterns })
    }

    /// Values given for `key` (empty when the key is absent).
    pub(crate) fn get(&self, key: &str) -> &[String] {
        self.map.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether `key` was given at all.
    pub(crate) fn has(&self, key: &str) -> bool {
        self.map.get(key).is_some_and(|v| !v.is_empty())
    }

    /// `true` when `key` is absent, else whether any of its values passes `f`.
    pub(crate) fn any(&self, key: &str, f: impl Fn(&str) -> bool) -> bool {
        match self.map.get(key) {
            None => true,
            Some(values) if values.is_empty() => true,
            Some(values) => values.iter().any(|v| f(v)),
        }
    }

    /// Docker matches both the bare name and its canonical `/name` form.
    pub(crate) fn container_name_matches(&self, name: &str) -> bool {
        if !self.has("name") {
            return true;
        }
        let canonical = format!("/{name}");
        self.get("name")
            .iter()
            .any(|value| value == name || value == &canonical)
            || self
                .name_patterns
                .iter()
                .any(|pattern| pattern.is_match(name) || pattern.is_match(&canonical))
    }

    /// Every `label` filter (`key` or `key=value`, or `key!=value` for the
    /// negative form) holds for `labels`. Unlike other keys, all label
    /// filters must hold.
    pub(crate) fn labels_match(&self, key: &str, labels: &BTreeMap<String, String>) -> bool {
        self.get(key).iter().all(|f| label_matches(f, labels))
    }
}

/// One label filter against a label set.
pub(crate) fn label_matches(filter: &str, labels: &BTreeMap<String, String>) -> bool {
    if let Some((k, v)) = filter.split_once("!=") {
        return labels.get(k).map(|have| have != v).unwrap_or(true);
    }
    carries(filter, labels)
}

/// Whether `labels` has the `key`, or the `key=value`, that `filter` names.
fn carries(filter: &str, labels: &BTreeMap<String, String>) -> bool {
    match filter.split_once('=') {
        Some((k, v)) => labels.get(k).is_some_and(|have| have == v),
        None => labels.contains_key(filter),
    }
}

/// Exact UTC instant (`0 <= nanos < 1_000_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Timestamp {
    secs: i64,
    nanos: u32,
}

/// Seconds between `0001-01-01T00:00:00Z` and the Unix epoch (`1970-01-01T00:00:00Z`).
const UNIX_TO_INTERNAL_SECS: i64 = 62_135_596_800;

/// Go's zero `time.Time` (`0001-01-01T00:00:00Z`), treated as an unset
/// creation time.
const ZERO_TIMESTAMP: Timestamp = Timestamp {
    secs: -UNIX_TO_INTERNAL_SECS,
    nanos: 0,
};

const NANOS_PER_SEC: i128 = 1_000_000_000;

impl Timestamp {
    fn now() -> Self {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs() as i64,
                nanos: d.subsec_nanos(),
            },
            Err(e) => {
                let d = e.duration();
                let secs = d.as_secs() as i64;
                let nanos = d.subsec_nanos();
                if nanos == 0 {
                    Self {
                        secs: -secs,
                        nanos: 0,
                    }
                } else {
                    Self {
                        secs: -secs - 1,
                        nanos: 1_000_000_000 - nanos,
                    }
                }
            }
        }
    }

    fn checked_sub_nanos(self, delta: i128) -> Option<Self> {
        let total = i128::from(self.secs) * NANOS_PER_SEC + i128::from(self.nanos);
        let target = total.checked_sub(delta)?;
        let secs = i64::try_from(target.div_euclid(NANOS_PER_SEC)).ok()?;
        let nanos = target.rem_euclid(NANOS_PER_SEC) as u32;
        Some(Self { secs, nanos })
    }
}

fn parse_ascii_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_nanos_fraction(frac: &str) -> Option<u32> {
    if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut nanos: u32 = 0;
    for b in frac.bytes() {
        nanos = nanos * 10 + u32::from(b - b'0');
    }
    for _ in frac.len()..9 {
        nanos *= 10;
    }
    Some(nanos)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Non-negative decimal Unix seconds with optional fractional nanoseconds.
/// Rejects seconds that overflow Go's internal `time.Unix` representation
/// (`secs + 62_135_596_800 > i64::MAX`), where Moby wraps into the past.
fn parse_unix_timestamp(value: &str) -> Option<Timestamp> {
    let (int_part, frac_part) = match value.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (value, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: i64 = int_part.parse().ok()?;
    secs.checked_add(UNIX_TO_INTERNAL_SECS)?;
    let nanos = match frac_part {
        None => 0,
        Some(frac) => parse_nanos_fraction(frac)?,
    };
    Some(Timestamp { secs, nanos })
}

/// RFC 3339 timestamp with a mandatory timezone (`Z` or `±HH:MM`).
/// Naive timestamps without a timezone are rejected rather than assumed UTC.
/// When `strict_case` is true (used for `until`), `T` and `Z` must be uppercase
/// to match Go's `time.RFC3339Nano`.
fn parse_rfc3339(value: &str, strict_case: bool) -> Option<Timestamp> {
    let b = value.as_bytes();
    let sep_ok = if strict_case {
        b.get(10) == Some(&b'T')
    } else {
        matches!(b.get(10), Some(b'T' | b't'))
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !sep_ok || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = parse_ascii_digits(value.get(0..4)?)?;
    let month = parse_ascii_digits(value.get(5..7)?)?;
    let day = parse_ascii_digits(value.get(8..10)?)?;
    let hour = parse_ascii_digits(value.get(11..13)?)?;
    let minute = parse_ascii_digits(value.get(14..16)?)?;
    let second = parse_ascii_digits(value.get(17..19)?)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut rest = value.get(19..)?;
    let nanos = if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        let nanos = parse_nanos_fraction(&after_dot[..frac_len])?;
        rest = &after_dot[frac_len..];
        nanos
    } else {
        0
    };
    let offset_secs: i64 = match rest {
        "Z" => 0,
        "z" if !strict_case => 0,
        _ => {
            let rb = rest.as_bytes();
            if rb.len() != 6 || !matches!(rb[0], b'+' | b'-') || rb[3] != b':' {
                return None;
            }
            let sign: i64 = if rb[0] == b'+' { 1 } else { -1 };
            let off_h = parse_ascii_digits(rest.get(1..3)?)?;
            let off_m = parse_ascii_digits(rest.get(4..6)?)?;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            sign * (i64::from(off_h) * 3600 + i64::from(off_m) * 60)
        }
    };
    let days = days_from_civil(i64::from(year), month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
        - offset_secs;
    Some(Timestamp { secs, nanos })
}

/// Go `time.ParseDuration` syntax into signed nanoseconds (`ns`, `us`, `µs`,
/// `μs`, `ms`, `s`, `m`, `h`; optional leading sign; no whitespace).
/// Magnitudes above `i64::MAX` (including `i64::MIN`, where Moby's
/// `reference.Add(-d)` overflows and wraps into the past) are rejected.
fn parse_go_duration(value: &str) -> Option<i128> {
    let (neg, mut rest) = if let Some(r) = value.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = value.strip_prefix('+') {
        (false, r)
    } else {
        (false, value)
    };
    if rest.is_empty() {
        return None;
    }
    let mut total_ns: u128 = 0;
    while !rest.is_empty() {
        let int_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        let int_str = &rest[..int_len];
        rest = &rest[int_len..];

        let (has_frac, frac_str) = if let Some(after_dot) = rest.strip_prefix('.') {
            let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            let f = &after_dot[..frac_len];
            rest = &after_dot[frac_len..];
            (!f.is_empty(), f)
        } else {
            (false, "")
        };
        if int_str.is_empty() && !has_frac {
            return None;
        }

        let unit_len = rest
            .bytes()
            .take_while(|&b| !b.is_ascii_digit() && b != b'.')
            .count();
        let unit = rest.get(..unit_len)?;
        rest = rest.get(unit_len..)?;
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };

        let int_val: u128 = if int_str.is_empty() {
            0
        } else {
            int_str.parse().ok()?
        };
        let int_ns = int_val.checked_mul(unit_ns)?;
        total_ns = total_ns.checked_add(int_ns)?;

        if !frac_str.is_empty() {
            let mut frac_val: u64 = 0;
            let mut scale: f64 = 1.0;
            let mut overflow = false;
            for b in frac_str.bytes() {
                if overflow || scale >= 1e100 {
                    continue;
                }
                if frac_val > (i64::MAX as u64) / 10 {
                    overflow = true;
                    continue;
                }
                let next = frac_val * 10 + u64::from(b - b'0');
                if next > i64::MAX as u64 {
                    overflow = true;
                    continue;
                }
                frac_val = next;
                scale *= 10.0;
            }
            let frac_ns = ((frac_val as f64) * ((unit_ns as f64) / scale)) as u128;
            total_ns = total_ns.checked_add(frac_ns)?;
        }
    }
    if total_ns > i64::MAX as u128 {
        return None;
    }
    let signed = if neg {
        -(total_ns as i128)
    } else {
        total_ns as i128
    };
    Some(signed)
}

/// The exact time an `until` value names: decimal Unix seconds, RFC 3339 with
/// uppercase `T`/`Z` and explicit timezone, or a Go duration relative to now.
fn until_time(value: &str) -> Option<Timestamp> {
    parse_unix_timestamp(value)
        .or_else(|| parse_rfc3339(value, true))
        .or_else(|| {
            parse_go_duration(value).and_then(|nanos| Timestamp::now().checked_sub_nanos(nanos))
        })
}

/// Decode prune filter JSON strictly as Moby's `map[string]map[string]bool` or
/// legacy `map[string][]string` (whole-document format, no mixed shapes or
/// non-string values), preserving map booleans for `dangling` while mapping
/// legacy array entries to `true`.
fn parse_prune_map(raw: Option<&str>) -> Result<BTreeMap<String, BTreeMap<String, bool>>, String> {
    let Some(raw) = raw else {
        return Ok(BTreeMap::new());
    };
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Ok(modern) = serde_json::from_str::<BTreeMap<String, BTreeMap<String, bool>>>(raw) {
        return Ok(modern);
    }
    if let Ok(legacy) = serde_json::from_str::<BTreeMap<String, Vec<String>>>(raw) {
        return Ok(legacy
            .into_iter()
            .map(|(k, list)| (k, list.into_iter().map(|v| (v, true)).collect()))
            .collect());
    }
    Err(format!("invalid filters: {raw}"))
}

/// Moby's `filters.Args.GetBoolOrDefault("dangling", true)`: checks the
/// boolean value of `"true"`/`"1"` and `"false"`/`"0"`; unknown values,
/// empty/all-false maps, or conflicting true/false groups fail.
fn parse_dangling(values: &BTreeMap<String, bool>) -> Result<bool, String> {
    let mut has_true = false;
    let mut has_false = false;
    for (v, &enabled) in values {
        match v.as_str() {
            "true" | "1" => has_true |= enabled,
            "false" | "0" => has_false |= enabled,
            _ => return Err(format!("invalid filter 'dangling={v}'")),
        }
    }
    if has_true == has_false {
        return Err("invalid filter 'dangling'".into());
    }
    Ok(has_true)
}

/// Moby's volume `withPrune` (`all`): reads key names via `filters.Get`,
/// requiring one distinct key parsed as Go's `strconv.ParseBool`.
fn parse_all(values: &BTreeMap<String, bool>) -> Result<bool, String> {
    let mut iter = values.keys();
    let Some(value) = iter.next() else {
        return Err("invalid filter 'all'".into());
    };
    if iter.next().is_some() {
        return Err("invalid filter 'all'".into());
    }
    match value.as_str() {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!("invalid filter 'all={value}'")),
    }
}

/// The filters of a prune request, read as Docker reads them. A prune deletes,
/// so it refuses a filter it cannot apply: ignoring one would delete what the
/// client asked to keep.
#[derive(Debug)]
pub(crate) struct PruneFilters {
    labels: Vec<String>,
    negated_labels: Option<Vec<String>>,
    until: Option<Timestamp>,
    dangling: bool,
    all: bool,
}

impl PruneFilters {
    /// Parse the filters of a prune that takes the `accepted` keys. `until`
    /// names one time, as Unix seconds, an RFC 3339 timestamp with timezone,
    /// or a Go duration back from now (`24h`).
    pub(crate) fn parse(raw: Option<&str>, accepted: &[&str]) -> Result<Self, String> {
        let map = parse_prune_map(raw)?;
        if let Some(key) = map.keys().find(|key| !accepted.contains(&key.as_str())) {
            return Err(format!("invalid filter '{key}'"));
        }
        let until = match map.get("until") {
            None => None,
            Some(values) => {
                let mut iter = values.keys();
                let Some(value) = iter.next() else {
                    return Err("invalid value for 'until' filter: ".into());
                };
                if iter.next().is_some() {
                    return Err("more than one until filter specified".into());
                }
                Some(
                    until_time(value)
                        .ok_or_else(|| format!("invalid value for 'until' filter: {value}"))?,
                )
            }
        };
        let dangling = match map.get("dangling") {
            None => true,
            Some(values) => parse_dangling(values)?,
        };
        let all = match map.get("all") {
            None => false,
            Some(values) => parse_all(values)?,
        };
        let labels = map
            .get("label")
            .map(|s| s.keys().cloned().collect())
            .unwrap_or_default();
        let negated_labels = map.get("label!").map(|s| s.keys().cloned().collect());
        Ok(Self {
            labels,
            negated_labels,
            until,
            dangling,
            all,
        })
    }

    /// Whether `image prune` should remove only untagged images (default `true`).
    pub(crate) fn dangling(&self) -> bool {
        self.dangling
    }

    /// Whether `volume prune` should remove named volumes too (default `false`).
    pub(crate) fn all(&self) -> bool {
        self.all
    }

    /// Whether the prune may remove what was created at `created` and carries
    /// `labels`: it is no newer than `until`, every `label` filter holds, and
    /// it does not carry all of the `label!` filters. Something whose creation
    /// time is missing, zero, or unreadable is kept when `until` is given.
    pub(crate) fn admits(&self, created: &str, labels: &BTreeMap<String, String>) -> bool {
        let until_ok = self.until.is_none_or(|until| {
            parse_rfc3339(created, false).is_some_and(|at| at != ZERO_TIMESTAMP && at <= until)
        });
        let positive_ok = self.labels.iter().all(|filter| carries(filter, labels));
        let negated_ok = self
            .negated_labels
            .as_ref()
            .is_none_or(|negated| !negated.iter().all(|filter| carries(filter, labels)));
        until_ok && positive_ok && negated_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_filter_shapes() {
        let f = Filters::parse(Some(r#"{"label":{"a=b":true},"status":["running"]}"#)).unwrap();
        assert_eq!(f.get("label"), ["a=b"]);
        assert_eq!(f.get("status"), ["running"]);
        assert!(f.any("name", |_| false));
    }

    #[test]
    fn labels_need_every_filter() {
        let f = Filters::parse(Some(
            r#"{"label":{"com.docker.compose.project=demo":true,"com.docker.compose.oneoff=False":true}}"#,
        ))
        .unwrap();
        let mut labels = BTreeMap::new();
        labels.insert("com.docker.compose.project".into(), "demo".into());
        assert!(!f.labels_match("label", &labels));
        labels.insert("com.docker.compose.oneoff".into(), "False".into());
        assert!(f.labels_match("label", &labels));
        assert!(label_matches("x!=1", &labels));
    }

    #[test]
    fn a_prune_takes_only_the_filters_it_is_given_to_apply() {
        let prune = |raw: &str| PruneFilters::parse(Some(raw), &["label", "label!", "until"]);
        assert!(prune("").is_ok());
        assert!(prune(r#"{"label":["a"],"label!":["b"],"until":["24h"]}"#).is_ok());
        for (raw, message) in [
            (r#"{"until":["24h"],"name":["x"]}"#, "invalid filter 'name'"),
            (
                r#"{"status":["exited"],"dangling":["true"]}"#,
                "invalid filter 'dangling'",
            ),
            (
                r#"{"until":["soon"]}"#,
                "invalid value for 'until' filter: soon",
            ),
            (
                r#"{"until":["1e30"]}"#,
                "invalid value for 'until' filter: 1e30",
            ),
            (
                r#"{"until":["inf"]}"#,
                "invalid value for 'until' filter: inf",
            ),
            (
                r#"{"until":["24h","48h"]}"#,
                "more than one until filter specified",
            ),
        ] {
            assert_eq!(prune(raw).unwrap_err(), message, "{raw}");
        }
    }

    #[test]
    fn a_prune_removes_only_what_until_and_the_label_filters_leave() {
        let labels = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let prune = |raw: serde_json::Value| {
            PruneFilters::parse(Some(&raw.to_string()), &["label", "label!", "until"]).unwrap()
        };
        let none = labels(&[]);

        // A timestamp, Unix seconds or a duration back from now, inclusive.
        for until in ["2026-01-02T00:00:00Z", "1767312000"] {
            let f = prune(serde_json::json!({"until": [until]}));
            assert!(f.admits("2026-01-01T23:59:59.999999999Z", &none), "{until}");
            assert!(f.admits("2026-01-02T00:00:00Z", &none), "{until}");
            assert!(
                !f.admits("2026-01-02T00:00:00.000000001Z", &none),
                "{until}"
            );
            assert!(!f.admits("", &none), "{until}");
        }
        let f = prune(serde_json::json!({"until": {"1h": true}}));
        let ago = |secs| {
            super::super::util::rfc3339(
                std::time::SystemTime::now() - std::time::Duration::from_secs(secs),
            )
        };
        assert!(f.admits(&ago(2 * 3600), &none));
        assert!(!f.admits(&ago(60), &none));
        // No `until`: the creation time is not consulted.
        assert!(prune(serde_json::json!({})).admits("", &none));

        let f = prune(serde_json::json!({"label!": {"keep": true}}));
        assert!(f.admits("", &none));
        assert!(f.admits("", &labels(&[("other", "1")])));
        assert!(!f.admits("", &labels(&[("keep", "")])));
        assert!(!f.admits("", &labels(&[("keep", "no")])));
        let f = prune(serde_json::json!({"label!": ["keep=true"]}));
        assert!(f.admits("", &labels(&[("keep", "false")])));
        assert!(!f.admits("", &labels(&[("keep", "true")])));
        // As in Docker, only what carries every negated label is kept.
        let f = prune(serde_json::json!({"label!": ["a", "b=1"]}));
        assert!(f.admits("", &labels(&[("a", "")])));
        assert!(f.admits("", &labels(&[("a", ""), ("b", "2")])));
        assert!(!f.admits("", &labels(&[("a", ""), ("b", "1")])));
        // Both kinds of label filter apply together.
        let f = prune(serde_json::json!({"label": ["stage=ci"], "label!": ["keep"]}));
        assert!(f.admits("", &labels(&[("stage", "ci")])));
        assert!(!f.admits("", &labels(&[("stage", "ci"), ("keep", "")])));
        assert!(!f.admits("", &labels(&[("stage", "dev")])));
        // A positive label value containing `!=` splits on the first `=`.
        let f = prune(serde_json::json!({"label": ["note=a!=b"]}));
        assert!(f.admits("", &labels(&[("note", "a!=b")])));
        assert!(!f.admits("", &labels(&[("note", "a=b")])));
        assert!(!f.admits("", &none));
        // An empty `label!` set blocks deletion of every candidate, matching Moby.
        for empty in [
            serde_json::json!({"label!": {}}),
            serde_json::json!({"label!": []}),
        ] {
            let f = prune(empty);
            assert!(!f.admits("", &none));
            assert!(!f.admits("", &labels(&[("other", "1")])));
        }
        // `{"label!": {"keep": false}}` still treats `"keep"` as a set member.
        let f = prune(serde_json::json!({"label!": {"keep": false}}));
        assert!(!f.admits("", &labels(&[("keep", "1")])));
        assert!(f.admits("", &none));
    }

    #[test]
    fn prune_until_parses_exact_unix_rfc3339_and_go_durations() {
        let none = BTreeMap::new();
        // Decimal Unix seconds keep exact nanosecond precision without f64 rounding.
        let before =
            PruneFilters::parse(Some(r#"{"until":["1767311999.999999999"]}"#), &["until"]).unwrap();
        assert!(before.admits("2026-01-01T23:59:59.999999999Z", &none));
        assert!(!before.admits("2026-01-02T00:00:00Z", &none));

        let after =
            PruneFilters::parse(Some(r#"{"until":["1767312000.000000001"]}"#), &["until"]).unwrap();
        assert!(after.admits("2026-01-02T00:00:00Z", &none));
        assert!(after.admits("2026-01-02T00:00:00.000000001Z", &none));
        assert!(!after.admits("2026-01-02T00:00:00.000000002Z", &none));

        // RFC 3339 offsets work on both `until` and `created`.
        let offset = PruneFilters::parse(
            Some(r#"{"until":["2026-01-02T00:00:00+08:00"]}"#),
            &["until"],
        )
        .unwrap();
        assert!(offset.admits("2026-01-01T16:00:00Z", &none));
        assert!(offset.admits("2026-01-01T10:30:00-05:30", &none));
        assert!(!offset.admits("2026-01-01T16:00:00.000000001Z", &none));
        assert!(!offset.admits("2026-01-02T00:00:01+08:00", &none));
        // Zero time and unreadable timestamps are kept when `until` is set.
        assert_eq!(
            parse_rfc3339(super::super::util::ZERO_TIME, false),
            Some(ZERO_TIMESTAMP)
        );
        assert!(!offset.admits(super::super::util::ZERO_TIME, &none));
        assert!(!offset.admits("2026-01-01T00:00:00", &none));

        // `0` is the Unix epoch; `0s` is now; signed Go durations work.
        let epoch = PruneFilters::parse(Some(r#"{"until":["0"]}"#), &["until"]).unwrap();
        assert!(epoch.admits("1970-01-01T00:00:00Z", &none));
        assert!(!epoch.admits("2020-01-01T00:00:00Z", &none));

        let now = PruneFilters::parse(Some(r#"{"until":["0s"]}"#), &["until"]).unwrap();
        assert!(now.admits("2020-01-01T00:00:00Z", &none));

        for valid in [
            "1h30m",
            "1.5h",
            ".5h",
            "1.s",
            "90m",
            "300ms",
            "1us",
            "1\u{00b5}s",
            "1\u{03bc}s",
            "1ns",
            "+1h",
            "-1h",
            "2024-02-29T23:59:59Z",
            "2026-01-02T00:00:00+00:00",
            "2026-01-02T00:00:00-00:00",
        ] {
            let raw = serde_json::json!({"until": [valid]}).to_string();
            assert!(
                PruneFilters::parse(Some(&raw), &["until"]).is_ok(),
                "expected valid until={valid}"
            );
        }

        // Duplicate identical `until` entries in the legacy array deduplicate.
        assert!(PruneFilters::parse(Some(r#"{"until":["24h","24h"]}"#), &["until"]).is_ok());

        for invalid in [
            "2026-01-02T00:00:00",
            "2026-01-02 00:00:00",
            "2026-01-02",
            "2026-01-02T00:00",
            "2026-02-29T00:00:00Z",
            "2026-01-02T00:00:00.Z",
            "2026-01-02T00:00:00.1234567890Z",
            "2026-01-02T00:00:00+24:00",
            "1767312000.",
            ".5",
            "1767312000.0000000001",
            "1e10",
            "-1",
            "-0",
            "+0",
            "NaN",
            "-inf",
            "1d",
            "1 month",
            "1week",
            "1h 30m",
            "1h-30m",
            ".s",
            "10000000h",
            "",
        ] {
            let raw = serde_json::json!({"until": [invalid]}).to_string();
            assert!(
                PruneFilters::parse(Some(&raw), &["until"]).is_err(),
                "expected invalid until={invalid}"
            );
        }
    }

    #[test]
    fn prune_strict_json_and_boolean_validation() {
        for bad in [
            "   ",
            "null",
            "[]",
            r#""""#,
            r#"{"until":[123]}"#,
            r#"{"until":123}"#,
            r#"{"until":false}"#,
            r#"{"until":"24h"}"#,
            r#"{"until":["24h",123]}"#,
            r#"{"until":{"24h":123}}"#,
            r#"{"until":{}}"#,
            r#"{"until":[]}"#,
            r#"{"label":[123]}"#,
            r#"{"label":{"a=b":true},"until":["24h"]}"#,
        ] {
            assert!(
                PruneFilters::parse(Some(bad), &["label", "label!", "until"]).is_err(),
                "expected error for {bad}"
            );
        }

        // `dangling` defaults to true, accepts matching synonyms, rejects conflicts/bad values.
        assert!(PruneFilters::parse(Some("{}"), &["dangling"])
            .unwrap()
            .dangling());
        assert!(
            PruneFilters::parse(Some(r#"{"dangling":["true","1"]}"#), &["dangling"])
                .unwrap()
                .dangling()
        );
        assert!(
            !PruneFilters::parse(Some(r#"{"dangling":["false","0"]}"#), &["dangling"])
                .unwrap()
                .dangling()
        );
        for bad in [
            r#"{"dangling":[]}"#,
            r#"{"dangling":{}}"#,
            r#"{"dangling":["invalid"]}"#,
            r#"{"dangling":[""]}"#,
            r#"{"dangling":["TRUE"]}"#,
            r#"{"dangling":["true","false"]}"#,
            r#"{"dangling":["0","1"]}"#,
        ] {
            assert!(
                PruneFilters::parse(Some(bad), &["dangling"]).is_err(),
                "expected error for {bad}"
            );
        }

        // `all` defaults to false, takes at most one distinct Go ParseBool value.
        assert!(!PruneFilters::parse(Some("{}"), &["all"]).unwrap().all());
        for t in ["1", "t", "T", "TRUE", "true", "True"] {
            let raw = serde_json::json!({"all": [t]}).to_string();
            assert!(
                PruneFilters::parse(Some(&raw), &["all"]).unwrap().all(),
                "all={t}"
            );
        }
        assert!(
            PruneFilters::parse(Some(r#"{"all":["true","true"]}"#), &["all"])
                .unwrap()
                .all()
        );
        for f in ["0", "f", "F", "FALSE", "false", "False"] {
            let raw = serde_json::json!({"all": [f]}).to_string();
            assert!(
                !PruneFilters::parse(Some(&raw), &["all"]).unwrap().all(),
                "all={f}"
            );
        }
        for bad in [
            r#"{"all":[]}"#,
            r#"{"all":{}}"#,
            r#"{"all":["invalid"]}"#,
            r#"{"all":[""]}"#,
            r#"{"all":["true","false"]}"#,
            r#"{"all":["true","1"]}"#,
            r#"{"all":["false","0"]}"#,
        ] {
            assert!(
                PruneFilters::parse(Some(bad), &["all"]).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn prune_dangling_honors_map_booleans_while_all_uses_key_names() {
        for bad in [
            r#"{"dangling":{"false":false}}"#,
            r#"{"dangling":{"0":false}}"#,
            r#"{"dangling":{"true":false}}"#,
            r#"{"dangling":{"1":false}}"#,
            r#"{"dangling":{"true":false,"false":false}}"#,
            r#"{"dangling":{"0":false,"1":false}}"#,
            r#"{"dangling":{"true":false,"1":false}}"#,
            r#"{"dangling":{"false":false,"0":false}}"#,
            r#"{"dangling":{"true":true,"false":true}}"#,
            r#"{"dangling":{"1":true,"0":true}}"#,
            r#"{"dangling":{"true":true,"0":true}}"#,
            r#"{"dangling":{"1":true,"false":true}}"#,
            r#"{"dangling":{"invalid":false}}"#,
            r#"{"dangling":{"true":true,"invalid":true}}"#,
            r#"{"dangling":{"false":true,"invalid":false}}"#,
        ] {
            assert!(
                PruneFilters::parse(Some(bad), &["dangling"]).is_err(),
                "expected error for {bad}"
            );
        }

        for (raw, expected) in [
            (r#"{"dangling":{"false":false,"true":true}}"#, true),
            (r#"{"dangling":{"0":false,"1":true}}"#, true),
            (r#"{"dangling":{"true":false,"1":true}}"#, true),
            (
                r#"{"dangling":{"true":true,"1":false,"false":false,"0":false}}"#,
                true,
            ),
            (r#"{"dangling":{"true":false,"false":true}}"#, false),
            (r#"{"dangling":{"1":false,"0":true}}"#, false),
            (r#"{"dangling":{"false":false,"0":true}}"#, false),
        ] {
            assert_eq!(
                PruneFilters::parse(Some(raw), &["dangling"])
                    .unwrap()
                    .dangling(),
                expected,
                "{raw}"
            );
        }

        // Volume `all` follows Moby's `filters.Get` key-name semantics.
        for (raw, expected) in [
            (r#"{"all":{"true":false}}"#, true),
            (r#"{"all":{"1":false}}"#, true),
            (r#"{"all":{"false":false}}"#, false),
            (r#"{"all":{"0":false}}"#, false),
        ] {
            assert_eq!(
                PruneFilters::parse(Some(raw), &["all"]).unwrap().all(),
                expected,
                "{raw}"
            );
        }
        for bad in [
            r#"{"all":{"true":true,"false":false}}"#,
            r#"{"all":{"true":false,"1":false}}"#,
        ] {
            assert!(
                PruneFilters::parse(Some(bad), &["all"]).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn prune_until_rejects_go_overflow_extremes_and_lowercase_rfc3339() {
        let none = BTreeMap::new();
        for bad in [
            "-9223372036854775808ns",
            "-2562047h47m16.854775808s",
            "-9223372036.854775808s",
            "-9223372036854.775808ms",
            "-9223372036854775.808us",
            "-9223372036854775.808\u{00b5}s",
            "-9223372036854775.808\u{03bc}s",
            "-2562047h47m16s854ms775us808ns",
            "-9223372036854775807ns1ns",
            "-9223372036.8547758079999999999s",
            "-2562047.788015215502222222h",
            "+9223372036854775808ns",
            "2562047h47m16.854775808s",
            "9223371974719179008",
            "9223371974719179008.0",
            "9223372036854775807",
            "9223372036854775807.999999999",
            "9223372036854775808",
            "2026-01-02T00:00:00z",
            "2026-01-02t00:00:00Z",
            "2026-01-02t00:00:00z",
        ] {
            let raw = serde_json::json!({"until": [bad]}).to_string();
            assert!(
                PruneFilters::parse(Some(&raw), &["until"]).is_err(),
                "expected invalid until={bad}"
            );
        }

        // Adjacent safe boundaries remain valid and match Moby.
        for valid in [
            "-9223372036854775807ns",
            "-2562047h47m16.854775807s",
            "+9223372036854775807ns",
            "2562047h47m16.854775807s",
            "9223371974719179007",
            "9223371974719179007.999999999",
        ] {
            let raw = serde_json::json!({"until": [valid]}).to_string();
            assert!(
                PruneFilters::parse(Some(&raw), &["until"]).is_ok(),
                "expected valid until={valid}"
            );
        }
        assert_eq!(
            parse_go_duration("1.99999999999999999999h"),
            Some(7_200_000_000_000)
        );
        let max_safe_unix =
            PruneFilters::parse(Some(r#"{"until":["9223371974719179007"]}"#), &["until"]).unwrap();
        assert!(max_safe_unix.admits("2020-01-01T00:00:00Z", &none));

        // Object `created` timestamps still accept lowercase RFC 3339 `t`/`z`.
        let upper_until =
            PruneFilters::parse(Some(r#"{"until":["2026-01-02T00:00:00Z"]}"#), &["until"]).unwrap();
        assert!(upper_until.admits("2026-01-01t23:59:59z", &none));
        assert!(!upper_until.admits("2026-01-02t00:00:01z", &none));
    }

    #[test]
    fn container_name_filters_match_canonical_names_and_regular_expressions() {
        for (pattern, matches, misses) in [
            ("^/app$", vec!["app"], vec!["app-worker", "my-app"]),
            ("^app$", vec!["app"], vec!["app-worker", "my-app"]),
            ("app", vec!["app", "app-worker", "my-app"], vec!["worker"]),
            ("^/app", vec!["app", "app-worker"], vec!["my-app"]),
            ("app$", vec!["app", "my-app"], vec!["app-worker"]),
            (
                "^/(web|worker)-[0-9]+$",
                vec!["web-1", "worker-12"],
                vec!["web-a", "api-1"],
            ),
            (r"^/app\.v1$", vec!["app.v1"], vec!["appXv1"]),
            ("//app", vec![], vec!["app"]),
            ("[", vec![], vec!["app"]),
        ] {
            for raw in [
                serde_json::json!({"name": [pattern]}),
                serde_json::json!({"name": {pattern: true}}),
            ] {
                let filters = Filters::parse(Some(&raw.to_string())).unwrap();
                for name in &matches {
                    assert!(filters.container_name_matches(name), "{pattern}: {name}");
                }
                for name in &misses {
                    assert!(!filters.container_name_matches(name), "{pattern}: {name}");
                }
            }
        }
    }

    #[test]
    fn container_name_filters_preserve_empty_and_multiple_value_semantics() {
        for raw in [r#"{}"#, r#"{"name": []}"#, r#"{"name": {"app": false}}"#] {
            assert!(Filters::parse(Some(raw))
                .unwrap()
                .container_name_matches("anything"));
        }
        let filters = Filters::parse(Some(r#"{"name": ["[", "^/app$", "^/worker$"]}"#)).unwrap();
        assert!(filters.container_name_matches("app"));
        assert!(filters.container_name_matches("worker"));
        assert!(!filters.container_name_matches("app-worker"));
        assert!(!filters.container_name_matches("other"));
    }
}
