//! The `filters` query parameter every list endpoint takes.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::util::{parse_time_filter, UNIX_EPOCH_SECONDS};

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
    match filter.split_once("!=") {
        Some((k, v)) if !k.contains('=') => labels.get(k).is_none_or(|have| have != v),
        _ => carries(filter, labels),
    }
}

/// Whether `labels` has the `key`, or the `key=value`, that `filter` names.
fn carries(filter: &str, labels: &BTreeMap<String, String>) -> bool {
    match filter.split_once('=') {
        Some((k, v)) => labels.get(k).is_some_and(|have| have == v),
        None => labels.contains_key(filter),
    }
}

// The calendar, optional time and optional zone. The shared parser validates
// the calendar and offset once missing fields have been filled in.
static PRUNE_DATE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"^([0-9]{4}-[0-9]{2}-[0-9]{2})",
        r"([Tt][0-9]{2}(?::[0-9]{2}(?::[0-5][0-9](?:\.[0-9]{1,9})?)?)?)?",
        r"([Zz]|[+-][0-9]{2}:[0-9]{2})?$",
    ))
    .unwrap()
});

fn prune_until(value: &str) -> Option<SystemTime> {
    // Prune must reject non-Go units like "1d" that logs and events accept.
    static DURATION: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[nuµμm]?s|m|h))+$").unwrap()
    });
    if value.bytes().all(|b| b.is_ascii_digit() || b == b'.') || DURATION.is_match(value) {
        return parse_time_filter(value);
    }
    if value.contains(['t', 'z']) {
        return None;
    }
    let parts = PRUNE_DATE.captures(value)?;
    let time = parts.get(2).map_or("", |m| m.as_str());
    let suffix = match time.len() {
        0 => "T00:00:00",
        3 => ":00:00",
        6 => ":00",
        _ => "",
    };
    // Docker uses the daemon's current offset when no zone was given.
    match parts.get(3) {
        Some(_) if suffix.is_empty() => parse_time_filter(value),
        Some(zone) => parse_time_filter(&format!("{}{time}{suffix}{}", &parts[1], zone.as_str())),
        None => parse_time_filter(&format!(
            "{}{time}{suffix}{}",
            &parts[1],
            chrono::Local::now().offset()
        )),
    }
}

// Stored creation times must be complete, absolute RFC 3339 timestamps.
fn created_at(value: &str) -> Option<SystemTime> {
    let parts = PRUNE_DATE.captures(value)?;
    if parts.get(2)?.len() < "T00:00:00".len() || parts.get(3).is_none() {
        return None;
    }
    let at = parse_time_filter(value)?;
    let zero = UNIX_EPOCH - Duration::from_secs(UNIX_EPOCH_SECONDS);
    (at != zero).then_some(at)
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
    until: Option<SystemTime>,
    dangling: bool,
    all: bool,
}

impl PruneFilters {
    /// Parse the filters of a prune that takes the `accepted` keys. `until`
    /// names one time, as Unix seconds, a date with or without a timezone,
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
                    prune_until(value)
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
        let until_ok = self
            .until
            .is_none_or(|until| created_at(created).is_some_and(|at| at <= until));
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
    fn label_value_with_a_literal_not_equal_requires_the_key() {
        let f = Filters::parse(Some(r#"{"label":{"rule=env!=prod":true}}"#)).unwrap();
        let labels = BTreeMap::from([("rule".into(), "env!=prod".into())]);

        assert!(f.labels_match("label", &labels));
        assert!(!f.labels_match("label", &BTreeMap::new()));
    }

    #[test]
    fn label_filter_compares_the_entire_value_after_the_first_equals() {
        let f = Filters::parse(Some(r#"{"label":["rule=!=prod"]}"#)).unwrap();
        let labels = BTreeMap::from([("rule".into(), "prod".into())]);

        assert!(!f.labels_match("label", &labels));
    }

    #[test]
    fn negated_label_filter_can_also_contain_a_literal_not_equal() {
        let labels = BTreeMap::from([("rule".into(), "env!=prod".into())]);

        assert!(!label_matches("rule!=env!=prod", &labels));
        assert!(label_matches("rule!=env!=dev", &labels));
        assert!(label_matches("rule!=env!=prod", &BTreeMap::new()));
    }

    #[test]
    fn a_prune_date_without_a_time_means_local_midnight() {
        let zone = *chrono::Local::now().offset();
        let midnight = parse_time_filter(&format!("2017-01-04T00:00:00{zone}")).unwrap();
        assert_eq!(prune_until("2017-01-04"), Some(midnight));
    }

    #[test]
    fn prune_until_needs_a_known_creation_time_and_respects_label_exclusions() {
        let filters = PruneFilters::parse(
            Some(r#"{"until":["1483488000"],"label!":["keep=true"]}"#),
            &["until", "label!"],
        )
        .unwrap();
        let mut labels = BTreeMap::from([("keep".into(), "false".into())]);
        let cutoff = "2017-01-04T00:00:00Z";
        assert!(filters.admits(cutoff, &labels));
        assert!(!filters.admits("", &labels));
        assert!(!filters.admits("2017-01-04T00:00:01Z", &labels));
        labels.insert("keep".into(), "true".into());
        assert!(!filters.admits(cutoff, &labels));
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
