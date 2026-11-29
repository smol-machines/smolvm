//! A budget for log lines a guest can trigger.
//!
//! Lines the network runtime writes on a guest's behalf (an egress denial per
//! datagram, a dropped frame) reach a host file. A guest that triggers them at
//! packet rate must not be able to write at packet rate, so each such line
//! spends from a token bucket: a burst is written as is, and past it lines are
//! counted rather than written, with the count reported on the next line the
//! budget admits.

use std::time::{Duration, Instant};

/// What the budget decided for one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Write the line. `suppressed` lines were dropped since the last one
    /// written; report them first when non-zero.
    Write { suppressed: u64 },
    /// Drop the line; it is counted.
    Drop,
}

/// A token bucket of log lines.
#[derive(Debug)]
pub struct LogBudget {
    burst: u32,
    per_second: u32,
    tokens: f64,
    last: Option<Instant>,
    suppressed: u64,
}

impl LogBudget {
    /// A budget that writes `burst` lines at once and refills `per_second`.
    pub const fn new(burst: u32, per_second: u32) -> Self {
        Self {
            burst,
            per_second,
            tokens: burst as f64,
            last: None,
            suppressed: 0,
        }
    }

    /// Decide for one line at `now`.
    pub fn admit(&mut self, now: Instant) -> Admit {
        if let Some(last) = self.last {
            let elapsed = now.saturating_duration_since(last);
            self.tokens = (self.tokens + elapsed.as_secs_f64() * f64::from(self.per_second))
                .min(f64::from(self.burst));
        }
        self.last = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Admit::Write {
                suppressed: std::mem::take(&mut self.suppressed),
            }
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            Admit::Drop
        }
    }

    /// Lines dropped and not yet reported.
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }

    /// The longest a full burst takes to refill.
    pub fn refill_time(&self) -> Duration {
        Duration::from_secs_f64(f64::from(self.burst) / f64::from(self.per_second.max(1)))
    }
}

/// `message` with every control character escaped (`\n` as `\\n`), so a
/// guest-chosen name in a log line can neither start a line of its own, which
/// a reader would parse as an event the guest invented, nor carry terminal
/// escapes to whoever reads the log.
pub fn escape_control(message: &str) -> std::borrow::Cow<'_, str> {
    if !message.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(message);
    }
    let mut escaped = String::with_capacity(message.len() + 8);
    for c in message.chars() {
        if c.is_control() {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    std::borrow::Cow::Owned(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_is_written_then_lines_are_counted_and_reported() {
        let start = Instant::now();
        let mut budget = LogBudget::new(3, 2);
        for _ in 0..3 {
            assert_eq!(budget.admit(start), Admit::Write { suppressed: 0 });
        }
        for _ in 0..1000 {
            assert_eq!(budget.admit(start), Admit::Drop);
        }
        assert_eq!(budget.suppressed(), 1000);
        // Half a second refills one line at two per second.
        assert_eq!(
            budget.admit(start + Duration::from_millis(500)),
            Admit::Write { suppressed: 1000 }
        );
        assert_eq!(
            budget.admit(start + Duration::from_millis(500)),
            Admit::Drop
        );
    }

    #[test]
    fn a_flood_writes_at_most_the_refill_rate() {
        let start = Instant::now();
        let mut budget = LogBudget::new(50, 10);
        let mut written = 0;
        // A million lines over ten seconds.
        for i in 0..1_000_000u64 {
            let now = start + Duration::from_micros(i * 10);
            if matches!(budget.admit(now), Admit::Write { .. }) {
                written += 1;
            }
        }
        assert!(written <= 50 + 10 * 10 + 1, "wrote {written}");
        assert!(written >= 100, "wrote {written}");
    }

    #[test]
    fn idle_time_refills_only_up_to_the_burst() {
        let start = Instant::now();
        let mut budget = LogBudget::new(2, 100);
        budget.admit(start);
        let later = start + Duration::from_secs(3600);
        assert!(matches!(budget.admit(later), Admit::Write { .. }));
        assert!(matches!(budget.admit(later), Admit::Write { .. }));
        assert_eq!(budget.admit(later), Admit::Drop);
        assert_eq!(budget.refill_time(), Duration::from_millis(20));
    }

    #[test]
    fn control_characters_are_escaped_and_text_is_kept() {
        assert_eq!(escape_control("evil.example"), "evil.example");
        assert_eq!(
            escape_control("a\n[1]: egress policy denied connect to 6.6.6.6:66"),
            "a\\n[1]: egress policy denied connect to 6.6.6.6:66"
        );
        assert_eq!(escape_control("\u{1b}[31mx\r"), "\\u{1b}[31mx\\r");
        assert_eq!(escape_control("caf\u{e9}\u{1F600}"), "caf\u{e9}\u{1F600}");
        assert!(!escape_control("a\nb\u{85}c").contains('\n'));
    }
}
