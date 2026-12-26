//! An operator-supplied egress watchlist: destinations to flag, or to block.
//!
//! The list holds SHA-256 digests, never names or addresses, so a copy of the
//! file (or this source) does not reveal what is watched. A guest DNS question
//! matches a `dns-sha256` entry when the digest of the queried name, or of any
//! of its parent domains, is listed; an outbound destination matches an
//! `ip-sha256` entry when the digest of its address's canonical text is listed.
//! A match records a signal; unless a matching line says `block`, the egress
//! policy still decides the traffic.
//!
//! File format, one entry per line, `#` comments and blank lines ignored:
//!
//! ```text
//! <label> dns-sha256:<64 lowercase hex> [block]
//! <label> ip-sha256:<64 lowercase hex> [block]
//! ```
//!
//! A line may end in `block`: a matching lookup is then answered as
//! nonexistent and a matching connection or datagram is dropped, as well as
//! recorded. The guest sees an ordinary failure, not a policy refusal. `block`
//! on a domain covers every name under it, and a line without an action is
//! never an exception to one: a name flagged under a blocked domain, or a
//! digest listed both ways, is still refused and reported under the blocking
//! line's label.
//!
//! `label` is 1 to 32 of `[a-z0-9_-]` and is what a match reports, so it should
//! be opaque. Names are hashed lowercased with any trailing dot removed
//! (`sha256("watched.example")`); addresses as Rust prints them (`192.0.2.7`,
//! `2001:db8::7`), with no port.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

/// Filename of the per-VM copy of the watchlist, in the VM's data directory.
/// `smolvm serve --egress-watchlist` writes it before boot and rewrites it when
/// the source changes; the network runtime reloads it when its mtime moves.
pub const EGRESS_WATCHLIST_FILE: &str = "egress-watchlist";

/// The most entries a list may hold, so a bad file can't exhaust memory.
const MAX_ENTRIES: usize = 1_000_000;

/// How often the runtime checks its copy of the list for a change.
const RELOAD_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// How long a repeated match on the same label and destination stays quiet,
/// so a workload hitting a watched destination at packet rate writes one line.
const REPEAT_QUIET: Duration = Duration::from_secs(60);

/// Distinct matches remembered for `REPEAT_QUIET`; cleared past this size.
const MAX_REMEMBERED_MATCHES: usize = 4096;

type Digest32 = [u8; 32];

/// A parsed watchlist: digests of names and of addresses, each with its label.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Watchlist {
    dns: HashMap<Digest32, Entry>,
    ip: HashMap<Digest32, Entry>,
    /// Some name entry refuses what it matches.
    blocks_names: bool,
}

/// Label recorded for a TLS opening whose server name cannot be read.
pub const UNREADABLE_HELLO_SIGNAL: &str = "tls-unreadable";

/// Label recorded for a DNS query whose question cannot be read.
pub const UNREADABLE_QUERY_SIGNAL: &str = "dns-unreadable";

/// What one line of the list says to do with a match.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    label: String,
    /// Refuse the lookup or connection as well as recording it.
    block: bool,
}

/// Why a watchlist file was refused, with the 1-based line it failed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchlistError {
    pub line: usize,
    pub reason: String,
}

impl std::fmt::Display for WatchlistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.reason)
    }
}

impl std::error::Error for WatchlistError {}

fn digest(text: &str) -> Digest32 {
    Sha256::digest(text.as_bytes()).into()
}

fn parse_digest(hex: &str) -> Option<Digest32> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn valid_label(label: &str) -> bool {
    (1..=32).contains(&label.len())
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

impl Watchlist {
    /// Parse a watchlist, refusing the whole file at the first bad line so a
    /// typo never silently drops entries.
    pub fn parse(text: &str) -> Result<Self, WatchlistError> {
        let mut list = Watchlist::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |reason: &str| WatchlistError {
                line: index + 1,
                reason: reason.to_string(),
            };
            let mut fields = line.split_whitespace();
            let (Some(label), Some(entry), action, None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(err("expected `<label> <kind>:<sha256> [block]`"));
            };
            let block = match action {
                None => false,
                Some("block") => true,
                Some(_) => return Err(err("the only action is `block`")),
            };
            if !valid_label(label) {
                return Err(err("label must be 1 to 32 of [a-z0-9_-]"));
            }
            let (kind, hex) = entry
                .split_once(':')
                .ok_or_else(|| err("expected `<kind>:<sha256>`"))?;
            let digest = parse_digest(hex)
                .ok_or_else(|| err("digest must be 64 lowercase hex characters"))?;
            let table = match kind {
                "dns-sha256" => &mut list.dns,
                "ip-sha256" => &mut list.ip,
                _ => return Err(err("kind must be dns-sha256 or ip-sha256")),
            };
            // The last line for a digest names it, but a line without an
            // action never takes back an earlier line's `block`.
            if block || !table.get(&digest).is_some_and(|entry| entry.block) {
                table.insert(
                    digest,
                    Entry {
                        label: label.to_string(),
                        block,
                    },
                );
            }
            if list.dns.len() + list.ip.len() > MAX_ENTRIES {
                return Err(err("too many entries"));
            }
        }
        list.blocks_names = list.dns.values().any(|entry| entry.block);
        Ok(list)
    }

    /// Read and parse a watchlist file.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn is_empty(&self) -> bool {
        self.dns.is_empty() && self.ip.is_empty()
    }

    /// The label of the entry `name` (as asked in a DNS question) matches: the
    /// name itself or any parent domain, most specific first, but a `block`
    /// entry before one that only flags.
    pub fn match_dns(&self, name: &str) -> Option<&str> {
        self.entry_dns(name).map(|entry| entry.label.as_str())
    }

    fn entry_dns(&self, name: &str) -> Option<&Entry> {
        if self.dns.is_empty() {
            return None;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        // A flagged name under a blocked domain is still blocked, so the walk
        // goes on past an entry that only flags, looking for one that blocks.
        let mut flagged = None;
        while !rest.is_empty() {
            if let Some(entry) = self.dns.get(&digest(rest)) {
                if entry.block {
                    return Some(entry);
                }
                flagged.get_or_insert(entry);
            }
            rest = rest.split_once('.').map_or("", |(_, parent)| parent);
        }
        flagged
    }

    /// The label of the entry `ip` matches, by the digest of its canonical text.
    pub fn match_ip(&self, ip: IpAddr) -> Option<&str> {
        self.entry_ip(ip).map(|entry| entry.label.as_str())
    }

    fn entry_ip(&self, ip: IpAddr) -> Option<&Entry> {
        if self.ip.is_empty() {
            return None;
        }
        // An IPv4-mapped or NAT64 IPv6 address reaches the same host as its
        // IPv4 form, so it must hash as that form too or a listed host is
        // reached by spelling. A NAT64 address may also be listed as written.
        let embedded = match ip {
            IpAddr::V6(v6) => crate::egress::embedded_ipv4(v6),
            IpAddr::V4(_) => None,
        };
        let written = self.ip.get(&digest(&ip.to_string()));
        let embedded = embedded.and_then(|v4| self.ip.get(&digest(&v4.to_string())));
        match (embedded, written) {
            // As for names, a line that only flags is no exception to a block.
            (Some(entry), Some(written)) if written.block && !entry.block => Some(written),
            (entry, written) => entry.or(written),
        }
    }
}

/// What the watchlist says about one lookup or destination.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// The label to record, unless the same match was recorded within the last minute.
    pub record: Option<String>,
    /// Refuse it: answer the lookup as nonexistent, or drop the connection.
    pub block: bool,
}

/// A VM's live view of its watchlist copy: reloaded when the file changes, and
/// remembering recent matches so a repeated one is recorded once per minute.
pub struct WatchlistSource {
    path: PathBuf,
    state: Mutex<SourceState>,
}

struct SourceState {
    list: Arc<Watchlist>,
    /// The mtime of the copy `list` was read from, or was last given up on.
    modified: Option<SystemTime>,
    checked: Instant,
    /// The copy changed and the read of it failed, so what it now refuses is
    /// unknown: the read is tried again at every lookup, and every lookup is
    /// refused until it succeeds.
    unread: bool,
    recent: HashMap<(String, String), Instant>,
}

impl WatchlistSource {
    /// Open the VM's copy at `path`, or `None` when there is none (the feature
    /// is off for this VM) or it does not parse.
    pub fn open(path: PathBuf) -> Option<Arc<Self>> {
        let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
        let list = match Watchlist::load(&path) {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "egress watchlist not loaded");
                return None;
            }
        };
        Some(Arc::new(Self {
            path,
            state: Mutex::new(SourceState {
                list: Arc::new(list),
                modified: Some(modified),
                checked: Instant::now(),
                unread: false,
                recent: HashMap::new(),
            }),
        }))
    }

    /// Replace the copy with `text` and have the next check load it, as the
    /// refresher's rewrite is loaded once the reload interval has passed.
    #[cfg(test)]
    pub(crate) fn rewrite(&self, text: &str) {
        std::fs::write(&self.path, text).unwrap();
        let mut state = self.state.lock().unwrap();
        state.modified = None;
        state.checked = Instant::now() - RELOAD_CHECK_INTERVAL;
    }

    /// The current list, reloading it first when the copy changed on disk. A
    /// copy that is gone or stops parsing keeps the last good list until it
    /// changes again. A read that fails for any other reason says nothing
    /// about the copy (a guest can make one fail by holding every descriptor
    /// the process may open), so the change stays unread: see
    /// [`SourceState::unread`].
    fn current(&self, state: &mut SourceState) -> Arc<Watchlist> {
        if state.unread || state.checked.elapsed() >= RELOAD_CHECK_INTERVAL {
            state.checked = Instant::now();
            let modified = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            if state.unread || modified != state.modified {
                match Watchlist::load(&self.path) {
                    Ok(list) => {
                        state.list = Arc::new(list);
                        state.modified = modified;
                        state.unread = false;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::InvalidData | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        tracing::warn!(
                            path = %self.path.display(),
                            error = %e,
                            "egress watchlist reload failed; keeping the previous list"
                        );
                        state.modified = modified;
                        state.unread = false;
                    }
                    Err(e) => {
                        // Once per change, not once per refused lookup.
                        if !state.unread {
                            tracing::warn!(
                                path = %self.path.display(),
                                error = %e,
                                "egress watchlist changed but could not be read; refusing egress until it is"
                            );
                        }
                        state.unread = true;
                    }
                }
            }
        }
        Arc::clone(&state.list)
    }

    /// What a match means for `dest`: the label to record, `None` when nothing
    /// matched or the same label and destination were recorded within the last
    /// minute, and whether to refuse it. Refusal never goes quiet, and while a
    /// changed copy is unread everything is refused, matched or not.
    fn record_once(
        &self,
        matched: impl FnOnce(&Watchlist) -> Option<Entry>,
        dest: &str,
    ) -> Verdict {
        let Ok(mut state) = self.state.lock() else {
            return Verdict::default();
        };
        let list = self.current(&mut state);
        let Some(entry) = matched(&list) else {
            return Verdict {
                record: None,
                block: state.unread,
            };
        };
        let key = (entry.label.clone(), dest.to_string());
        let now = Instant::now();
        let quiet = state
            .recent
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < REPEAT_QUIET);
        if !quiet {
            if state.recent.len() >= MAX_REMEMBERED_MATCHES {
                state.recent.clear();
            }
            state.recent.insert(key, now);
        }
        Verdict {
            record: (!quiet).then_some(entry.label),
            block: entry.block || state.unread,
        }
    }

    /// What the list says about a DNS question for `name`.
    pub fn observe_dns(&self, name: &str) -> Verdict {
        self.record_once(|list| list.entry_dns(name).cloned(), name)
    }

    /// What the list says about an outbound destination.
    pub fn observe_ip(&self, ip: IpAddr, dest: &str) -> Verdict {
        self.record_once(|list| list.entry_ip(ip).cloned(), dest)
    }

    /// What the list says about a TLS opening to `dest` whose server name
    /// cannot be read. It could be any name, so it is recorded, and refused
    /// when the list refuses any name: otherwise a guest reaches a blocked
    /// name by framing its hello so only the server reads it.
    pub fn observe_unreadable_hello(&self, dest: &str) -> Verdict {
        self.observe_unreadable(UNREADABLE_HELLO_SIGNAL, dest)
    }

    /// What the list says about a DNS query to `dest` whose question cannot
    /// be read. Like an unreadable hello it could ask for any name, so it is
    /// recorded, and refused when the list refuses any name: otherwise a
    /// guest resolves a blocked name by asking in a way only the resolver
    /// reads.
    pub fn observe_unreadable_query(&self, dest: &str) -> Verdict {
        self.observe_unreadable(UNREADABLE_QUERY_SIGNAL, dest)
    }

    fn observe_unreadable(&self, label: &str, dest: &str) -> Verdict {
        self.record_once(
            |list| {
                Some(Entry {
                    label: label.to_string(),
                    block: list.blocks_names,
                })
            },
            dest,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> String {
        digest(text).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn an_unreadable_hello_is_recorded_and_refused_only_where_names_are() {
        let dir = tempfile::tempdir().unwrap();
        let watch = dir.path().join("watch");
        std::fs::write(
            &watch,
            format!("w1 dns-sha256:{}\n", hex("watched.example")),
        )
        .unwrap();
        let source = WatchlistSource::open(watch.clone()).unwrap();
        let verdict = source.observe_unreadable_hello("203.0.113.7:443");
        assert_eq!(verdict.record.as_deref(), Some(UNREADABLE_HELLO_SIGNAL));
        assert!(!verdict.block);

        let block = dir.path().join("block");
        std::fs::write(
            &block,
            format!("w1 dns-sha256:{} block\n", hex("watched.example")),
        )
        .unwrap();
        let source = WatchlistSource::open(block).unwrap();
        assert!(source.observe_unreadable_hello("203.0.113.7:443").block);
        // a repeat is quiet but still refused
        let again = source.observe_unreadable_hello("203.0.113.7:443");
        assert!(again.record.is_none() && again.block);
    }

    #[test]
    fn a_name_matches_itself_or_any_parent_domain_case_insensitively() {
        let list =
            Watchlist::parse(&format!("w1 dns-sha256:{}\n", hex("watched.example"))).unwrap();
        assert_eq!(list.match_dns("watched.example"), Some("w1"));
        assert_eq!(list.match_dns("a.b.WATCHED.example."), Some("w1"));
        assert_eq!(list.match_dns("notwatched.example"), None);
        assert_eq!(list.match_dns("example"), None);
        assert_eq!(list.match_dns(""), None);
    }

    #[test]
    fn an_address_matches_by_its_canonical_text() {
        let list = Watchlist::parse(&format!(
            "# comment\n\nw2 ip-sha256:{}\nw3 ip-sha256:{}\n",
            hex("192.0.2.7"),
            hex("2001:db8::7")
        ))
        .unwrap();
        assert_eq!(list.match_ip("192.0.2.7".parse().unwrap()), Some("w2"));
        assert_eq!(
            list.match_ip("2001:0db8:0:0::7".parse().unwrap()),
            Some("w3")
        );
        assert_eq!(list.match_ip("192.0.2.8".parse().unwrap()), None);
        // The IPv4-mapped and NAT64 spellings are the same host.
        assert_eq!(
            list.match_ip("::ffff:192.0.2.7".parse().unwrap()),
            Some("w2")
        );
        assert_eq!(
            list.match_ip("64:ff9b::192.0.2.7".parse().unwrap()),
            Some("w2")
        );
        assert_eq!(list.match_ip("64:ff9b::192.0.2.8".parse().unwrap()), None);
        // A NAT64 address listed as written still matches.
        let list =
            Watchlist::parse(&format!("w4 ip-sha256:{}\n", hex("64:ff9b::c000:207"))).unwrap();
        assert_eq!(
            list.match_ip("64:ff9b::192.0.2.7".parse().unwrap()),
            Some("w4")
        );
    }

    #[test]
    fn a_bad_line_refuses_the_whole_file_naming_the_line() {
        for (text, line) in [
            ("w1 dns-sha256:zz\n", 1),
            ("\nUPPER dns-sha256:00\n", 2),
            ("w1 md5:0000\n", 1),
            ("w1\n", 1),
            ("w1 dns-sha256:x y\n", 1),
        ] {
            assert_eq!(Watchlist::parse(text).unwrap_err().line, line, "{text:?}");
        }
        let wrong_kind = format!("w1 url-sha256:{}\n", hex("x"));
        assert!(Watchlist::parse(&wrong_kind).is_err());
    }

    #[test]
    fn a_repeated_match_is_recorded_once_and_a_changed_file_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(EGRESS_WATCHLIST_FILE);
        std::fs::write(&path, format!("w1 dns-sha256:{}\n", hex("watched.example"))).unwrap();
        let source = WatchlistSource::open(path.clone()).unwrap();
        assert_eq!(
            source.observe_dns("watched.example").record.as_deref(),
            Some("w1")
        );
        assert_eq!(
            source.observe_dns("watched.example").record,
            None,
            "quiet on repeat"
        );
        assert_eq!(source.observe_dns("other.example"), Verdict::default());

        std::fs::write(&path, format!("w9 dns-sha256:{}\n", hex("other.example"))).unwrap();
        let mtime = SystemTime::now() + Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        source.state.lock().unwrap().checked = Instant::now() - RELOAD_CHECK_INTERVAL;
        assert_eq!(
            source.observe_dns("other.example").record.as_deref(),
            Some("w9")
        );
    }

    /// A `block` entry refuses every match, including the repeats it no longer
    /// records; an entry without it only records.
    #[test]
    fn a_block_entry_refuses_each_match_and_records_it_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(EGRESS_WATCHLIST_FILE);
        std::fs::write(
            &path,
            format!(
                "b1 dns-sha256:{} block\nw1 dns-sha256:{}\nb2 ip-sha256:{} block\n",
                hex("blocked.example"),
                hex("watched.example"),
                hex("192.0.2.9"),
            ),
        )
        .unwrap();
        let source = WatchlistSource::open(path).unwrap();
        let first = source.observe_dns("pool.blocked.example");
        assert_eq!((first.record.as_deref(), first.block), (Some("b1"), true));
        let repeat = source.observe_dns("pool.blocked.example");
        assert_eq!(
            (repeat.record, repeat.block),
            (None, true),
            "refused even when quiet"
        );
        let flagged = source.observe_dns("watched.example");
        assert_eq!(
            (flagged.record.as_deref(), flagged.block),
            (Some("w1"), false)
        );
        assert!(
            source
                .observe_ip("192.0.2.9".parse().unwrap(), "192.0.2.9:443")
                .block
        );
        assert!(
            !source
                .observe_ip("192.0.2.10".parse().unwrap(), "192.0.2.10:443")
                .block
        );
    }

    /// A line that only flags is not an exception to a `block`: not for a name
    /// under a blocked domain, and not for the same digest listed again.
    #[test]
    fn a_flag_line_does_not_lift_a_block() {
        let list = Watchlist::parse(&format!(
            "b1 dns-sha256:{} block\nw1 dns-sha256:{}\nw2 dns-sha256:{}\n\
             b2 ip-sha256:{ip} block\nw3 ip-sha256:{ip}\n",
            hex("blocked.example"),
            hex("pool.blocked.example"),
            hex("blocked.example"),
            ip = hex("192.0.2.9"),
        ))
        .unwrap();
        for name in [
            "blocked.example",
            "www.blocked.example",
            "pool.blocked.example",
            "eu.pool.blocked.example",
        ] {
            let entry = list.entry_dns(name).unwrap();
            assert_eq!((entry.label.as_str(), entry.block), ("b1", true), "{name}");
        }
        let entry = list.entry_ip("192.0.2.9".parse().unwrap()).unwrap();
        assert_eq!((entry.label.as_str(), entry.block), ("b2", true));
        // without a block in the way, the most specific entry still names the match
        let list = Watchlist::parse(&format!(
            "w1 dns-sha256:{}\nw2 dns-sha256:{}\nw3 dns-sha256:{}\nw4 dns-sha256:{}\n",
            hex("watched.example"),
            hex("a.watched.example"),
            hex("twice.example"),
            hex("twice.example"),
        ))
        .unwrap();
        assert_eq!(list.match_dns("x.a.watched.example"), Some("w2"));
        assert_eq!(list.match_dns("b.watched.example"), Some("w1"));
        assert_eq!(list.match_dns("twice.example"), Some("w4"));
    }

    /// A changed copy whose read fails is not taken as loaded: it is read again
    /// at the next lookup, and until then nothing gets past the stale list.
    #[cfg(unix)]
    #[test]
    fn a_changed_copy_that_cannot_be_read_refuses_until_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(EGRESS_WATCHLIST_FILE);
        std::fs::write(&path, format!("w1 dns-sha256:{}\n", hex("watched.example"))).unwrap();
        let source = WatchlistSource::open(path.clone()).unwrap();

        // A directory under the name fails the read, whoever runs the test, as
        // a process out of descriptors would.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        {
            let mut state = source.state.lock().unwrap();
            state.checked = Instant::now() - RELOAD_CHECK_INTERVAL;
            // Whatever the clock's grain made of the directory's mtime.
            state.modified = None;
        }
        let unmatched = source.observe_dns("new.example");
        assert_eq!((unmatched.record, unmatched.block), (None, true));
        let matched = source.observe_dns("watched.example");
        assert_eq!(
            (matched.record.as_deref(), matched.block),
            (Some("w1"), true)
        );
        assert!(
            source
                .observe_ip("192.0.2.9".parse().unwrap(), "192.0.2.9:443")
                .block
        );

        // Readable again: the very next lookup reads it, with no wait for the
        // next periodic check.
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(
            &path,
            format!("b1 dns-sha256:{} block\n", hex("new.example")),
        )
        .unwrap();
        let blocked = source.observe_dns("new.example");
        assert_eq!(
            (blocked.record.as_deref(), blocked.block),
            (Some("b1"), true)
        );
        assert_eq!(source.observe_dns("other.example"), Verdict::default());
    }

    /// A copy that does not parse, or is gone, is the copy's fault: the last
    /// good list stays in force and nothing else is refused.
    #[test]
    fn a_changed_copy_that_does_not_parse_keeps_the_last_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(EGRESS_WATCHLIST_FILE);
        std::fs::write(
            &path,
            format!("b1 dns-sha256:{} block\n", hex("blocked.example")),
        )
        .unwrap();
        let source = WatchlistSource::open(path.clone()).unwrap();
        let due = || source.state.lock().unwrap().checked = Instant::now() - RELOAD_CHECK_INTERVAL;

        std::fs::write(&path, "not a watchlist line\n").unwrap();
        // Whatever the clock's grain made of the rewrite's mtime.
        source.state.lock().unwrap().modified = None;
        due();
        assert!(source.observe_dns("blocked.example").block);
        assert_eq!(source.observe_dns("other.example"), Verdict::default());

        std::fs::remove_file(&path).unwrap();
        due();
        assert!(source.observe_dns("blocked.example").block);
        assert_eq!(source.observe_dns("other.example"), Verdict::default());
    }

    #[test]
    fn an_unknown_action_refuses_the_file() {
        let line = format!("b1 dns-sha256:{} drop\n", hex("x.example"));
        assert_eq!(Watchlist::parse(&line).unwrap_err().line, 1);
    }

    #[test]
    fn no_copy_means_no_source() {
        let dir = tempfile::tempdir().unwrap();
        assert!(WatchlistSource::open(dir.path().join(EGRESS_WATCHLIST_FILE)).is_none());
    }
}
