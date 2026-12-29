//! TLS ClientHello inspection.
//!
//! Peeks at the first TLS record of a flow for the `server_name` extension
//! without consuming it. The credential interceptor uses it to decide whether
//! a redirected HTTPS flow belongs to a credential host, and the host network
//! stack to check the name a guest connects to against the egress watchlist.
//! Both follow the flow with [`HelloWatch`] for a second hello, which a server
//! asks for with a HelloRetryRequest and may take the name from.

/// Largest ClientHello a caller should buffer while looking for SNI.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// Result of inspecting the bytes buffered so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peek {
    /// More bytes are required before a decision can be made.
    Incomplete,
    /// A complete ClientHello carrying this server name.
    ServerName(String),
    /// Not a TLS ClientHello, or one that names no server.
    NoServerName,
    /// Opens as a TLS handshake but cannot be read as a ClientHello: a record
    /// version or length outside TLS, another message first, or a hello
    /// malformed anywhere, its server name included. A lenient server may still read a server name from it, so a
    /// caller that checks names must not take it as naming none.
    Unreadable,
}

/// Largest TLS plaintext record (RFC 8446 §5.1).
const MAX_RECORD: usize = 16 * 1024;

/// Inspect `buf` for a TLS ClientHello and extract its SNI.
///
/// The hello may span several handshake records, as TLS allows and servers
/// accept (RFC 8446 §5.1), so their fragments are joined before parsing:
/// reading only the first record let a guest hide the name it asks for by
/// splitting its hello.
pub fn peek_client_hello(buf: &[u8]) -> Peek {
    match buf.first() {
        None => return Peek::Incomplete,
        Some(0x16) => {}
        Some(_) => return Peek::NoServerName,
    }
    let mut handshake: Vec<u8> = Vec::new();
    let mut rest = buf;
    loop {
        // TLS record header: type(1) version(2) length(2)
        if rest.len() < 5 {
            return if rest.is_empty() || rest[0] == 0x16 {
                Peek::Incomplete
            } else {
                Peek::Unreadable
            };
        }
        if rest[0] != 0x16 || rest[1] != 0x03 {
            return Peek::Unreadable;
        }
        let record_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if record_len > MAX_RECORD {
            return Peek::Unreadable;
        }
        if rest.len() < 5 + record_len {
            return Peek::Incomplete;
        }
        handshake.extend_from_slice(&rest[5..5 + record_len]);
        rest = &rest[5 + record_len..];
        // Handshake header: type(1) length(3)
        if handshake.len() < 4 {
            continue;
        }
        if handshake[0] != 0x01 {
            return Peek::Unreadable;
        }
        let hs_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        if hs_len > MAX_CLIENT_HELLO {
            return Peek::Unreadable;
        }
        if handshake.len() >= 4 + hs_len {
            return parse_client_hello(&handshake[4..4 + hs_len]).unwrap_or(Peek::Unreadable);
        }
    }
}

/// The `random` of a ServerHello that is a HelloRetryRequest (RFC 8446 §4.1.3).
pub const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Handshake bytes that tell a ServerHello from a HelloRetryRequest: header(4)
/// version(2) random(32).
const SERVER_HELLO_RANDOM_END: usize = 38;

/// Follows a TLS flow for every ClientHello its server may read, not only the
/// first.
///
/// A TLS 1.3 server that answers a ClientHello with a HelloRetryRequest reads
/// a second one, still in the clear, and a lenient server takes the server
/// name from that one. A caller that judged a flow by the name in its first
/// hello must judge every further one too, or a guest names one host to the
/// caller and another to the server.
///
/// Show it the flow from its first byte: what the client sends before passing
/// it on ([`Self::client`]), what the server sends as it arrives
/// ([`Self::server`]). It is over once the server sends its own hello, or
/// anything else that is no HelloRetryRequest, as no ClientHello in the clear
/// follows that, and at once on a flow that does not open with a ClientHello.
#[derive(Default)]
pub struct HelloWatch {
    /// Client bytes not walked yet: less than one record.
    client: Vec<u8>,
    /// Client bytes still to pass over, of a record that carries no handshake.
    client_skip: usize,
    /// Handshake bytes the client sent that are not a whole ClientHello yet.
    hello: Vec<u8>,
    /// Whether the client has sent a whole ClientHello.
    opened: bool,
    /// Server bytes not walked yet: less than one record.
    server: Vec<u8>,
    /// Handshake bytes of the server's answer, until they show what it is.
    answer: Vec<u8>,
    /// Handshake bytes still to pass over, of a HelloRetryRequest.
    answer_skip: usize,
    over: bool,
}

impl HelloWatch {
    /// Nothing the client sends from here on is a ClientHello in the clear.
    pub fn is_over(&self) -> bool {
        self.over
    }

    /// Take the next bytes the client sent. Returns what each ClientHello
    /// they complete asks for, the flow's first included.
    ///
    /// Bytes that cannot be followed to a hello end the watch. After a hello
    /// they are reported as [`Peek::Unreadable`], since a lenient server may
    /// still read another from them; before any they are not, since such a
    /// flow never named a server.
    pub fn client(&mut self, bytes: &[u8]) -> Vec<Peek> {
        let mut hellos = Vec::new();
        if self.over {
            return hellos;
        }
        self.client.extend_from_slice(bytes);
        let mut at = 0;
        loop {
            let pass = self.client_skip.min(self.client.len() - at);
            at += pass;
            self.client_skip -= pass;
            let rest = &self.client[at..];
            // TLS record header: type(1) version(2) length(2)
            if rest.len() < 5 {
                break;
            }
            let record_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            match rest[0] {
                _ if rest[1] != 0x03 => return self.unreadable(hellos),
                // The change_cipher_spec of middlebox compatibility, an
                // alert, early data: a server passes over them to the hello.
                0x14 | 0x15 | 0x17 => {
                    at += 5;
                    self.client_skip = record_len;
                    continue;
                }
                0x16 if record_len <= MAX_RECORD => {}
                _ => return self.unreadable(hellos),
            }
            if rest.len() < 5 + record_len {
                break;
            }
            self.hello.extend_from_slice(&rest[5..5 + record_len]);
            at += 5 + record_len;
            // Handshake header: type(1) length(3). Until the server answers
            // with its own hello, a handshake message from the client is a
            // ClientHello, wherever in a record it starts.
            while self.hello.len() >= 4 {
                let hs_len =
                    u32::from_be_bytes([0, self.hello[1], self.hello[2], self.hello[3]]) as usize;
                if self.hello[0] != 0x01 || hs_len > MAX_CLIENT_HELLO {
                    return self.unreadable(hellos);
                }
                if self.hello.len() < 4 + hs_len {
                    break;
                }
                let Some(peek) = parse_client_hello(&self.hello[4..4 + hs_len]) else {
                    return self.unreadable(hellos);
                };
                self.hello.drain(..4 + hs_len);
                self.opened = true;
                hellos.push(peek);
            }
        }
        self.client.drain(..at);
        hellos
    }

    fn unreadable(&mut self, mut hellos: Vec<Peek>) -> Vec<Peek> {
        self.over = true;
        if self.opened {
            hellos.push(Peek::Unreadable);
        }
        hellos
    }

    /// Take the next bytes the server sent.
    pub fn server(&mut self, bytes: &[u8]) {
        if self.over {
            return;
        }
        self.server.extend_from_slice(bytes);
        let mut at = 0;
        loop {
            let rest = &self.server[at..];
            if rest.len() < 5 {
                break;
            }
            let record_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            // Its change_cipher_spec of middlebox compatibility follows a
            // HelloRetryRequest, and a warning alert may come before one;
            // anything else that is no handshake record is not an answer
            // that asks for another hello.
            let handshake = match rest[0] {
                0x14..=0x16 if rest[1] == 0x03 && record_len <= MAX_RECORD => rest[0] == 0x16,
                _ => {
                    self.over = true;
                    return;
                }
            };
            if rest.len() < 5 + record_len {
                break;
            }
            let mut payload = &rest[5..5 + record_len];
            at += 5 + record_len;
            if !handshake {
                continue;
            }
            loop {
                let pass = self.answer_skip.min(payload.len());
                payload = &payload[pass..];
                self.answer_skip -= pass;
                let want = SERVER_HELLO_RANDOM_END - self.answer.len();
                let take = want.min(payload.len());
                self.answer.extend_from_slice(&payload[..take]);
                payload = &payload[take..];
                if self.answer.first().is_some_and(|&kind| kind != 0x02) {
                    self.over = true;
                    return;
                }
                if self.answer.len() < SERVER_HELLO_RANDOM_END {
                    break;
                }
                if self.answer[6..] != HELLO_RETRY_RANDOM {
                    self.over = true;
                    return;
                }
                // A HelloRetryRequest: what follows its random is passed
                // over, and the answer to the next hello read the same way.
                let hs_len = u32::from_be_bytes([0, self.answer[1], self.answer[2], self.answer[3]])
                    as usize;
                self.answer_skip = (4 + hs_len).saturating_sub(SERVER_HELLO_RANDOM_END);
                self.answer.clear();
            }
        }
        self.server.drain(..at);
    }
}

/// `None` when the hello is malformed anywhere: a lenient server may still read
/// a name from one that a strict reading finds none in.
fn parse_client_hello(mut body: &[u8]) -> Option<Peek> {
    // version(2) random(32)
    body = body.get(34..)?;
    let session_len = *body.first()? as usize;
    body = body.get(1 + session_len..)?;
    let cipher_len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
    body = body.get(2 + cipher_len..)?;
    let compression_len = *body.first()? as usize;
    body = body.get(1 + compression_len..)?;
    if body.is_empty() {
        return Some(Peek::NoServerName);
    }
    let ext_len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
    let mut exts = body.get(2..)?;
    if exts.len() != ext_len {
        return None;
    }
    let mut named = None;
    while !exts.is_empty() {
        let header = exts.get(..4)?;
        let ext_type = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let data = exts.get(4..4 + len)?;
        // Sent twice, a server may take the name from either.
        if ext_type == 0x0000 && named.replace(parse_server_name(data)?).is_some() {
            return None;
        }
        exts = &exts[4 + len..];
    }
    Some(named.unwrap_or(Peek::NoServerName))
}

/// The name in a `server_name` extension; `None` when it is malformed, holds
/// more than one, or holds one that cannot be a host's.
fn parse_server_name(data: &[u8]) -> Option<Peek> {
    let list_len = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
    let mut list = data.get(2..)?;
    if list.len() != list_len {
        return None;
    }
    let mut named = None;
    while !list.is_empty() {
        let header = list.get(..3)?;
        let len = u16::from_be_bytes([header[1], header[2]]) as usize;
        let name = list.get(3..3 + len)?;
        if header[0] == 0 {
            let name = std::str::from_utf8(name).ok()?;
            if named.replace(host_name(name)?).is_some() {
                return None;
            }
        }
        list = &list[3 + len..];
    }
    Some(named.unwrap_or(Peek::NoServerName))
}

fn host_name(name: &str) -> Option<Peek> {
    // Some clients put the address they dial here, which names no host.
    if name.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(Peek::NoServerName);
    }
    let host = name.trim_end_matches('.');
    let valid = !host.is_empty()
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
    valid.then(|| Peek::ServerName(host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal TLS 1.2-style ClientHello record carrying `sni`.
    pub(crate) fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![0x00];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entry);
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        // an unrelated extension after SNI
        exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn extracts_sni_from_a_complete_hello() {
        let hello = client_hello(Some("API.Notion.com"));
        assert_eq!(
            peek_client_hello(&hello),
            Peek::ServerName("api.notion.com".into())
        );
        assert_eq!(
            peek_client_hello(&hello[..hello.len() - 1]),
            Peek::Incomplete
        );
        assert_eq!(peek_client_hello(&hello[..3]), Peek::Incomplete);
    }

    #[test]
    fn non_tls_and_sni_less_hellos_are_opaque() {
        assert_eq!(peek_client_hello(b"GET / HTTP/1.1\r\n"), Peek::NoServerName);
        assert_eq!(peek_client_hello(&client_hello(None)), Peek::NoServerName);
        assert_eq!(peek_client_hello(&[]), Peek::Incomplete);
    }

    /// A hello whose extensions are `exts`, each `(type, data)`, then `tail`.
    fn hello_with(exts: &[(u16, Vec<u8>)], tail: &[u8]) -> Vec<u8> {
        let mut all = Vec::new();
        for (kind, data) in exts {
            all.extend_from_slice(&kind.to_be_bytes());
            all.extend_from_slice(&(data.len() as u16).to_be_bytes());
            all.extend_from_slice(data);
        }
        all.extend_from_slice(tail);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 33]);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&(all.len() as u16).to_be_bytes());
        body.extend_from_slice(&all);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
        record.push(0x01);
        record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        record.extend_from_slice(&body);
        record
    }

    /// `server_name` data listing `names`, its length off by `off`.
    fn names(names: &[&[u8]], off: i32) -> Vec<u8> {
        let mut list = Vec::new();
        for name in names {
            list.push(0);
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name);
        }
        let mut data = ((list.len() as i32 + off) as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        data
    }

    #[test]
    fn a_malformed_or_ambiguous_server_name_is_unreadable_not_absent() {
        let good = names(&[b"pool.blocked.example"], 0);
        let named = Peek::ServerName("pool.blocked.example".into());
        assert_eq!(
            peek_client_hello(&hello_with(&[(0, good.clone())], &[])),
            named
        );
        for (why, exts, tail) in [
            (
                "list longer than its data",
                vec![(0, names(&[b"pool.blocked.example"], 9))],
                vec![],
            ),
            (
                "bytes after the list",
                vec![(0, names(&[b"pool.blocked.example"], -1))],
                vec![],
            ),
            ("no list", vec![(0, vec![])], vec![]),
            (
                "two names",
                vec![(0, names(&[b"front.example", b"pool.blocked.example"], 0))],
                vec![],
            ),
            (
                "two extensions",
                vec![(0, names(&[b"front.example"], 0)), (0, good.clone())],
                vec![],
            ),
            ("an empty name", vec![(0, names(&[b""], 0))], vec![]),
            ("only dots", vec![(0, names(&[b"."], 0))], vec![]),
            (
                "not a host name",
                vec![(0, names(&[b"pool.blocked.example\0"], 0))],
                vec![],
            ),
            ("not text", vec![(0, names(&[b"\xff.example"], 0))], vec![]),
            (
                "a cut extension after it",
                vec![(0, good.clone())],
                vec![0x00, 0x17],
            ),
        ] {
            let hello = hello_with(&exts, &tail);
            assert_eq!(peek_client_hello(&hello), Peek::Unreadable, "{why}");
        }
        // An address names no host, and a trailing dot changes no name.
        assert_eq!(
            peek_client_hello(&hello_with(&[(0, names(&[b"2001:db8::1"], 0))], &[])),
            Peek::NoServerName
        );
        assert_eq!(
            peek_client_hello(&hello_with(
                &[(0, names(&[b"pool.blocked.example."], 0))],
                &[]
            )),
            named
        );
    }

    /// `hello`'s handshake bytes re-framed as records of at most `size` bytes,
    /// after `empty` zero-length records.
    fn reframed(hello: &[u8], size: usize, empty: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..empty {
            out.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        }
        for chunk in hello[5..].chunks(size) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn a_hello_split_across_records_still_names_its_server() {
        let hello = client_hello(Some("pool.blocked.example"));
        for (size, empty) in [(1, 0), (2, 0), (7, 0), (40, 0), (40, 3)] {
            let split = reframed(&hello, size, empty);
            assert_eq!(
                peek_client_hello(&split),
                Peek::ServerName("pool.blocked.example".into()),
                "size {size} empty {empty}"
            );
            // every prefix is still waiting, never a verdict of no name
            for end in 0..split.len() {
                assert_eq!(peek_client_hello(&split[..end]), Peek::Incomplete);
            }
        }
    }

    #[test]
    fn a_handshake_opening_outside_tls_framing_is_unreadable() {
        let hello = client_hello(Some("pool.blocked.example"));
        // record version that is not TLS
        for version in [[0xfe, 0xff], [0xfe, 0xfd], [0x00, 0x02]] {
            let mut odd = hello.clone();
            odd[1..3].copy_from_slice(&version);
            assert_eq!(peek_client_hello(&odd), Peek::Unreadable);
        }
        // a record longer than TLS allows
        let mut long = vec![0x16, 0x03, 0x01, 0x40, 0x01];
        long.extend_from_slice(&[0u8; 16385]);
        assert_eq!(peek_client_hello(&long), Peek::Unreadable);
        // another record type before the hello is complete
        let mut cut = reframed(&hello, 10, 0);
        cut.truncate(15);
        cut.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]);
        assert_eq!(peek_client_hello(&cut), Peek::Unreadable);
        // a handshake message other than ClientHello
        let mut server_hello = hello.clone();
        server_hello[5] = 0x02;
        assert_eq!(peek_client_hello(&server_hello), Peek::Unreadable);
    }

    /// A ServerHello record with this `random` and nothing optional.
    fn server_hello(random: [u8; 32]) -> Vec<u8> {
        let mut record = vec![
            0x16, 0x03, 0x03, 0x00, 0x2c, 0x02, 0x00, 0x00, 0x28, 0x03, 0x03,
        ];
        record.extend_from_slice(&random);
        record.extend_from_slice(&[0x00, 0x13, 0x01, 0x00, 0x00, 0x00]);
        record
    }

    const CHANGE_CIPHER_SPEC: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

    #[test]
    fn a_hello_sent_again_for_a_retry_request_is_reported() {
        let first = client_hello(Some("front.example"));
        let second = client_hello(Some("Pool.Blocked.example"));
        let mut watch = HelloWatch::default();
        assert_eq!(
            watch.client(&first),
            [Peek::ServerName("front.example".into())]
        );
        // a warning alert, the request in pieces, then the server's change_cipher_spec
        watch.server(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70]);
        let retry = server_hello(HELLO_RETRY_RANDOM);
        for piece in retry.chunks(7) {
            watch.server(piece);
        }
        watch.server(&CHANGE_CIPHER_SPEC);
        assert!(!watch.is_over());
        // the client's change_cipher_spec, then its hello split across records and segments
        assert!(watch.client(&CHANGE_CIPHER_SPEC).is_empty());
        let split = reframed(&second, 40, 1);
        let (last, rest) = split.split_last().unwrap();
        for piece in rest.chunks(9) {
            assert!(watch.client(piece).is_empty());
        }
        assert_eq!(
            watch.client(&[*last]),
            [Peek::ServerName("pool.blocked.example".into())]
        );
        // only the server's own hello ends it; what the client sends then is not read
        assert!(!watch.is_over());
        watch.server(&server_hello([7; 32]));
        assert!(watch.is_over());
        assert!(watch.client(&second).is_empty());
    }

    #[test]
    fn a_hello_sent_ahead_of_the_servers_answer_is_reported() {
        let first = client_hello(Some("front.example"));
        let front = Peek::ServerName("front.example".into());
        // early data is passed over, a hello after it is not
        let mut ahead = first.clone();
        ahead.extend_from_slice(&CHANGE_CIPHER_SPEC);
        ahead.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x03, 0x01, 0x02, 0x03]);
        ahead.extend_from_slice(&client_hello(None));
        assert_eq!(
            HelloWatch::default().client(&ahead),
            [front.clone(), Peek::NoServerName]
        );
        // nor is one in the record that ends another
        let mut joined = first[5..].to_vec();
        joined.extend_from_slice(&client_hello(Some("pool.blocked.example"))[5..]);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(joined.len() as u16).to_be_bytes());
        record.extend_from_slice(&joined);
        assert_eq!(
            HelloWatch::default().client(&record),
            [front, Peek::ServerName("pool.blocked.example".into())]
        );
    }

    #[test]
    fn a_flow_its_server_answers_outright_is_followed_no_further() {
        let first = client_hello(Some("front.example"));
        for answer in [
            server_hello([7; 32]),
            vec![0x17, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
            b"HTTP/1.1 400 Bad Request\r\n".to_vec(),
        ] {
            let mut watch = HelloWatch::default();
            assert_eq!(watch.client(&first).len(), 1);
            watch.server(&answer);
            assert!(watch.is_over());
            // a TLS 1.2 key exchange, or a record encrypted under its keys
            assert!(watch
                .client(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x10, 0x00, 0x00, 0x00])
                .is_empty());
        }
    }

    #[test]
    fn bytes_that_cannot_be_followed_to_a_hello_are_unreadable_after_one() {
        let first = client_hello(Some("front.example"));
        for odd in [
            // another handshake message before the server answered
            vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x10, 0x00, 0x00, 0x00],
            // no TLS record
            vec![0x47, 0x45, 0x54, 0x20, 0x2f],
            vec![0x16, 0xfe, 0xfd, 0x00, 0x00],
            // a hello that does not parse
            vec![0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00],
        ] {
            let mut watch = HelloWatch::default();
            assert_eq!(watch.client(&first).len(), 1);
            assert_eq!(watch.client(&odd), [Peek::Unreadable]);
            assert!(watch.is_over());
            // a flow that opens with them named no server: nothing to follow
            let mut watch = HelloWatch::default();
            assert!(watch.client(&odd).is_empty());
            assert!(watch.is_over());
            assert!(watch.client(&first).is_empty());
        }
    }
}
