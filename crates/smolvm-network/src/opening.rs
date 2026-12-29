//! What the first bytes a guest sends on an outbound TCP connection say about
//! the connection.
//!
//! Two openings are worth knowing about. A stratum handshake is a miner logging
//! in to its pool, which no other program sends, so it is evidence of mining
//! whatever the pool's name or address: a list of pools only ever covers the
//! pools someone has seen. A TLS ClientHello names the server the guest wants,
//! which the egress watchlist can match even when the guest resolved that name
//! without asking the gateway's DNS (DNS over HTTPS, or an address baked in).

use smolvm_protocol::sni::{peek_client_hello, Peek, MAX_CLIENT_HELLO};

/// The most opening bytes held while waiting for a verdict: one whole TLS
/// record. Anything longer gets [`Opening::Other`].
pub const MAX_OPENING_BYTES: usize = 5 + MAX_CLIENT_HELLO;

/// The longest first line read as a possible stratum request. A stratum login
/// is one JSON object of a few hundred bytes on its own line.
const MAX_STRATUM_LINE: usize = 4096;

/// Stratum methods a miner opens with. Each belongs to a mining protocol and
/// to nothing else, so a match is not a guess about what the program is.
const STRATUM_METHODS: &[&str] = &[
    // Stratum v1 (Bitcoin and most proof-of-work coins), opened by
    // ccminer, cpuminer and cgminer.
    "mining.subscribe",
    "mining.authorize",
    "mining.configure",
    "mining.extranonce.subscribe",
    // EthereumStratum and its proxies.
    "eth_submitLogin",
];

/// The longest request head read while looking for `Host`; a longer one is
/// [`Opening::Other`].
const MAX_HTTP_HEAD: usize = 16 * 1024;

/// Methods read for a `Host` header, each with the space that ends it.
/// `CONNECT` is left out: its target is a tunnel destination, not the `Host`.
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"HEAD ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"OPTIONS ",
    b"TRACE ",
];

/// What a connection's opening bytes are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opening {
    /// A miner's stratum handshake; carries the method it opened with.
    Stratum(&'static str),
    /// A TLS ClientHello asking for this server name, lowercased.
    ServerName(String),
    /// A TLS handshake opening that cannot be read as a ClientHello, or one
    /// fragmented past [`MAX_OPENING_BYTES`]. A lenient server may still read
    /// a name from it, so the name it asks for is unknown, not absent.
    UnreadableHello,
    /// A plain HTTP request naming this server (lowercased, port removed) in
    /// its one `Host` header.
    HttpHost(String),
    /// Anything else, including a ClientHello without a name.
    Other,
}

/// Classify the bytes a guest has sent on a connection so far, or `None` when
/// more of them are needed. Never `None` once `bytes` reach
/// [`MAX_OPENING_BYTES`].
pub fn classify(bytes: &[u8]) -> Option<Opening> {
    let verdict = match bytes.first()? {
        0x16 => match peek_client_hello(bytes) {
            Peek::Incomplete => None,
            Peek::ServerName(name) => Some(Opening::ServerName(name)),
            Peek::NoServerName => Some(Opening::Other),
            Peek::Unreadable => Some(Opening::UnreadableHello),
        },
        b'{' => match bytes.iter().position(|&b| b == b'\n') {
            Some(end) => {
                Some(stratum_method(&bytes[..end]).map_or(Opening::Other, Opening::Stratum))
            }
            None if bytes.len() >= MAX_STRATUM_LINE => Some(Opening::Other),
            None => None,
        },
        first if first.is_ascii_uppercase() => classify_http(bytes),
        _ => Some(Opening::Other),
    };
    match verdict {
        None if bytes.len() >= MAX_OPENING_BYTES && bytes[0] == 0x16 => {
            Some(Opening::UnreadableHello)
        }
        None if bytes.len() >= MAX_OPENING_BYTES => Some(Opening::Other),
        verdict => verdict,
    }
}

/// Classify an opening that may be an HTTP/1 request: `None` while it could
/// still become one, or while its headers are incomplete.
fn classify_http(bytes: &[u8]) -> Option<Opening> {
    let known = HTTP_METHODS.iter().any(|method| bytes.starts_with(method));
    if !known {
        // Still a prefix of a method (`GE`, `POS`): wait for the next bytes.
        let partial = HTTP_METHODS.iter().any(|method| method.starts_with(bytes));
        return if partial { None } else { Some(Opening::Other) };
    }
    let Some(end) = head_end(bytes) else {
        // If the blank line is not found, either the headers are incomplete
        // or this is not an HTTP/1 request.
        return if bytes.len() >= MAX_HTTP_HEAD {
            Some(Opening::Other)
        } else {
            None
        };
    };
    if end > MAX_HTTP_HEAD {
        return Some(Opening::Other);
    }
    Some(http_host(&bytes[..end]).map_or(Opening::Other, Opening::HttpHost))
}

/// Where a request head ends: at its first blank line, whether lines end in
/// `\r\n` or, as lenient servers accept, a bare `\n`.
fn head_end(bytes: &[u8]) -> Option<usize> {
    let mut line_start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if byte == b'\n' {
            if matches!(&bytes[line_start..i], b"" | b"\r") {
                return Some(line_start);
            }
            line_start = i + 1;
        }
    }
    None
}

/// The `Host` of a request head (request line and headers, up to the final
/// blank line), when the request names exactly one. Anything a server and a
/// filter could read differently is refused rather than guessed at: a repeated
/// `Host`, an absolute-form target (servers prefer the URI's host), or a
/// request head that is not UTF-8.
fn http_host(head: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.lines();
    let target = lines.next()?.split(' ').nth(1)?;
    if target.contains("://") {
        return None;
    }
    let mut host = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") && host.replace(value.trim()).is_some() {
            return None;
        }
    }
    let host = host?;
    // `[v6]:port`, `name:port`, or a bare name.
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.0,
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    (!name.is_empty()).then_some(name)
}

/// The stratum method `line` requests, when it is a stratum request.
fn stratum_method(line: &[u8]) -> Option<&'static str> {
    let request: serde_json::Value = serde_json::from_slice(line).ok()?;
    let method = request.get("method")?.as_str()?;
    if let Some(known) = STRATUM_METHODS.iter().copied().find(|m| *m == method) {
        return Some(known);
    }
    // The CryptoNote stratum XMRig speaks opens with a bare `login`, a word
    // plenty of JSON-RPC services use, so it counts only with the pool login's
    // own fields: the wallet as `login` and the worker password as `pass`.
    let params = request.get("params")?.as_object()?;
    (method == "login" && params.contains_key("login") && params.contains_key("pass"))
        .then_some("login")
}

#[cfg(test)]
/// A minimal TLS ClientHello record carrying `sni`.
pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni.as_bytes());
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    let mut exts = vec![0x00, 0x00];
    exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&list);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_split_hello_names_its_server_and_an_odd_one_is_unreadable() {
        let hello = client_hello("pool.blocked.example");
        let mut split = Vec::new();
        for chunk in hello[5..].chunks(3) {
            split.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, chunk.len() as u8]);
            split.extend_from_slice(chunk);
        }
        assert_eq!(
            classify(&split),
            Some(Opening::ServerName("pool.blocked.example".into()))
        );
        let mut odd = hello.clone();
        odd[1] = 0xfe;
        assert_eq!(classify(&odd), Some(Opening::UnreadableHello));
        // endless empty records give up as unreadable, not as no name
        let empty: Vec<u8> = [0x16, 0x03, 0x01, 0x00, 0x00]
            .iter()
            .copied()
            .cycle()
            .take(MAX_OPENING_BYTES + 5)
            .collect();
        assert_eq!(classify(&empty), Some(Opening::UnreadableHello));
    }

    #[test]
    fn miners_opening_their_pool_login_are_stratum() {
        // ccminer, as it opened to pool.nerbus.com on 2026-10-19.
        let ccminer = br#"{"id": 1, "method": "mining.subscribe", "params": ["ccminer/2.3.1"]}"#;
        let xmrig = br#"{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx","pass":"x","agent":"XMRig/6.21.0"}}"#;
        let eth = br#"{"id":1,"method":"eth_submitLogin","params":["0xabc"],"worker":"rig"}"#;
        for (line, method) in [
            (&ccminer[..], "mining.subscribe"),
            (&xmrig[..], "login"),
            (&eth[..], "eth_submitLogin"),
        ] {
            let mut opening = line.to_vec();
            opening.push(b'\n');
            assert_eq!(classify(&opening), Some(Opening::Stratum(method)));
        }
    }

    #[test]
    fn other_json_rpc_and_other_protocols_are_not_stratum() {
        for opening in [
            &br#"{"jsonrpc":"2.0","id":1,"method":"login","params":{"user":"a","password":"b"}}"#[..],
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
            br#"{"method":"mining.subscribe""#,
            b"{not json at all}",
        ] {
            let mut opening = opening.to_vec();
            opening.push(b'\n');
            assert_eq!(classify(&opening), Some(Opening::Other), "{opening:?}");
        }
        // An HTTP request without a `Host` is not named.
        assert_eq!(classify(b"GET / HTTP/1.1\r\n\r\n"), Some(Opening::Other));
        assert_eq!(classify(b"SSH-2.0-OpenSSH_9.6\r\n"), Some(Opening::Other));
    }

    #[test]
    fn an_opening_waits_for_its_whole_line_or_record_but_not_forever() {
        assert_eq!(classify(b""), None);
        assert_eq!(classify(br#"{"id": 1, "method": "mining.sub"#), None);
        assert_eq!(classify(&[b'{'; MAX_STRATUM_LINE]), Some(Opening::Other));
        let hello = client_hello("Pool.Example.com");
        assert_eq!(classify(&hello[..hello.len() - 1]), None);
        assert_eq!(
            classify(&hello),
            Some(Opening::ServerName("pool.example.com".into()))
        );
    }

    /// Classify a complete HTTP request whose request line and headers are
    /// `head`, joined by `\r\n` and without the final blank line. This function
    /// appends that blank line (`\r\n\r\n`), so the request is whole and
    /// [`classify`] gives a verdict rather than waiting for more bytes.
    fn http(head: &str) -> Option<Opening> {
        classify(format!("{head}\r\n\r\n").as_bytes())
    }

    #[test]
    fn an_http_request_is_named_by_its_host_header() {
        // The verdict `classify` gives for a request naming `name`.
        let host = |name: &str| Some(Opening::HttpHost(name.to_string()));
        for (head, name) in [
            ("GET / HTTP/1.1\r\nHost: Example.COM", "example.com"),
            (
                "POST /a HTTP/1.1\r\nAccept: */*\r\nhost:example.com:8080",
                "example.com",
            ),
            ("GET / HTTP/1.1\r\nHost: example.com.", "example.com"),
            ("GET / HTTP/1.1\r\nHost: [2001:db8::1]:443", "2001:db8::1"),
        ] {
            assert_eq!(http(head), host(name), "{head:?}");
        }
    }

    #[test]
    fn an_http_request_with_an_ambiguous_host_is_not_named() {
        for head in [
            "GET / HTTP/1.1\r\nAccept: */*",
            "GET / HTTP/1.1\r\nHost: a.test\r\nHost: a.test",
            "GET / HTTP/1.1\r\nHost: a.test\r\nHOST: b.test",
            "GET http://b.test/ HTTP/1.1\r\nHost: a.test",
            "CONNECT b.test:443 HTTP/1.1\r\nHost: a.test",
            "GET / HTTP/1.1\r\nHost: ",
        ] {
            assert_eq!(http(head), Some(Opening::Other), "{head:?}");
        }
    }

    #[test]
    fn an_http_request_waits_for_its_headers_but_not_forever() {
        assert_eq!(classify(b"G"), None);
        assert_eq!(classify(b"POS"), None);
        assert_eq!(classify(b"GET / HTTP/1.1\r\nHost: a.test\r\n"), None);
        assert_eq!(classify(b"GETX / HTTP/1.1\r\n\r\n"), Some(Opening::Other));
        // Lines may end in a bare LF; a body after the head is not read.
        let host = Some(Opening::HttpHost("a.test".into()));
        for head in [
            &b"GET / HTTP/1.1\nHost: a.test\n\n"[..],
            b"GET / HTTP/1.1\r\nHost: a.test\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.test\r\n\r\nx\ny",
        ] {
            assert_eq!(classify(head), host, "{head:?}");
        }
        assert_eq!(classify(b"GET / HTTP/1.1\nHost: a.test\n"), None);
        assert_eq!(
            classify(b"GET / HTTP/1.1\nHost: a.test\nHost: b.test\n\n"),
            Some(Opening::Other)
        );
        assert_eq!(classify(b"SSH-2.0-OpenSSH_9.6\r\n"), Some(Opening::Other));
        let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
        long.resize(MAX_OPENING_BYTES, b'a');
        assert_eq!(classify(&long), Some(Opening::Other));
    }
}
