//! TLS ClientHello inspection.
//!
//! Peeks at the first TLS record of a flow for the `server_name` extension
//! without consuming it. The credential interceptor uses it to decide whether
//! a redirected HTTPS flow belongs to a credential host, and the host network
//! stack to check the name a guest connects to against the egress watchlist.

/// Largest ClientHello a caller should buffer while looking for SNI.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// Result of inspecting the bytes buffered so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peek {
    /// More bytes are required before a decision can be made.
    Incomplete,
    /// A complete ClientHello carrying this server name.
    ServerName(String),
    /// Not a TLS ClientHello, or one without a usable SNI.
    NoServerName,
    /// Opens as a TLS handshake but cannot be read as a ClientHello: a record
    /// version or length outside TLS, another message first, or a malformed
    /// hello. A lenient server may still read a server name from it, so a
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
    let mut exts = body.get(2..2 + ext_len)?;
    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let data = exts.get(4..4 + len)?;
        if ext_type == 0x0000 {
            return Some(parse_server_name(data).unwrap_or(Peek::NoServerName));
        }
        exts = &exts[4 + len..];
    }
    Some(Peek::NoServerName)
}

fn parse_server_name(data: &[u8]) -> Option<Peek> {
    let list_len = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
    let mut list = data.get(2..2 + list_len)?;
    while list.len() >= 3 {
        let name_type = list[0];
        let len = u16::from_be_bytes([list[1], list[2]]) as usize;
        let name = list.get(3..3 + len)?;
        if name_type == 0 {
            let name = std::str::from_utf8(name).ok()?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
            {
                return Some(Peek::NoServerName);
            }
            return Some(Peek::ServerName(
                name.trim_end_matches('.').to_ascii_lowercase(),
            ));
        }
        list = &list[3 + len..];
    }
    Some(Peek::NoServerName)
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
}
