//! Extra CA roots a machine trusts beside the public ones.
//!
//! A machine's extra roots are PEM certificates its owner adds so the guest's
//! clients and the credential interceptor accept hosts whose certificates come
//! from a private CA. They are checked once, when they reach the machine
//! (create, update, an API request), and stored in its record re-encoded, so
//! nothing but well-formed certificates ever reaches a guest bundle or the
//! interceptor, and a restart never depends on the file they were read from.

use base64::Engine;

/// Largest PEM text accepted, enough for a host's whole system bundle.
pub const MAX_EXTRA_ROOTS_BYTES: usize = 2 * 1024 * 1024;

/// Check `pem` holds only X.509 certificates, at least one, each parsing as a
/// trust anchor, and return them re-encoded as PEM. Text outside PEM blocks
/// (comments, `openssl x509 -text` output) is dropped; any other PEM block,
/// such as a private key, is refused so it is never stored or sent to a guest.
pub fn validate_extra_roots(pem: &str) -> Result<String, String> {
    if pem.len() > MAX_EXTRA_ROOTS_BYTES {
        return Err(format!(
            "extra CA roots are {} bytes, more than the {} allowed",
            pem.len(),
            MAX_EXTRA_ROOTS_BYTES
        ));
    }
    let mut out = String::new();
    let mut count = 0usize;
    let mut reader = pem.as_bytes();
    for item in rustls_pemfile::read_all(&mut reader) {
        let item = item.map_err(|e| format!("extra CA roots are not valid PEM: {e}"))?;
        let der = match item {
            rustls_pemfile::Item::X509Certificate(der) => der,
            rustls_pemfile::Item::Pkcs1Key(_)
            | rustls_pemfile::Item::Pkcs8Key(_)
            | rustls_pemfile::Item::Sec1Key(_) => {
                return Err(
                    "extra CA roots contain a private key; pass only certificates".to_string(),
                )
            }
            _ => {
                return Err(
                    "extra CA roots contain a PEM block that is not a certificate".to_string(),
                )
            }
        };
        count += 1;
        rustls::RootCertStore::empty()
            .add(der.clone())
            .map_err(|e| format!("extra CA root {count} is not a usable certificate: {e}"))?;
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        for line in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    if count == 0 {
        return Err("extra CA roots hold no PEM certificate".to_string());
    }
    Ok(out)
}

/// The certificates of a system trust bundle that [`validate_extra_roots`]
/// accepts, re-encoded, and how many it left out. A host's store can hold a
/// legacy root nothing here parses; that one root is dropped rather than
/// refusing the whole bundle. Anything but certificates is dropped too.
pub fn usable_roots(pem: &str) -> (String, usize) {
    let mut out = String::new();
    let mut dropped = 0;
    let mut reader = pem.as_bytes();
    for item in rustls_pemfile::read_all(&mut reader) {
        let Ok(rustls_pemfile::Item::X509Certificate(der)) = item else {
            dropped += 1;
            continue;
        };
        let one = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(der.as_ref())
        );
        match validate_extra_roots(&one) {
            Ok(cert) => out.push_str(&cert),
            Err(_) => dropped += 1,
        }
    }
    (out, dropped)
}

/// Join several PEM texts (files read one after another) into one, each
/// ending in a newline, for [`validate_extra_roots`].
pub fn join_pem<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(part);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_pem(name: &str) -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn certificates_are_kept_and_re_encoded() {
        let a = ca_pem("Corp Root A");
        let b = ca_pem("Corp Root B");
        let input = format!("# corp roots\n{a}\nsome openssl text\n{b}");
        let out = validate_extra_roots(&input).unwrap();
        assert_eq!(out.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(!out.contains("corp roots") && !out.contains("openssl text"));
        // the same certificates, byte for byte once decoded
        let ders = |pem: &str| {
            rustls_pemfile::certs(&mut pem.as_bytes())
                .map(|c| c.unwrap().as_ref().to_vec())
                .collect::<Vec<_>>()
        };
        assert_eq!(ders(&out), ders(&format!("{a}{b}")));
        // validating the output again changes nothing
        assert_eq!(validate_extra_roots(&out).unwrap(), out);
    }

    #[test]
    fn garbage_keys_and_empty_input_are_refused() {
        assert!(validate_extra_roots("").unwrap_err().contains("no PEM"));
        assert!(validate_extra_roots("not a certificate at all")
            .unwrap_err()
            .contains("no PEM"));
        let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let with_key = format!("{}{key}", ca_pem("Corp"));
        assert!(validate_extra_roots(&with_key)
            .unwrap_err()
            .contains("private key"));
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(validate_extra_roots(broken)
            .unwrap_err()
            .contains("not a usable certificate"));
        let csr = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n";
        assert!(validate_extra_roots(csr).is_err());
    }

    #[test]
    fn oversized_input_is_refused_before_parsing() {
        let big = "x".repeat(MAX_EXTRA_ROOTS_BYTES + 1);
        assert!(validate_extra_roots(&big).unwrap_err().contains("bytes"));
    }

    #[test]
    fn usable_roots_drop_what_does_not_parse_and_keep_the_rest() {
        let good = ca_pem("Good Root");
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let (kept, dropped) = usable_roots(&format!("{broken}{good}"));
        assert_eq!(dropped, 1);
        assert_eq!(kept, validate_extra_roots(&good).unwrap());
    }

    #[test]
    fn join_pem_separates_files_without_a_trailing_newline() {
        assert_eq!(join_pem(["a", "b\n", "c"]), "a\nb\nc\n");
        assert_eq!(join_pem(Vec::<&str>::new()), "");
    }
}
