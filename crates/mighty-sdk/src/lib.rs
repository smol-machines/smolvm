//! Blocking control client for trusted workers. The socket grants node-wide
//! privileges. Never expose it to guests or forward arbitrary tenant commands.
//! The node owns all object-store access and the VM's block I/O path.
#![cfg(unix)]
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Client {
    socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceUsage {
    pub namespace: String,
    pub volumes: u64,
    #[serde(alias = "stored_bytes")]
    pub stored_bytes: u64,
}

fn name(s: &str) -> io::Result<&str> {
    if s.is_empty()
        || s.starts_with('.')
        || s.contains("..")
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid volume or snapshot name",
        ));
    }
    Ok(s)
}

impl Client {
    pub fn new(directory: impl AsRef<Path>) -> Self {
        Self {
            socket: directory.as_ref().join("ctl.sock"),
        }
    }

    /// Send one trusted control line. Do not retry a timed-out mutation:
    /// the worker may still finish it. Return the daemon's complete reply,
    /// including an explicit error response for caller-specific handling.
    pub fn request(&self, line: &str, timeout: Duration) -> io::Result<String> {
        if line.is_empty() || line.contains(['\r', '\n', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one command",
            ));
        }
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        writeln!(stream, "{line}")?;
        let mut reply = String::new();
        let mut input = BufReader::new(stream.take(16 * 1024 * 1024));
        if line == "metrics" {
            input.read_to_string(&mut reply)?;
        } else {
            input.read_line(&mut reply)?;
        }
        if !reply.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete worker reply",
            ));
        }
        Ok(reply.trim_end().to_owned())
    }

    fn ack(&self, line: &str, seconds: u64) -> io::Result<()> {
        let reply = self.request(line, Duration::from_secs(seconds))?;
        Self::acknowledged(reply)
    }

    fn acknowledged(reply: String) -> io::Result<()> {
        if reply == "ok" || reply.starts_with("ok ") {
            Ok(())
        } else {
            Err(io::Error::other(reply))
        }
    }

    pub fn check_store(&self) -> io::Result<()> {
        self.ack("check-store", 120)
    }

    pub fn clone_volume(&self, source: &str, snapshot: Option<&str>, dest: &str) -> io::Result<()> {
        let from = match snapshot {
            Some(s) => format!("{}@{}", name(source)?, name(s)?),
            None => name(source)?.to_owned(),
        };
        self.ack(&format!("clone {from} {}", name(dest)?), 60)
    }

    pub fn snapshot(&self, volume: &str, snapshot: &str) -> io::Result<()> {
        let reply = self.volume(volume, Operation::Snapshot(snapshot))?;
        Self::acknowledged(reply)
    }

    pub fn usage_by_namespace(&self) -> io::Result<Vec<NamespaceUsage>> {
        let reply = self.request("usage-by-namespace", Duration::from_secs(600))?;
        if reply.starts_with("error ") {
            return Err(io::Error::other(reply));
        }
        serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Volume operations on the host. Only pass attach flags from trusted
/// worker configuration. The engine may interpret them as host paths.
#[derive(Debug, Clone, Copy)]
pub enum Operation<'a> {
    Ensure(&'a str),
    Attach {
        flags: &'a [String],
        uid: u32,
        only_if_detached: bool,
    },
    Detach,
    Stats,
    Delete,
    Snapshot(&'a str),
}

impl Operation<'_> {
    pub fn timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Detach => 1800,
            Self::Attach { .. } => 600,
            Self::Snapshot(_) => 300,
            _ => 60,
        })
    }

    fn encode(self, volume: &str) -> io::Result<String> {
        let volume = name(volume)?;
        Ok(match self {
            Self::Ensure("") => format!("ensure {volume}"),
            Self::Ensure(size) => format!("ensure {volume} {}", name(size)?),
            Self::Attach {
                flags,
                uid,
                only_if_detached,
            } => {
                let mut line = format!("attach {volume}");
                for flag in flags {
                    if flag.is_empty() || flag.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid attach argument",
                        ));
                    }
                    line.push(' ');
                    line.push_str(flag);
                }
                if uid != 0 {
                    line.push_str(&format!(" --owner {uid}"));
                }
                if only_if_detached {
                    line.push_str(" --if-detached");
                }
                line
            }
            Self::Detach => format!("detach {volume}"),
            Self::Stats => format!("stats {volume}"),
            Self::Delete => format!("delete {volume}"),
            Self::Snapshot(snapshot) => format!("snapshot {volume} {}", name(snapshot)?),
        })
    }
}

impl Client {
    /// Return the node reply verbatim so callers can distinguish e.g. an
    /// already attached disk from an attachment owned by another worker.
    pub fn volume(&self, volume: &str, operation: Operation<'_>) -> io::Result<String> {
        self.volume_with_timeout(volume, operation, operation.timeout())
    }

    pub fn volume_with_timeout(
        &self,
        volume: &str,
        operation: Operation<'_>,
        limit: Duration,
    ) -> io::Result<String> {
        let line = operation.encode(volume)?;
        self.request(&line, limit).map_err(|e| {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the volume daemon did not answer `{}` for volume '{volume}' within {} s",
                        line.split_whitespace().next().unwrap_or_default(),
                        limit.as_secs()
                    ),
                )
            } else {
                e
            }
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn default_size_and_fenced_attach() {
        assert_eq!(Operation::Ensure("").encode("db").unwrap(), "ensure db");
        let attach = Operation::Attach {
            flags: &["--iops-cap".to_string(), "10".to_string()],
            uid: 501,
            only_if_detached: true,
        };
        assert_eq!(
            attach.encode("db").unwrap(),
            "attach db --iops-cap 10 --owner 501 --if-detached"
        );
    }

    #[test]
    fn rejects_control_characters_and_extra_arguments_before_connecting() {
        let client = Client::new("/missing");
        for value in ["", "a\nb", "../outside", "a@b", "x --take"] {
            assert_eq!(
                client
                    .clone_volume("team.db", Some(value), "team.copy")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            client
                .request("stats a\ndelete b", Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn incomplete_and_legacy_responses_never_count_as_success() {
        let dir = std::env::temp_dir().join(format!("mighty-sdk-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let client = Client::new(&dir);
        let socket = UnixListener::bind(&client.socket).unwrap();
        let server = std::thread::spawn(move || {
            for (request, answer) in [
                ("clone team.db@base team.copy", "ok"),
                ("usage-by-namespace", "[]"),
                ("usage-by-namespace", "error expected attach|detach\n"),
                ("check-store", "ok\n"),
            ] {
                let (mut peer, _) = socket.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&peer).read_line(&mut line).unwrap();
                assert_eq!(line.trim(), request);
                peer.write_all(answer.as_bytes()).unwrap();
            }
        });
        assert!(client
            .clone_volume("team.db", Some("base"), "team.copy")
            .is_err());
        assert!(client.usage_by_namespace().is_err());
        assert!(client.usage_by_namespace().is_err());
        client.check_store().unwrap();
        server.join().unwrap();
        std::fs::remove_file(client.socket).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
