//! `kubectl port-forward` into a pod's VM.
//!
//! containerd serves a port-forward by entering the pod's network namespace
//! and connecting to `localhost:<port>` there, where a runc pod's containers
//! listen. A VM pod's containers listen inside the guest instead, so the shim
//! keeps one listener on the namespace's loopback, redirects every loopback
//! TCP connection made in the namespace to it, and carries each one through
//! the guest agent to the same port on the guest's loopback.
//!
//! Only a process already inside the pod's namespace can reach the listener:
//! frames from the guest are redirected to the CNI interface before the
//! namespace's IP stack sees them.

use std::io::Write;
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use log::{debug, warn};
use smolvm::agent::AgentClient;
use smolvm_protocol::{tcp_forward, AgentRequest, AgentResponse};

/// Forwarded connections one pod may hold open at once. Each holds two
/// threads here and two in the guest; past this a new one is closed at once.
const MAX_CONNECTIONS: usize = 128;

/// Start forwarding for the pod whose network namespace is `netns` and whose
/// guest agent listens on `agent_socket`. The listener lives as long as the
/// shim, which is as long as the pod.
pub fn start(netns: &str, agent_socket: PathBuf) -> Result<(), String> {
    let listener = bind_in_netns(netns).map_err(|e| format!("listen in {netns}: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("listener address: {e}"))?
        .port();
    redirect_loopback(netns, port)?;
    let open = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("portforward".into())
        .spawn(move || {
            for connection in listener.incoming() {
                let connection = match connection {
                    Ok(connection) => connection,
                    Err(e) => {
                        debug!("port-forward accept: {e}");
                        continue;
                    }
                };
                if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    open.fetch_sub(1, Ordering::SeqCst);
                    warn!("port-forward: {MAX_CONNECTIONS} connections open; refusing another");
                    continue;
                }
                let (held, socket) = (open.clone(), agent_socket.clone());
                let spawned = std::thread::Builder::new()
                    .name("portforward-conn".into())
                    .spawn(move || {
                        if let Err(e) = forward(connection, &socket) {
                            debug!("port-forward: {e}");
                        }
                        held.fetch_sub(1, Ordering::SeqCst);
                    });
                if let Err(e) = spawned {
                    open.fetch_sub(1, Ordering::SeqCst);
                    warn!("port-forward thread: {e}");
                }
            }
        })
        .map_err(|e| format!("port-forward thread: {e}"))?;
    Ok(())
}

/// A listener on the loopback of `netns`, on a port the kernel picks. A
/// socket belongs to the namespace it was made in, so a thread enters the
/// namespace only to make it and ends there.
fn bind_in_netns(netns: &str) -> std::io::Result<TcpListener> {
    let namespace = std::fs::File::open(netns)?;
    std::thread::Builder::new()
        .name("portforward-bind".into())
        .spawn(move || {
            // SAFETY: an open namespace descriptor; only this thread moves.
            if unsafe { nix::libc::setns(namespace.as_raw_fd(), nix::libc::CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("bind thread panicked")))
}

/// Redirect every TCP connection to 127.0.0.1 made inside `netns` to `port`,
/// with nftables where the node has `nft` and iptables otherwise. The rule
/// goes with the namespace when the pod is deleted.
fn redirect_loopback(netns: &str, port: u16) -> Result<(), String> {
    let nft = nsenter(
        netns,
        &["nft", "-f", "-"],
        Some(&format!(
            "add table ip smolvm_portforward\n\
             flush table ip smolvm_portforward\n\
             add chain ip smolvm_portforward output {{ type nat hook output priority -100 ; }}\n\
             add rule ip smolvm_portforward output ip daddr 127.0.0.1 tcp dport != {port} redirect to :{port}\n"
        )),
    );
    let Err(nft_error) = nft else { return Ok(()) };
    let port = port.to_string();
    #[rustfmt::skip]
    let iptables = nsenter(
        netns,
        &["iptables", "-w", "-t", "nat", "-A", "OUTPUT", "-d", "127.0.0.1/32", "-p", "tcp",
          "!", "--dport", &port, "-j", "REDIRECT", "--to-ports", &port],
        None,
    );
    iptables.map_err(|iptables_error| format!("nft: {nft_error}; iptables: {iptables_error}"))
}

/// Run a command inside `netns`, feeding it `input`.
fn nsenter(netns: &str, command: &[&str], input: Option<&str>) -> Result<(), String> {
    let mut child = Command::new("nsenter")
        .arg(format!("--net={netns}"))
        .args(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        let _ = stdin.write_all(input.as_bytes());
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// The port a redirected connection was made to (`SO_ORIGINAL_DST`).
fn original_port(connection: &TcpStream) -> std::io::Result<u16> {
    const SO_ORIGINAL_DST: nix::libc::c_int = 80;
    // SAFETY: zero is a valid sockaddr_in.
    let mut address: nix::libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<nix::libc::sockaddr_in>() as nix::libc::socklen_t;
    // SAFETY: a live socket, and a buffer of the length passed.
    let result = unsafe {
        nix::libc::getsockopt(
            connection.as_raw_fd(),
            nix::libc::SOL_IP,
            SO_ORIGINAL_DST,
            std::ptr::addr_of_mut!(address).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u16::from_be(address.sin_port))
}

/// Carry one accepted connection to its port in the guest.
fn forward(connection: TcpStream, agent_socket: &Path) -> Result<(), String> {
    let port = original_port(&connection).map_err(|e| format!("original destination: {e}"))?;
    let mut client =
        AgentClient::connect(agent_socket).map_err(|e| format!("connect to the agent: {e}"))?;
    client
        .send_raw(&AgentRequest::PodPortForward { port })
        .map_err(|e| format!("port {port}: {e}"))?;
    match client.recv_raw().map_err(|e| format!("port {port}: {e}"))? {
        AgentResponse::Ok { .. } => {}
        AgentResponse::Error { message, .. } => return Err(message),
        other => return Err(format!("port {port}: unexpected agent response {other:?}")),
    }
    let clone = || {
        client
            .clone_stream()
            .map_err(|e| format!("clone agent connection: {e}"))
    };
    let (framed_in, framed_out, closer) = (clone()?, clone()?, clone()?);
    // a forwarded connection may sit idle for as long as its client likes
    framed_in
        .set_read_timeout(None)
        .and_then(|()| framed_out.set_write_timeout(None))
        .map_err(|e| format!("clear agent timeouts: {e}"))?;
    tcp_forward::relay(connection, framed_in, framed_out, move || {
        let _ = closer.shutdown(Shutdown::Both);
    })
    .map_err(|e| format!("port {port}: {e}"))
}
