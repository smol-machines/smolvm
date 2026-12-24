//! Replace a machine's published ports, live when it runs.
//!
//! One implementation for every caller that changes ports: the embedded SDK
//! runtime and the HTTP API. The caller holds its own per-machine lock and
//! says whether the machine is running.

use crate::config::VmRecord;
use crate::data::network::{PortMapping, PortProtocol, MAX_PORT_MAPPINGS};
use crate::db::SmolvmDb;
use crate::{Error, Result};

/// Make `ports` machine `name`'s published ports, the whole set, and return
/// the saved record.
///
/// A stopped machine gets them at its next start. A running one changes its
/// TCP ports now: new host ports start accepting, removed ones stop
/// (connections they already accepted carry on). Its UDP ports are bound for
/// the life of the VM, so a running machine refuses a UDP change. A machine on
/// virtio-net changes its own listeners; any other runs them in the port
/// forwarder. A host port already taken fails the call and changes nothing.
pub fn set_published_ports(
    db: &SmolvmDb,
    record: &VmRecord,
    running: bool,
    ports: &[PortMapping],
) -> Result<VmRecord> {
    let name = record.name.as_str();
    if ports.len() > MAX_PORT_MAPPINGS {
        return Err(Error::config(
            "published ports",
            format!(
                "{} mappings; the maximum per machine is {MAX_PORT_MAPPINGS}",
                ports.len()
            ),
        ));
    }
    PortMapping::check_duplicates(ports).map_err(|e| Error::config("published ports", e))?;
    // The SDKs and the API send the whole set back without listen addresses,
    // so a port the set keeps keeps the address it was published on
    // (`-p 127.0.0.1:8080:80`) instead of widening to every address; a port it
    // drops takes its address with it.
    let recorded = record.port_mappings();
    let ports: Vec<PortMapping> = ports
        .iter()
        .map(|port| match port.listen {
            Some(_) => *port,
            None => port.listening_on(
                recorded
                    .iter()
                    .find(|r| r.host == port.host && r.protocol == port.protocol)
                    .and_then(|r| r.listen),
            ),
        })
        .collect();
    let ports = ports.as_slice();
    let tcp = split(ports, PortProtocol::Tcp);
    let udp = split(ports, PortProtocol::Udp);
    if running {
        if udp != split(&record.port_mappings(), PortProtocol::Udp) {
            return Err(Error::agent_conflict(
                "published ports",
                "published UDP ports cannot change on a running machine; stop it first",
            ));
        }
        // The running network takes port pairs, not listen addresses, so a port
        // that names one is neither added nor removed while it runs, as
        // `machine update` refuses: it would be published on the default address.
        if addressed(ports) != addressed(&record.port_mappings()) {
            return Err(Error::agent_conflict(
                "published ports",
                "a published port that names a listen address cannot be added or removed \
                 on a running machine; stop it first",
            ));
        }
        crate::agent::apply_live_published_ports(name, &tcp)?;
    }
    // The addresses go with the set: one given is kept, and a removed port's no
    // longer comes back for the next port given that number.
    let listen = PortMapping::listen_addresses(ports);
    let saved = db.update_vm(name, |r| {
        r.ports = tcp.clone();
        r.udp_ports = udp.clone();
        r.listen_addresses = listen.clone();
    });
    match saved {
        Ok(Some(saved)) => Ok(saved),
        other => {
            if running {
                // The record keeps the old set, so the machine must too.
                let _ = crate::agent::apply_live_published_ports(name, &record.ports);
            }
            other?;
            Err(Error::vm_not_found(name))
        }
    }
}

/// The mappings that name a listen address, sorted so two sets compare equal
/// regardless of order.
fn addressed(ports: &[PortMapping]) -> Vec<PortMapping> {
    let mut addressed: Vec<PortMapping> = ports
        .iter()
        .filter(|p| p.listen.is_some())
        .copied()
        .collect();
    addressed.sort_by_key(|p| (p.host, p.guest, p.protocol as u8));
    addressed
}

/// The `(host, guest)` pairs of one protocol, sorted so two sets compare equal
/// regardless of order.
fn split(ports: &[PortMapping], protocol: PortProtocol) -> Vec<(u16, u16)> {
    let mut set: Vec<(u16, u16)> = ports
        .iter()
        .filter(|p| p.protocol == protocol)
        .map(PortMapping::to_tuple)
        .collect();
    set.sort_unstable();
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SDKs publish a port by sending the whole set back without listen
    /// addresses: a kept port keeps its address, so the running machine does
    /// not refuse the change and the stopped one does not lose the address.
    #[test]
    fn a_set_sent_back_without_addresses_keeps_a_kept_ports_address() {
        let dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let mut record = VmRecord::new("sdk".into(), 1, 512, vec![], vec![], false);
        record.set_port_mappings(&[PortMapping::new(18080, 80).listening_on(Some(loopback))]);
        db.insert_vm("sdk", &record).unwrap();
        let resent = [PortMapping::new(18080, 80), PortMapping::new(18081, 81)];

        let refused = set_published_ports(&db, &record, true, &resent)
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(!refused.contains("listen address"), "{refused}");

        let saved = set_published_ports(&db, &record, false, &resent).unwrap();
        assert_eq!(
            saved.port_mappings(),
            [
                PortMapping::new(18080, 80).listening_on(Some(loopback)),
                PortMapping::new(18081, 81),
            ]
        );
        let cleared = set_published_ports(&db, &saved, false, &[]).unwrap();
        let readded =
            set_published_ports(&db, &cleared, false, &[PortMapping::new(18080, 80)]).unwrap();
        assert_eq!(readded.port_mappings(), [PortMapping::new(18080, 80)]);
    }

    /// An address the caller gives (the SDK passes whole mappings) is saved
    /// with its port, not dropped.
    #[test]
    fn a_given_listen_address_is_saved_with_its_port() {
        let dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        let record = VmRecord::new("sdk".into(), 1, 512, vec![], vec![], false);
        db.insert_vm("sdk", &record).unwrap();
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let ports = [
            PortMapping::new(18080, 80).listening_on(Some(loopback)),
            PortMapping::new(18081, 81),
        ];
        let saved = set_published_ports(&db, &record, false, &ports).unwrap();
        assert_eq!(saved.port_mappings(), ports);
        assert_eq!(db.get_vm("sdk").unwrap().unwrap().port_mappings(), ports);
    }
}
