use crate::data::resources::VmResources;
use crate::network::backend::NetworkBackend;
use std::sync::atomic::{AtomicU32, Ordering};

static GUEST_HOST_SERVICE: AtomicU32 = AtomicU32::new(0);

/// Enable one smolvm-owned gateway service for VMs launched by this server.
pub fn configure_guest_host_service(
    guest_port: u16,
    host_port: u16,
) -> std::result::Result<(), String> {
    if guest_port == 0 || host_port == 0 {
        return Err("guest host service ports must be between 1 and 65535".into());
    }
    let mapping = (u32::from(guest_port) << 16) | u32::from(host_port);
    match GUEST_HOST_SERVICE.compare_exchange(0, mapping, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(()),
        Err(current) if current == mapping => Ok(()),
        Err(_) => Err("guest host service is already configured differently".into()),
    }
}

fn guest_host_service_configured() -> bool {
    GUEST_HOST_SERVICE.load(Ordering::Acquire) != 0
        || std::env::var_os(crate::api::guest_rollout::GUEST_HOST_SERVICE_ENV).is_some()
}

/// Resolve the internal, smolvm-owned gateway service enabled by `serve`.
pub fn guest_host_service(
) -> std::result::Result<Option<smolvm_network::GatewayHostService>, String> {
    let configured = GUEST_HOST_SERVICE.load(Ordering::Acquire);
    if configured != 0 {
        return Ok(Some(smolvm_network::GatewayHostService {
            guest_port: (configured >> 16) as u16,
            host_port: configured as u16,
        }));
    }
    let Some(value) = std::env::var_os(crate::api::guest_rollout::GUEST_HOST_SERVICE_ENV) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .ok_or_else(|| "guest host service mapping is not valid UTF-8".to_string())?;
    let (guest_port, host_port) = value
        .split_once(':')
        .ok_or_else(|| "guest host service mapping must be GUEST_PORT:HOST_PORT".to_string())?;
    let parse_port = |port: &str| {
        port.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| "guest host service ports must be between 1 and 65535".to_string())
    };
    Ok(Some(smolvm_network::GatewayHostService {
        guest_port: parse_port(guest_port)?,
        host_port: parse_port(host_port)?,
    }))
}

/// Effective backend selected for a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveNetworkBackend {
    /// No network device.
    None,
    /// TSI networking.
    Tsi,
    /// Virtio-net networking.
    VirtioNet,
    /// Host TCP/UDP sockets; there is no private guest network to publish.
    Host,
}

impl EffectiveNetworkBackend {
    /// The label a record and a checkpoint manifest store for this backend.
    pub fn label(self) -> &'static str {
        match self {
            EffectiveNetworkBackend::None => "none",
            EffectiveNetworkBackend::Tsi => "tsi",
            EffectiveNetworkBackend::VirtioNet => "virtio-net",
            EffectiveNetworkBackend::Host => "host",
        }
    }

    /// The backend a [`EffectiveNetworkBackend::label`] names.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "none" => Some(EffectiveNetworkBackend::None),
            "tsi" => Some(EffectiveNetworkBackend::Tsi),
            "virtio-net" => Some(EffectiveNetworkBackend::VirtioNet),
            "host" => Some(EffectiveNetworkBackend::Host),
            _ => None,
        }
    }
}

/// Network launch decision for a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchNetworkPlan {
    /// Selected backend.
    pub backend: EffectiveNetworkBackend,
    /// Whether the guest may open outbound connections. A machine networked
    /// only to serve published ports (or the smolvm host service) gets a backend
    /// for that inbound path but no egress: publishing a port must not quietly
    /// turn on the internet for a machine created without networking.
    pub outbound: bool,
}

impl LaunchNetworkPlan {
    /// Whether the launch should attach any network backend at all.
    pub const fn has_network(self) -> bool {
        !matches!(self.backend, EffectiveNetworkBackend::None)
    }
}

/// Move the guest link onto the machine's `--guest-subnet`, when it has one.
///
/// Shared by the static and dynamic launchers so the two cannot diverge.
pub fn apply_guest_subnet(
    guest_network: smolvm_network::GuestNetworkConfig,
    resources: &VmResources,
) -> crate::Result<smolvm_network::GuestNetworkConfig> {
    match resources.guest_subnet.as_deref() {
        None => Ok(guest_network),
        Some(subnet) => subnet
            .parse::<smolvm_network::GuestSubnet>()
            .map(|subnet| guest_network.with_guest_subnet(subnet))
            .map_err(|reason| crate::Error::config("guest subnet", reason)),
    }
}

/// Compute the effective launch backend from user intent.
///
/// virtio-net now enforces the full egress policy (CIDR + allow-host DNS
/// filtering) and serves inbound published ports, so an explicit virtio-net
/// request is always honored; nothing downgrades to TSI.
pub fn plan_launch_network(
    resources: &VmResources,
    dns_filter_hosts: Option<&[String]>,
    port_count: usize,
) -> LaunchNetworkPlan {
    plan_launch_network_with(resources, dns_filter_hosts, port_count, false)
}

/// Whether a machine with `outbound` egress and the given policy can pull
/// `image` directly from the registry inside the guest.
///
/// Disabled outbound networking (`!outbound`), a deny-all host list
/// (`Some([])`), a CIDR-only allow list, or a hostname allow list missing any
/// registry apex all require fetching on the host.
pub fn guest_can_pull_image(
    image: &str,
    outbound: bool,
    dns_filter_hosts: Option<&[String]>,
    allowed_cidrs: Option<&[String]>,
    egress_rules: &[smolvm_protocol::EgressRule],
) -> bool {
    if !outbound {
        return false;
    }
    if dns_filter_hosts.is_none() && allowed_cidrs.is_none() && egress_rules.is_empty() {
        return true;
    }
    crate::registry::hosts_cover_pull(image, dns_filter_hosts.unwrap_or(&[]))
}

/// [`plan_launch_network`] for a machine that may also carry a credential
/// policy. Credential substitution is enforced by the host-side virtio-net
/// stack, so a policy implies networking and steers the default backend to
/// virtio-net exactly as an egress allow-list does; an explicit backend choice
/// is still honored (TSI then needs the libkrun interception hook).
pub fn plan_launch_network_with(
    resources: &VmResources,
    dns_filter_hosts: Option<&[String]>,
    port_count: usize,
    has_credentials: bool,
) -> LaunchNetworkPlan {
    let has_ports = port_count > 0;
    // Some([]) is a deny-all policy, not an absent policy. Treating it as
    // absent would allow an explicit TSI launch to bypass enforcement.
    let has_cidr_policy = resources.allowed_cidrs.is_some()
        || !resources.egress_rules.is_empty()
        || resources.block_private.is_some();
    let has_dns_filter = dns_filter_hosts.is_some();
    let has_host_service = guest_host_service_configured();
    // A container switch is fabric-like routing in the host-side stack too.
    let has_fabric = resources.network_name.is_some() || resources.switch.is_some();
    // A custom guest subnet shapes the virtio-net link, so like a named
    // network it implies networking and picks virtio-net.
    let has_guest_subnet = resources.guest_subnet.is_some();
    let wants_network = resources.network
        || has_ports
        || has_cidr_policy
        || has_dns_filter
        || has_fabric
        || has_guest_subnet
        || has_credentials;

    if !wants_network {
        return LaunchNetworkPlan {
            backend: EffectiveNetworkBackend::None,
            outbound: false,
        };
    }
    // Ports and the host service are inbound paths; everything else here is a
    // request for egress, possibly narrowed by its own allow-list.
    let outbound = resources.network
        || has_cidr_policy
        || has_dns_filter
        || has_fabric
        || has_guest_subnet
        || has_credentials;

    // Published ports need the inbound path, which only virtio-net provides.
    // When the caller didn't pick a backend explicitly, default to virtio-net
    // IFF there are ports (TSI otherwise — it's lighter for outbound-only VMs).
    //
    // Fleet/multi-tenant mode (SMOLVM_PUBLISH_ADDR set) additionally routes ALL
    // machines through virtio-net, so the egress hard-floor (the smolvm-network
    // `EgressPolicy` that denies metadata/internal/loopback) applies to no-ports
    // machines too. TSI's egress filter lives in libkrun and may not carry the
    // floor, so a default outbound-only tenant VM must not silently fall to TSI
    // on a fleet node. Outside fleet mode, no-ports VMs keep the lighter default.
    //
    // An explicit egress policy (--allow-cidr/--allow-host/--outbound-localhost-only)
    // must also use virtio-net: its egress allow-list is enforced reliably by the
    // host-side smolvm-network stack, whereas TSI's in-libkrun filter does not
    // enforce it (verified: a non-allowed IP stays reachable under TSI). Falling
    // to TSI here would make the egress flags a silent no-op — a security hole —
    // so a policy forces virtio-net unless the caller explicitly picked a backend.
    //
    // A configured guest host-service (the rollout ingress `serve` always sets
    // up) likewise forces virtio-net: the guest reaches it through the virtio
    // gateway's port mapping, which TSI doesn't provide. Net effect: EVERY
    // networked machine under `serve` defaults to virtio-net — keep the API
    // schema docs on `networkBackend` (src/api/types.rs) in sync with this.
    let fleet_mode = std::env::var_os("SMOLVM_PUBLISH_ADDR").is_some();
    // A named inter-VM network is fabric routing in the host-side stack, which
    // only virtio-net has — it forces the default the same way ports do.
    let backend = resources.network_backend.unwrap_or(
        if has_ports
            || fleet_mode
            || has_cidr_policy
            || has_credentials
            || has_dns_filter
            || has_host_service
            || has_fabric
            || has_guest_subnet
        {
            NetworkBackend::VirtioNet
        } else {
            NetworkBackend::Tsi
        },
    );
    // virtio-net works on Windows too: the host-side smolvm-network gateway is
    // cross-platform and libkrun's net device bridges over an AF_UNIX path
    // (Windows 10 1809+ has native AF_UNIX). See launcher's VirtioNet arm.
    match backend {
        // TSI serves no published ports and its filter does not hold an empty
        // allow-list, so a TSI guest that may not open outbound connections
        // gets no network at all rather than an unfiltered one.
        NetworkBackend::Tsi if !outbound => LaunchNetworkPlan {
            backend: EffectiveNetworkBackend::None,
            outbound: false,
        },
        NetworkBackend::Tsi => LaunchNetworkPlan {
            backend: EffectiveNetworkBackend::Tsi,
            outbound,
        },
        NetworkBackend::VirtioNet => LaunchNetworkPlan {
            backend: EffectiveNetworkBackend::VirtioNet,
            outbound,
        },
        NetworkBackend::Host => LaunchNetworkPlan {
            backend: EffectiveNetworkBackend::Host,
            outbound,
        },
    }
}

/// The longest replacement allow list the egress control socket reads.
const MAX_EGRESS_REQUEST_BYTES: u64 = 1024 * 1024;

const MAX_PORTS_REQUEST_BYTES: u64 = 256 * 1024;

/// Serve the egress control socket in `vm_dir` for a machine whose guest may
/// open outbound connections under an allow list: each connection sends a
/// replacement list, optionally followed by a `rules <json>` line that replaces
/// the ordered rule list (deny rules included, `--allow-private` exceptions
/// kept) and is absent when the rules have not changed, and gets back `ok` or
/// `error: <reason>`. A machine with no allow list, or an inbound-only guest,
/// gets no socket.
pub fn serve_egress_control(
    egress: &smolvm_network::EgressPolicy,
    vm_dir: &std::path::Path,
    outbound: bool,
) {
    let path = vm_dir.join(smolvm_network::EGRESS_SOCKET);
    let _ = std::fs::remove_file(&path);
    if !outbound || !egress.is_restricted() {
        return;
    }
    let egress = egress.clone();
    serve_control_socket(
        path,
        "egress-control",
        MAX_EGRESS_REQUEST_BYTES,
        move |request| {
            egress.replace_allow_list(request)?;
            tracing::info!("egress allow list and any sent rules replaced");
            Ok(())
        },
    );
}

/// Serve the ports control socket in `vm_dir`: each connection sends the
/// complete set of `host:guest` mappings to publish and gets back `ok` or
/// `error: <reason>`.
pub fn serve_ports_control(ports: smolvm_network::PublishedPorts, vm_dir: &std::path::Path) {
    let allocator = ports.clone();
    serve_ports_requests(
        vm_dir,
        move |guest| {
            allocator
                .publish_atomic(guest)
                .map_err(|error| error.to_string())
        },
        move |next| ports.replace(next).map_err(|error| error.to_string()),
    );
}

/// Serve the ports control socket in `vm_dir`, handing each request's parsed
/// mappings to `replace`; shared by virtio-net and the TSI port forwarder.
pub(crate) fn serve_ports_requests(
    vm_dir: &std::path::Path,
    allocate: impl Fn(u16) -> Result<smolvm_network::PortMapping, String> + Send + 'static,
    replace: impl Fn(&[smolvm_network::PortMapping]) -> Result<(), String> + Send + 'static,
) {
    let path = vm_dir.join(smolvm_network::PORTS_SOCKET);
    let _ = std::fs::remove_file(&path);
    serve_control_socket_with_reply(
        path,
        "ports-control",
        MAX_PORTS_REQUEST_BYTES,
        move |request| {
            if let Some(guest) = request.trim().strip_prefix("allocate ") {
                let guest: u16 = guest
                    .parse()
                    .map_err(|_| "invalid guest port".to_string())?;
                if guest == 0 {
                    return Err("guest port must be positive".into());
                }
                let mapping = allocate(guest)?;
                return Ok(format!("ok {}:{}\n", mapping.host, mapping.guest));
            }
            let next = smolvm_network::parse_port_mappings(request)?;
            replace(&next)?;
            // Auto ports leave a port `-p` now publishes to that mapping.
            super::auto_ports::note_declared_ports(&next);
            tracing::info!(ports = %smolvm_network::render_port_mappings(&next).trim_end(), "published ports replaced");
            Ok("ok\n".to_string())
        },
    );
}

pub(crate) fn serve_control_socket(
    path: std::path::PathBuf,
    thread_name: &str,
    max_request_bytes: u64,
    apply: impl Fn(&str) -> Result<(), String> + Send + 'static,
) {
    serve_control_socket_with_reply(path, thread_name, max_request_bytes, move |request| {
        apply(request).map(|()| "ok\n".to_string())
    });
}

fn serve_control_socket_with_reply(
    path: std::path::PathBuf,
    thread_name: &str,
    max_request_bytes: u64,
    apply: impl Fn(&str) -> Result<String, String> + Send + 'static,
) {
    use std::io::{Read, Write};
    let listener = match crate::platform::uds::UdsListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "control socket unavailable");
            return;
        }
    };
    let spawned = std::thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut request = String::new();
                let reply = match (&mut stream)
                    .take(max_request_bytes)
                    .read_to_string(&mut request)
                {
                    Ok(_) => match apply(&request) {
                        Ok(reply) => reply,
                        Err(reason) => format!("error: {reason}\n"),
                    },
                    Err(error) => format!("error: {error}\n"),
                };
                let _ = stream.write_all(reply.as_bytes());
            }
        });
    if let Err(error) = spawned {
        tracing::warn!(%error, thread_name, "control thread unavailable");
    }
}

/// Validate the requested networking against what each backend can do.
///
/// - Published ports need virtio-net: TSI is outbound-only, so a port request on
///   TSI (the default) would silently never accept connections — reject instead.
/// - `--net-backend virtio-net` with no networking intent at all is rejected.
pub fn validate_requested_network_backend(
    resources: &VmResources,
    dns_filter_hosts: Option<&[String]>,
    port_count: usize,
) -> crate::Result<()> {
    // An egress policy is only enforced under virtio-net; TSI would silently let
    // it through.
    let has_egress_policy = resources.allowed_cidrs.is_some()
        || !resources.egress_rules.is_empty()
        || resources.block_private.is_some()
        || dns_filter_hosts.is_some();
    let has_host_service = guest_host_service_configured();

    if resources.network_backend == Some(NetworkBackend::Host) {
        let reason = if !resources.network {
            Some("host networking requires networking to be enabled")
        } else if port_count != 0 {
            Some("host networking binds host ports directly and cannot publish port mappings")
        } else if has_egress_policy {
            Some("host networking cannot be combined with an egress policy")
        } else if resources.network_name.is_some()
            || resources.switch.is_some()
            || resources.guest_subnet.is_some()
        {
            Some("host networking cannot join a private network or use a guest subnet")
        } else if has_host_service {
            Some("host networking cannot use the managed guest gateway service")
        } else if std::env::var_os("SMOLVM_PUBLISH_ADDR").is_some()
            || std::env::var("SMOLVM_EGRESS_FLOOR")
                .is_ok_and(|v| v.trim().eq_ignore_ascii_case("strict"))
        {
            Some("host networking is unavailable in fleet or strict-isolation mode")
        } else {
            None
        };
        return reason.map_or(Ok(()), |reason| {
            Err(crate::Error::config("host network", reason))
        });
    }

    // Mirror plan_launch_network's default: unset backend + (ports OR egress
    // policy) ⇒ virtio-net. So only an EXPLICIT `--net-backend tsi` alongside
    // ports/egress is a misconfig.
    let backend = resources.network_backend.unwrap_or(
        if port_count > 0
            || has_egress_policy
            || has_host_service
            || resources.network_name.is_some()
            || resources.guest_subnet.is_some()
        {
            NetworkBackend::VirtioNet
        } else {
            NetworkBackend::Tsi
        },
    );

    // Published ports require the inbound path that only virtio-net has. With
    // the default above this only fires when the caller EXPLICITLY forced TSI.
    if port_count > 0 && backend != NetworkBackend::VirtioNet {
        return Err(crate::Error::config(
            "ports",
            "published ports require the virtio-net backend (TSI is outbound-only); \
             remove --net-backend tsi or set it to virtio-net",
        ));
    }

    // A named network's fabric lives in the virtio-net stack; explicit TSI
    // alongside --network would silently isolate the member.
    if resources.network_name.is_some() && backend != NetworkBackend::VirtioNet {
        return Err(crate::Error::config(
            "network",
            "--network requires the virtio-net backend; remove --net-backend tsi or set it to virtio-net",
        ));
    }

    // A custom guest subnet shapes the virtio-net link; TSI has no guest link
    // for it to apply to, and a named network assigns addresses from its own
    // pool, so both combinations would silently ignore the subnet.
    if let Some(subnet) = resources.guest_subnet.as_deref() {
        subnet
            .parse::<smolvm_network::GuestSubnet>()
            .map_err(|reason| crate::Error::config("guest subnet", reason))?;
        if backend != NetworkBackend::VirtioNet {
            return Err(crate::Error::config(
                "guest subnet",
                "--guest-subnet requires the virtio-net backend; remove --net-backend tsi or set it to virtio-net",
            ));
        }
        if resources.network_name.is_some() {
            return Err(crate::Error::config(
                "guest subnet",
                "--guest-subnet cannot be combined with --network: a named network assigns member addresses itself",
            ));
        }
    }

    // Same for an egress policy — fires only on EXPLICIT TSI + policy.
    if has_egress_policy && backend != NetworkBackend::VirtioNet {
        return Err(crate::Error::config(
            "egress",
            "egress policy (--allow-cidr/--allow-host/--outbound-localhost-only/--block-private) requires the \
             virtio-net backend; TSI does not enforce it. Remove --net-backend tsi or set it to virtio-net",
        ));
    }

    if resources.network_backend != Some(NetworkBackend::VirtioNet) {
        return Ok(());
    }

    let has_cidr_policy = resources.allowed_cidrs.is_some()
        || !resources.egress_rules.is_empty()
        || resources.block_private.is_some();
    let has_dns_filter = dns_filter_hosts.is_some();
    let wants_network = resources.network || port_count > 0 || has_cidr_policy || has_dns_filter;

    if !wants_network {
        return Err(crate::Error::config(
            "--net-backend",
            "--net-backend virtio-net requires --net",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_network_selection_is_preserved_in_persisted_resources() {
        let mut host = resources();
        host.network = true;
        host.network_backend = Some(NetworkBackend::Host);
        let restored: VmResources =
            serde_json::from_str(&serde_json::to_string(&host).unwrap()).unwrap();
        let plan = plan_launch_network(&restored, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::Host);
        assert!(plan.outbound);
        assert!(plan.has_network());
    }

    #[test]
    fn host_network_rejects_settings_that_would_be_ignored() {
        let mut host = resources();
        host.network = true;
        host.network_backend = Some(NetworkBackend::Host);
        assert!(validate_requested_network_backend(&host, None, 1).is_err());
        assert!(validate_requested_network_backend(&host, Some(&[]), 0).is_err());
        let mut denied = host.clone();
        denied.allowed_cidrs = Some(Vec::new());
        assert!(validate_requested_network_backend(&denied, None, 0).is_err());
        let mut subnet = host.clone();
        subnet.guest_subnet = Some("10.20.0.0/24".into());
        assert!(validate_requested_network_backend(&subnet, None, 0).is_err());
        let mut named = host.clone();
        named.network_name = Some("private".into());
        assert!(validate_requested_network_backend(&named, None, 0).is_err());
        host.network = false;
        assert!(validate_requested_network_backend(&host, None, 0).is_err());
    }

    fn resources() -> VmResources {
        VmResources::default()
    }

    #[test]
    fn a_published_port_without_networking_serves_inbound_only() {
        let plan = plan_launch_network(&resources(), None, 1);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
        assert!(!plan.outbound, "a published port must not open egress");

        let mut networked = resources();
        networked.network = true;
        assert!(plan_launch_network(&networked, None, 1).outbound);

        let mut allow_listed = resources();
        allow_listed.allowed_cidrs = Some(vec!["10.0.0.0/8".into()]);
        assert!(plan_launch_network(&allow_listed, None, 1).outbound);
        let hosts = ["api.example.com".to_string()];
        assert!(plan_launch_network(&resources(), Some(&hosts), 1).outbound);
        assert!(plan_launch_network_with(&resources(), None, 1, true).outbound);
    }

    #[test]
    fn tsi_without_outbound_attaches_no_network() {
        let mut tsi = resources();
        tsi.network_backend = Some(NetworkBackend::Tsi);
        tsi.guest_subnet = None;
        // Nothing asks for networking: no network, as before.
        assert_eq!(
            plan_launch_network(&tsi, None, 0).backend,
            EffectiveNetworkBackend::None
        );
        // Asked for networking: TSI with egress.
        tsi.network = true;
        let plan = plan_launch_network(&tsi, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::Tsi);
        assert!(plan.outbound);
    }

    #[test]
    fn guest_subnet_implies_virtio_net() {
        let mut resources = resources();
        resources.guest_subnet = Some("10.200.0.0/30".into());
        let plan = plan_launch_network(&resources, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
        assert!(validate_requested_network_backend(&resources, None, 0).is_ok());

        let config =
            apply_guest_subnet(smolvm_network::GuestNetworkConfig::default(), &resources).unwrap();
        assert_eq!(config.gateway_ip, std::net::Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(config.dns_server, config.gateway_ip);
    }

    #[test]
    fn guest_subnet_rejects_tsi_named_networks_and_bad_cidrs() {
        let mut tsi = resources();
        tsi.guest_subnet = Some("10.200.0.0/30".into());
        tsi.network_backend = Some(NetworkBackend::Tsi);
        assert!(validate_requested_network_backend(&tsi, None, 0).is_err());

        let mut fabric = resources();
        fabric.guest_subnet = Some("10.200.0.0/30".into());
        fabric.network_name = Some("lab".into());
        assert!(validate_requested_network_backend(&fabric, None, 0).is_err());

        let mut bad = resources();
        bad.guest_subnet = Some("10.200.0.1/30".into());
        assert!(validate_requested_network_backend(&bad, None, 0).is_err());
        assert!(apply_guest_subnet(smolvm_network::GuestNetworkConfig::default(), &bad).is_err());
    }

    #[test]
    fn no_guest_subnet_keeps_the_default_link() {
        let config =
            apply_guest_subnet(smolvm_network::GuestNetworkConfig::default(), &resources())
                .unwrap();
        assert_eq!(config, smolvm_network::GuestNetworkConfig::default());
    }

    #[test]
    fn test_no_network_plan() {
        let plan = plan_launch_network(&resources(), None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::None);
    }

    #[test]
    fn test_default_network_uses_tsi() {
        let mut resources = resources();
        resources.network = true;
        let plan = plan_launch_network(&resources, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::Tsi);
    }

    #[test]
    fn test_plain_virtio_selects_virtio_backend() {
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        let plan = plan_launch_network(&resources, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_ports_work_with_virtio() {
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        let plan = plan_launch_network(&resources, None, 1);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_cidr_policy_stays_virtio() {
        // CIDR egress policy is enforced by the virtio-net gateway, so it no
        // longer downgrades an explicit virtio-net request.
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        resources.allowed_cidrs = Some(vec!["1.1.1.1/32".into()]);
        let plan = plan_launch_network(&resources, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_dns_filter_stays_virtio() {
        // allow-host filtering is now enforced by the virtio-net gateway, so an
        // explicit virtio-net request is honored rather than downgraded.
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        let hosts = ["example.com".to_string()];
        let plan = plan_launch_network(&resources, Some(&hosts), 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_cidr_policy_default_selects_virtio() {
        // No explicit backend + a CIDR egress policy must default to virtio-net
        // (TSI doesn't enforce egress, so defaulting there is a silent no-op).
        let mut resources = resources();
        resources.network = true;
        resources.allowed_cidrs = Some(vec!["1.1.1.1/32".into()]);
        let plan = plan_launch_network(&resources, None, 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_dns_filter_default_selects_virtio() {
        let mut resources = resources();
        resources.network = true;
        let hosts = ["example.com".to_string()];
        let plan = plan_launch_network(&resources, Some(&hosts), 0);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
    }

    #[test]
    fn test_validate_egress_explicit_tsi_rejected() {
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::Tsi);
        resources.allowed_cidrs = Some(vec!["1.1.1.1/32".into()]);
        assert!(validate_requested_network_backend(&resources, None, 0).is_err());
    }

    #[test]
    fn empty_allow_lists_still_require_enforcing_backend() {
        let mut resources = resources();
        resources.allowed_cidrs = Some(vec![]);
        assert_eq!(
            plan_launch_network(&resources, None, 0).backend,
            EffectiveNetworkBackend::VirtioNet
        );
        resources.network_backend = Some(NetworkBackend::Tsi);
        assert!(validate_requested_network_backend(&resources, None, 0).is_err());

        resources.allowed_cidrs = None;
        assert!(validate_requested_network_backend(&resources, Some(&[]), 0).is_err());
    }

    #[test]
    fn test_validate_plain_virtio_allowed() {
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        validate_requested_network_backend(&resources, None, 0).unwrap();
    }

    #[test]
    fn test_validate_ports_allowed_for_virtio() {
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        validate_requested_network_backend(&resources, None, 1).unwrap();
    }

    #[test]
    fn test_ports_default_to_virtio() {
        // Ports with NO explicit backend now auto-select virtio-net (the inbound
        // path) — both in the plan and in validation, so it "just works".
        let mut resources = resources();
        resources.network = true;
        let plan = plan_launch_network(&resources, None, 1);
        assert_eq!(plan.backend, EffectiveNetworkBackend::VirtioNet);
        validate_requested_network_backend(&resources, None, 1).unwrap();
    }

    #[test]
    fn test_validate_ports_explicit_tsi_rejected() {
        // Only an EXPLICIT TSI choice alongside ports is a misconfig (TSI has no
        // inbound path); the auto-default case above is allowed.
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::Tsi);
        let err = validate_requested_network_backend(&resources, None, 1).unwrap_err();
        assert!(err.to_string().contains("require the virtio-net backend"));
    }

    #[test]
    fn test_no_ports_defaults_to_tsi() {
        // Outbound-only VMs keep the lighter TSI default — no virtio overhead.
        let mut resources = resources();
        resources.network = true;
        assert_eq!(
            plan_launch_network(&resources, None, 0).backend,
            EffectiveNetworkBackend::Tsi
        );
    }

    #[test]
    fn test_validate_cidr_allowed_for_virtio() {
        // CIDR egress policy is now honored on virtio-net, so validation passes.
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        resources.allowed_cidrs = Some(vec!["1.1.1.1/32".into()]);
        validate_requested_network_backend(&resources, None, 0).unwrap();
    }

    #[test]
    fn test_validate_dns_filter_allowed_for_virtio() {
        // allow-host is now honored on virtio-net, so validation passes.
        let mut resources = resources();
        resources.network = true;
        resources.network_backend = Some(NetworkBackend::VirtioNet);
        let hosts = ["example.com".to_string()];
        validate_requested_network_backend(&resources, Some(&hosts), 0).unwrap();
    }
}
