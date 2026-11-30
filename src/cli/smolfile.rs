//! Smolfile CLI integration — merges Smolfile config with CLI flags.
//!
//! Types and parsing live in [`smolvm::smolfile`]. This module provides
//! the merge logic that combines Smolfile values with CLI arguments
//! to produce [`CreateVmParams`] and [`PackConfig`].

use crate::cli::parsers::parse_cidr;
use crate::cli::vm_common::CreateVmParams;
use smolvm::data::network::PortMappingSpec;
use smolvm::data::resources::{
    default_microvm_memory_mib, BlockIoEngine, DiskDurability, DEFAULT_MICROVM_CPU_COUNT,
};
use smolvm::network::NetworkBackend;
use std::path::PathBuf;

// Re-export from the library
pub use smolvm::smolfile::{parse_duration_secs, Smolfile};

/// Load and parse a Smolfile from the given path.
pub fn load(path: &std::path::Path) -> smolvm::Result<Smolfile> {
    smolvm::smolfile::load(path)
}

/// Whether the Smolfile at `path` binds credentials (`[[network.credentials]]`),
/// for flags decided before the Smolfile is merged. An unreadable one binds
/// none here; the merge reports why.
pub fn binds_credentials(path: Option<&std::path::Path>) -> bool {
    path.and_then(|path| load(path).ok())
        .and_then(|smolfile| smolfile.network)
        .is_some_and(|network| !network.credentials.is_empty())
}

/// Parse a Smolfile `net_backend` value with the very parser `--net-backend`
/// uses, so the two can never accept different spellings. Serde would also
/// reject an unknown value, but only with its own vocabulary ("unknown
/// variant"); naming the flag and listing the accepted values tells the reader
/// what to write instead.
fn parse_net_backend(raw: &str) -> smolvm::Result<NetworkBackend> {
    <NetworkBackend as clap::ValueEnum>::from_str(raw, false).map_err(|_| {
        smolvm::Error::config(
            "Smolfile",
            format!(
                "net_backend = \"{raw}\" is not a networking backend; expected \"tsi\" or \
                 \"virtio-net\" (the same values as --net-backend)"
            ),
        )
    })
}

fn parse_disk_durability(raw: &str) -> smolvm::Result<DiskDurability> {
    <DiskDurability as clap::ValueEnum>::from_str(raw, false).map_err(|_| {
        smolvm::Error::config(
            "Smolfile",
            format!("disk_durability = \"{raw}\" is invalid; expected \"full\" or \"deferred\""),
        )
    })
}

fn parse_block_io(raw: &str) -> smolvm::Result<BlockIoEngine> {
    <BlockIoEngine as clap::ValueEnum>::from_str(raw, false).map_err(|_| {
        smolvm::Error::config(
            "Smolfile",
            format!("block_io = \"{raw}\" is invalid; expected \"sync\" or \"async\""),
        )
    })
}

/// Read a Smolfile duration (`"10s"`, `"5m"`, `"2h"` or bare seconds). A set
/// value that cannot be read is refused by its key rather than dropped, which
/// would leave `machine monitor` on its default (`interval = "1m30s"` checked
/// every 5 s).
fn smolfile_duration(key: &str, raw: Option<&String>) -> smolvm::Result<Option<u64>> {
    raw.map(|raw| {
        parse_duration_secs(raw).ok_or_else(|| {
            smolvm::Error::config(
                "Smolfile",
                format!(
                    "{key} = \"{raw}\" is not a duration; write whole seconds, minutes or \
                     hours such as \"30s\", \"5m\" or \"2h\""
                ),
            )
        })
    })
    .transpose()
}

/// A CLI list that is empty, or holds only empty strings, contributes
/// nothing. Trailing args and `--entrypoint` both go through here so an
/// accidental `""` never becomes a one-element command the runtime tries to
/// execute.
fn cli_list_override(values: Vec<String>) -> Option<Vec<String>> {
    if values.iter().all(|v| v.is_empty()) {
        None
    } else {
        Some(values)
    }
}

/// The entrypoint a `--entrypoint` flag contributes, if any.
fn cli_entrypoint_override(cli_entrypoint: Option<String>) -> Option<Vec<String>> {
    cli_list_override(cli_entrypoint.into_iter().collect())
}

/// A `[dev]` list overrides the top-level one when set; an empty `[dev]` list
/// means "not set", not "none".
fn dev_or_top<T>(dev: Vec<T>, top: Vec<T>) -> Vec<T> {
    if dev.is_empty() {
        top
    } else {
        dev
    }
}

/// `$$`, `${NAME}` or `$NAME` in a Smolfile volume's host path.
static ENV_REFERENCE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\$(?:(\$)|\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
        .expect("environment reference regex must compile")
});

/// Expand `$NAME` and `${NAME}` in `input` through `lookup`; `$$` is a literal
/// `$`. A variable that is unset or empty is an error: either would leave a
/// different host path than the Smolfile names.
fn expand_env_references(
    input: &str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> smolvm::Result<String> {
    let mut output = String::with_capacity(input.len());
    let mut end = 0;
    for captures in ENV_REFERENCE.captures_iter(input) {
        let matched = captures.get(0).expect("a capture always has a full match");
        output.push_str(&input[end..matched.start()]);
        end = matched.end();
        if captures.get(1).is_some() {
            output.push('$');
            continue;
        }
        let name = captures
            .get(2)
            .or_else(|| captures.get(3))
            .expect("an environment reference always has a name")
            .as_str();
        let value = lookup(name).map_err(|error| {
            smolvm::Error::config(
                "smolfile volumes",
                format!("environment variable '{name}': {error} (write $$ for a literal $)"),
            )
        })?;
        if value.is_empty() {
            return Err(smolvm::Error::config(
                "smolfile volumes",
                format!("environment variable '{name}' is empty"),
            ));
        }
        output.push_str(&value);
    }
    output.push_str(&input[end..]);
    Ok(output)
}

/// Expand environment references in a Smolfile volume's host path only; the
/// guest path and options stay as written.
fn expand_smolfile_volume(
    spec: &str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> smolvm::Result<String> {
    match smolvm::data::storage::HostMount::split_source(spec) {
        Some((source, rest)) => Ok(format!("{}{rest}", expand_env_references(source, lookup)?)),
        None => Ok(spec.to_string()),
    }
}

/// A machine spec from CLI flags merged over an optional Smolfile, before a
/// source or engine defaults apply. Volume specs stay unparsed: how they parse
/// depends on `--allow-system-mounts`, which the command applies.
pub struct CliSpec {
    /// Image from `--image` or the Smolfile.
    pub image: Option<String>,
    /// `-v` specs, Smolfile first.
    pub volumes: Vec<String>,
    /// Everything else. Unset options stay unset so a pack or checkpoint can
    /// supply them.
    pub spec: smolvm::machine_spec::CreateSpec,
}

/// Merge CLI flags with an optional Smolfile into a [`CliSpec`].
///
/// CLI flags override Smolfile values. For Vec fields, CLI values are appended
/// to Smolfile values. For scalar fields, a set CLI value takes priority.
///
/// Merge precedence:
///   image:      CLI > Smolfile > None (bare Alpine)
///   entrypoint: CLI override > Smolfile > image metadata
///   cmd:        CLI trailing args > Smolfile cmd (full replacement)
///   env:        Smolfile + CLI extends
///   init:       Smolfile + CLI extends
#[allow(clippy::too_many_arguments)]
pub fn build_create_spec(
    cli_image: Option<String>,
    cli_entrypoint: Option<String>,
    cli_cmd: Vec<String>,
    cli_cpus: Option<u8>,
    cli_mem: Option<u32>,
    cli_volume: Vec<String>,
    cli_port: Vec<PortMappingSpec>,
    cli_net: bool,
    cli_network_backend: Option<NetworkBackend>,
    cli_dns: Option<std::net::Ipv4Addr>,
    cli_network_name: Option<String>,
    cli_init: Vec<String>,
    cli_env: Vec<String>,
    cli_workdir: Option<String>,
    cli_user: Option<String>,
    smolfile_path: Option<PathBuf>,
    cli_storage_gb: Option<u64>,
    cli_overlay_gb: Option<u64>,
    cli_block_io: Option<BlockIoEngine>,
    cli_allow_cidr: Vec<String>,
    // Labels come only from the CLI today; a Smolfile has no `labels` key yet.
    cli_labels: std::collections::BTreeMap<String, String>,
) -> smolvm::Result<CliSpec> {
    use smolvm::machine_spec::CreateSpec;
    let cidrs_to_option = |v: Vec<String>| if v.is_empty() { None } else { Some(v) };
    let env_pairs = |env: Vec<String>| -> Vec<(String, String)> {
        smolvm::util::parse_env_list(
            &env.into_iter()
                .map(|e| e.trim().to_string())
                .collect::<Vec<_>>(),
        )
    };

    let Some(path) = smolfile_path else {
        let ports = PortMappingSpec::expand_all(&cli_port)
            .map_err(|e| smolvm::Error::config("CLI ports", e))?;
        let net = cli_net
            || !cli_allow_cidr.is_empty()
            || cli_dns.is_some()
            || cli_network_name.is_some();
        return Ok(CliSpec {
            image: cli_image,
            volumes: cli_volume,
            spec: CreateSpec {
                entrypoint: cli_entrypoint_override(cli_entrypoint),
                cmd: cli_list_override(cli_cmd),
                env: env_pairs(cli_env),
                workdir: cli_workdir,
                user: cli_user,
                init: cli_init,
                cpus: cli_cpus,
                mem: cli_mem,
                storage_gb: cli_storage_gb,
                overlay_gb: cli_overlay_gb,
                block_io: cli_block_io,
                net,
                network_backend: cli_network_backend,
                dns: cli_dns,
                network_name: cli_network_name,
                ports,
                allowed_cidrs: cidrs_to_option(cli_allow_cidr),
                labels: cli_labels,
                ..CreateSpec::default()
            },
        });
    };
    // Destructured without `..`: a new Smolfile key fails to compile here
    // until it reaches the spec or is named as not a machine option.
    let Smolfile {
        image: sf_image,
        entrypoint: sf_entrypoint,
        cmd: sf_cmd,
        env: sf_env,
        secrets: sf_secrets,
        workdir: sf_workdir,
        user: sf_user,
        cpus: sf_cpus,
        memory: sf_memory,
        net: sf_net,
        net_backend: sf_net_backend,
        gpu: sf_gpu,
        gpu_vram: sf_gpu_vram,
        rosetta: sf_rosetta,
        cuda: sf_cuda,
        auto_graph: sf_auto_graph,
        docker_socket: sf_docker_socket,
        auto_ports: sf_auto_ports,
        auto_ports_exclude: sf_auto_ports_exclude,
        storage: sf_storage,
        overlay: sf_overlay,
        block_io: sf_block_io,
        disk_durability: sf_disk_durability,
        ports: sf_ports,
        volumes: sf_volumes,
        init: sf_init,
        // Pack-time overrides (`pack create`), not machine options.
        artifact: _,
        pack: _,
        dev: sf_dev,
        network: sf_network,
        fork: sf_fork,
        health: sf_health,
        restart: sf_restart,
        stop_on_exit: sf_stop_on_exit,
        stop_signal: sf_stop_signal,
        stop_timeout: sf_stop_timeout,
        auth: sf_auth,
        // Deployment metadata for a control plane, not a machine option.
        service: _,
    } = load(&path)?;
    let auto_graph = sf_auto_graph.unwrap_or(false);
    let cuda = sf_cuda.unwrap_or(false) || auto_graph;
    let fork = sf_fork.unwrap_or_default();
    if fork.pool_size == Some(0) {
        return Err(smolvm::Error::config(
            "smolfile [fork] pool_size",
            "must be greater than zero",
        ));
    }
    if fork.cuda_vram_limit_mib == Some(0) {
        return Err(smolvm::Error::config(
            "smolfile [fork] cuda_vram_limit_mib",
            "must be greater than zero",
        ));
    }
    if fork.pool_size.is_some() && !cuda {
        return Err(smolvm::Error::config(
            "smolfile [fork] pool_size",
            "requires cuda = true (or auto_graph = true)",
        ));
    }
    if fork.cuda_vram_limit_mib.is_some() && fork.pool_size.is_none() {
        return Err(smolvm::Error::config(
            "smolfile [fork] cuda_vram_limit_mib",
            "requires pool_size",
        ));
    }
    let forkable = fork.enabled.unwrap_or(false) || fork.pool_size.is_some();

    // Image: CLI > Smolfile > None
    let image = cli_image.or(sf_image);

    // Entrypoint: CLI > Smolfile
    let non_empty = |v: Vec<String>| (!v.is_empty()).then_some(v);
    let entrypoint = cli_entrypoint_override(cli_entrypoint).or_else(|| non_empty(sf_entrypoint));

    // Cmd: CLI > Smolfile (full replacement, not append)
    let cmd = cli_list_override(cli_cmd).or_else(|| non_empty(sf_cmd));

    // Resolve [dev] fields, falling back to top-level
    let dev = sf_dev.unwrap_or_default();

    // Ports: [dev].ports > top-level ports, then CLI extends
    let sf_ports = dev_or_top(dev.ports, sf_ports);
    let mut port_specs: Vec<PortMappingSpec> = sf_ports
        .iter()
        .map(|s| PortMappingSpec::parse(s))
        .collect::<Result<_, _>>()
        .map_err(|e| smolvm::Error::config("smolfile ports", e))?;
    port_specs.extend(cli_port);
    let ports = PortMappingSpec::expand_all(&port_specs)
        .map_err(|e| smolvm::Error::config("smolfile ports", e))?;

    // Volumes: [dev].volumes > top-level volumes, then CLI extends
    let mut volumes = dev_or_top(dev.volumes, sf_volumes)
        .iter()
        .map(|volume| expand_smolfile_volume(volume, &|name| std::env::var(name)))
        .collect::<smolvm::Result<Vec<_>>>()?;
    volumes.extend(cli_volume);

    // Env: top-level env + [dev].env + CLI extends (whitespace trimmed)
    let mut env: Vec<String> = sf_env;
    env.extend(dev.env);
    env.extend(cli_env);
    let mut env = env_pairs(env);
    if auto_graph {
        smolvm::util::enable_cuda_auto_graph_env(&mut env);
    }

    // Init: [dev].init > top-level init, then CLI extends
    let mut init = dev_or_top(dev.init, sf_init);
    init.extend(cli_init);

    // Resource caps: CLI > Smolfile, left unset otherwise so the source (a
    // pack's manifest) or the engine default applies.
    let cpus = cli_cpus.or(sf_cpus);
    let mem = cli_mem.or(sf_memory);

    let net = cli_net || sf_net.unwrap_or(false);

    // CLI wins over the Smolfile, like every other scalar here.
    let network_backend = match cli_network_backend {
        Some(backend) => Some(backend),
        None => sf_net_backend
            .as_deref()
            .map(parse_net_backend)
            .transpose()?,
    };

    // Workdir/user: CLI > [dev] > top-level
    let workdir = cli_workdir.or(dev.workdir).or(sf_workdir);
    let user = cli_user.or(dev.user).or(sf_user);

    // Scalars: CLI overrides Smolfile
    let storage_gb = cli_storage_gb.or(sf_storage);
    let overlay_gb = cli_overlay_gb.or(sf_overlay);
    let block_io = match cli_block_io {
        Some(engine) => Some(engine),
        None => sf_block_io.as_deref().map(parse_block_io).transpose()?,
    };
    let disk_durability = sf_disk_durability
        .as_deref()
        .map(parse_disk_durability)
        .transpose()?;

    // Merge network policy: [network] section, then CLI extends
    let network = sf_network.unwrap_or_default();

    // [network].extra_ca_roots: PEM files read now, relative to the Smolfile.
    let smolfile_dir = path.parent().unwrap_or(std::path::Path::new("."));
    let extra_ca_roots = crate::cli::host_network::read_extra_ca_roots(
        "smolfile [network] extra_ca_roots",
        network
            .extra_ca_roots
            .iter()
            .map(|file| smolfile_dir.join(file)),
    )?;

    if network.deny_all_hosts
        && (!network.allow_hosts.is_empty() || !network.allow_host_patterns.is_empty())
    {
        return Err(smolvm::Error::config(
            "smolfile [network] deny_all_hosts",
            "cannot combine deny_all_hosts with allow_hosts or allow_host_patterns",
        ));
    }

    // Preserve original hostnames for DNS filtering.
    // Do NOT resolve these to CIDRs here — CDN-backed hosts rotate IPs and the
    // resolved addresses would be stale by the time the machine is started.
    // Re-resolution happens at `machine start` time (see start_vm_named).
    let mut sf_allow_hosts = network.allow_hosts;
    for pattern in network.allow_host_patterns {
        sf_allow_hosts.push(
            smolvm_protocol::host_pattern::encode_strict(&pattern)
                .map_err(|e| smolvm::Error::config("smolfile [network] allow_host_patterns", e))?,
        );
    }
    let sf_allowed_hosts = if network.deny_all_hosts {
        Some(Vec::new())
    } else {
        (!sf_allow_hosts.is_empty()).then_some(sf_allow_hosts)
    };

    // Parse [network].allow_cidrs — these are explicit stable CIDRs, stored as-is.
    let mut allowed_cidrs_vec: Vec<String> = network
        .allow_cidrs
        .iter()
        .map(|s| parse_cidr(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| smolvm::Error::config("smolfile [network] allow_cidrs", e))?;

    // CLI extends
    allowed_cidrs_vec.extend(cli_allow_cidr);

    // --allow-cidr / --allow-host / [network] / --dns / --network implies --net
    let net = net
        || !allowed_cidrs_vec.is_empty()
        || sf_allowed_hosts.is_some()
        || !network.credentials.is_empty()
        || cli_dns.is_some()
        || cli_network_name.is_some();
    let allowed_cidrs = cidrs_to_option(allowed_cidrs_vec);
    let block_private = (network.block_private || !network.allow_private.is_empty())
        .then(|| network.allow_private.clone());
    let net = net || block_private.is_some();

    // [network].deny_cidrs become Deny rules ahead of any allow.
    let sf_deny_cidrs: Vec<String> = network
        .deny_cidrs
        .iter()
        .map(|s| parse_cidr(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| smolvm::Error::config("smolfile [network] deny_cidrs", e))?;
    let net = net || !sf_deny_cidrs.is_empty();
    let mut egress_rules = crate::cli::vm_common::deny_cidr_rules(&sf_deny_cidrs);

    let sf_allow_udp = network
        .allow_udp
        .iter()
        .map(|s| smolvm::smolfile::parse_allow_udp(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| smolvm::Error::config("smolfile [network] allow_udp", e))?;
    let net = net || !sf_allow_udp.is_empty();
    egress_rules.extend(sf_allow_udp);

    // Restart policy from [restart] section
    let restart_policy = sf_restart
        .as_ref()
        .and_then(|r| r.policy.as_deref())
        .map(|p| {
            p.parse::<smolvm::config::RestartPolicy>()
                .map_err(|e| smolvm::Error::config("smolfile [restart] policy", e))
        })
        .transpose()?;
    let restart_max_retries = sf_restart.as_ref().and_then(|r| r.max_retries);
    let restart_max_backoff_secs = smolfile_duration(
        "[restart] max_backoff",
        sf_restart.as_ref().and_then(|r| r.max_backoff.as_ref()),
    )?;

    // Health check from [health] section
    let health = sf_health.as_ref();
    let health_cmd = health
        .filter(|h| !h.exec.is_empty())
        .map(|h| h.exec.clone());
    let health_interval_secs = smolfile_duration(
        "[health] interval",
        health.and_then(|h| h.interval.as_ref()),
    )?;
    let health_timeout_secs =
        smolfile_duration("[health] timeout", health.and_then(|h| h.timeout.as_ref()))?;
    let health_retries = health.and_then(|h| h.retries);
    let health_startup_grace_secs = smolfile_duration(
        "[health] startup_grace",
        health.and_then(|h| h.startup_grace.as_ref()),
    )?;

    smolvm::workload::validate_stop_settings(sf_stop_signal.as_deref(), sf_stop_timeout)
        .map_err(|e| smolvm::Error::config("smolfile stop settings", e))?;

    Ok(CliSpec {
        image,
        volumes,
        spec: CreateSpec {
            entrypoint,
            cmd,
            env,
            workdir,
            user,
            init,
            secret_refs: sf_secrets,
            restart_policy,
            restart_max_retries,
            restart_max_backoff_secs,
            health_cmd,
            health_interval_secs,
            health_timeout_secs,
            health_retries,
            health_startup_grace_secs,
            stop_on_exit: sf_stop_on_exit,
            stop_signal: sf_stop_signal,
            stop_timeout_secs: sf_stop_timeout,
            shm_size: None,
            cpus,
            mem,
            storage_gb,
            overlay_gb,
            block_io,
            disk_durability,
            disks: Vec::new(),
            cache_disk: None,
            mounts: Vec::new(),
            remote_volumes: Vec::new(),
            disk_volumes: Vec::new(),
            net,
            egress: None,
            network_backend,
            dns: cli_dns,
            dns_options: Vec::new(),
            network_name: cli_network_name,
            guest_subnet: None,
            switch: None,
            ports,
            // An exclude list asks for auto ports unless they are turned off.
            auto_ports: match sf_auto_ports {
                Some(true) => true,
                Some(false) => false,
                None => !sf_auto_ports_exclude.is_empty(),
            }
            .then(|| smolvm::data::network::AutoPorts::excluding(sf_auto_ports_exclude)),
            allowed_cidrs,
            allowed_hosts: sf_allowed_hosts,
            block_private,
            enforce_sni: network.enforce_sni,
            egress_rules,
            credentials: (!network.credentials.is_empty()).then_some(
                smolvm::credentials::CredentialPolicy {
                    credentials: network.credentials,
                },
            ),
            credentials_supplied_only: false,
            extra_ca_roots,
            published_sockets: Vec::new(),
            gpu: sf_gpu.unwrap_or(false),
            gpu_vram_mib: sf_gpu_vram,
            rosetta: sf_rosetta.unwrap_or(false),
            no_workspace: false,
            // A flag only: `[artifact].oci_platform` is what a pack is built for.
            oci_platform: None,
            nested_virt: false,
            cuda,
            docker_socket: sf_docker_socket.unwrap_or(false),
            ssh_agent: sf_auth.as_ref().and_then(|a| a.ssh_agent).unwrap_or(false),
            forkable,
            cuda_fork_pool_size: fork.pool_size,
            cuda_vram_limit_mib: fork.cuda_vram_limit_mib,
            keep_identity: false,
            ephemeral: false,
            detached: false,
            runtime_managed: false,
            labels: cli_labels,
        },
    })
}

/// Build `CreateVmParams` (the `machine run` launch parameters) by merging CLI
/// flags with an optional Smolfile, then applying engine defaults: the same
/// merge [`build_create_spec`] does for `machine create`.
#[allow(clippy::too_many_arguments)]
pub fn build_create_params(
    name: String,
    cli_image: Option<String>,
    cli_entrypoint: Option<String>,
    cli_cmd: Vec<String>,
    cli_cpus: Option<u8>,
    cli_mem: Option<u32>,
    cli_volume: Vec<String>,
    cli_port: Vec<PortMappingSpec>,
    cli_net: bool,
    cli_network_backend: Option<NetworkBackend>,
    cli_dns: Option<std::net::Ipv4Addr>,
    cli_network_name: Option<String>,
    cli_init: Vec<String>,
    cli_env: Vec<String>,
    cli_workdir: Option<String>,
    cli_user: Option<String>,
    smolfile_path: Option<PathBuf>,
    cli_storage_gb: Option<u64>,
    cli_overlay_gb: Option<u64>,
    cli_block_io: Option<BlockIoEngine>,
    cli_allow_cidr: Vec<String>,
    cli_labels: std::collections::BTreeMap<String, String>,
) -> smolvm::Result<CreateVmParams> {
    let CliSpec {
        image,
        volumes,
        spec,
    } = build_create_spec(
        cli_image,
        cli_entrypoint,
        cli_cmd,
        cli_cpus,
        cli_mem,
        cli_volume,
        cli_port,
        cli_net,
        cli_network_backend,
        cli_dns,
        cli_network_name,
        cli_init,
        cli_env,
        cli_workdir,
        cli_user,
        smolfile_path,
        cli_storage_gb,
        cli_overlay_gb,
        cli_block_io,
        cli_allow_cidr,
        cli_labels,
    )?;
    // Destructured without `..`: `machine run` decides what each option means.
    let smolvm::machine_spec::CreateSpec {
        entrypoint,
        cmd,
        env,
        workdir,
        user,
        init,
        secret_refs,
        restart_policy,
        restart_max_retries,
        restart_max_backoff_secs,
        health_cmd,
        health_interval_secs,
        health_timeout_secs,
        health_retries,
        health_startup_grace_secs,
        stop_on_exit,
        stop_signal,
        stop_timeout_secs,
        shm_size,
        cpus,
        mem,
        storage_gb,
        overlay_gb,
        block_io,
        disk_durability,
        disks,
        cache_disk,
        // Parsed volumes are empty here; the raw specs travel in `volume`.
        mounts: _,
        remote_volumes: _,
        disk_volumes: _,
        net,
        // Only the canonical create API carries an explicit replacement.
        egress: _,
        network_backend,
        dns,
        dns_options,
        network_name,
        guest_subnet,
        // Only an engine puts machines on a container switch.
        switch: _,
        ports,
        auto_ports,
        allowed_cidrs,
        allowed_hosts,
        block_private,
        enforce_sni,
        egress_rules,
        credentials,
        // `machine run` reads credential values from this host.
        credentials_supplied_only: _,
        extra_ca_roots,
        published_sockets,
        gpu,
        gpu_vram_mib,
        rosetta,
        no_workspace,
        oci_platform,
        nested_virt,
        cuda,
        docker_socket,
        ssh_agent,
        forkable,
        cuda_fork_pool_size,
        cuda_vram_limit_mib,
        // Restore and embedder lifecycle options; `machine run` sets none.
        keep_identity: _,
        ephemeral: _,
        detached: _,
        runtime_managed: _,
        labels,
    } = spec;
    Ok(CreateVmParams {
        disks,
        cache_disk,
        nested_virt,
        labels,
        secret_refs,
        name,
        image,
        entrypoint: entrypoint.unwrap_or_default(),
        cmd: cmd.unwrap_or_default(),
        cpus: cpus.unwrap_or(DEFAULT_MICROVM_CPU_COUNT),
        mem: mem.unwrap_or_else(default_microvm_memory_mib),
        volume: volumes,
        allow_system_mounts: false,
        port: ports,
        net,
        network_backend,
        dns,
        dns_options,
        shm_size,
        network_name,
        guest_subnet,
        init,
        env: env.into_iter().map(|(k, v)| format!("{k}={v}")).collect(),
        workdir,
        user,
        storage_gb,
        overlay_gb,
        block_io: block_io.unwrap_or_default(),
        disk_durability: disk_durability.unwrap_or_default(),
        allowed_cidrs,
        block_private,
        enforce_sni,
        egress_rules,
        restart_policy,
        restart_max_retries,
        restart_max_backoff_secs,
        health_cmd,
        health_interval_secs,
        health_timeout_secs,
        health_retries,
        health_startup_grace_secs,
        ssh_agent,
        cuda,
        forkable,
        stop_on_exit,
        stop_signal,
        stop_timeout_secs,
        cuda_fork_pool_size,
        cuda_vram_limit_mib,
        docker_socket,
        auto_ports,
        gpu,
        gpu_vram_mib,
        rosetta,
        no_workspace,
        oci_platform,
        dns_filter_hosts: allowed_hosts,
        credential_policy: credentials,
        credential_placeholders: Default::default(),
        extra_ca_roots,
        published_sockets,
        source_smolmachine: None,
    })
}

/// Resolved pack configuration from Smolfile + CLI args.
pub struct PackConfig {
    /// Resolved image.
    pub image: Option<String>,
    /// Resolved entrypoint.
    pub entrypoint: Vec<String>,
    /// Resolved cmd.
    pub cmd: Vec<String>,
    /// Resolved vCPU count.
    pub cpus: u8,
    /// Resolved memory in MiB.
    pub mem: u32,
    /// Target OCI platform.
    pub oci_platform: Option<String>,
    /// Resolved environment variables.
    pub env: Vec<String>,
    /// Resolved working directory.
    pub workdir: Option<String>,
    /// User the packed workload runs as, from the Smolfile; `None` leaves the
    /// image's `USER` in force.
    pub user: Option<String>,
    /// Whether outbound networking is enabled.
    /// `None` = unspecified (caller decides default), `Some(true)` = explicitly
    /// enabled, `Some(false)` = explicitly disabled. This tri-state is needed
    /// so `--from-vm` can distinguish "Smolfile says net = false" from "no
    /// Smolfile, fall back to source VM's setting".
    pub net: Option<bool>,
    /// Block private destinations, except the listed CIDRs.
    pub block_private: Option<Vec<String>>,
    /// Outbound CIDR allow-list from `[network].allow_cidrs`.
    pub allowed_cidrs: Option<Vec<String>>,
    /// Hostnames and patterns from `[network].allow_hosts` / `allow_host_patterns`.
    pub dns_filter_hosts: Option<Vec<String>>,
    /// Ordered egress rules from `[network].deny_cidrs` / `allow_udp`.
    pub egress_rules: Vec<smolvm_protocol::EgressRule>,
    /// Whether GPU acceleration is enabled in the packed VM.
    pub gpu: bool,
    /// Secrets carried into the pack manifest as references. They are resolved
    /// to plaintext on the run host at exec time and are never packed as
    /// values.
    pub secret_refs: std::collections::BTreeMap<String, smolvm::secrets::SecretRef>,
}

/// Resolve pack configuration by merging CLI flags with an optional Smolfile.
///
/// Merge precedence:
///   image:        CLI --image > Smolfile image > None
///   entrypoint:   CLI --entrypoint > [artifact].entrypoint > Smolfile entrypoint > image metadata
///   cmd:          [artifact].cmd > Smolfile cmd > image metadata
///   cpus:         CLI --cpus (non-default) > [artifact].cpus > Smolfile cpus > default
///   memory:       CLI --mem (non-default) > [artifact].memory > Smolfile memory > default
///   oci_platform: CLI --oci-platform > [artifact].oci_platform > None
///   env:          Smolfile top-level env (trimmed)
///   workdir:      Smolfile top-level workdir
///   gpu:          CLI --gpu (true overrides) > Smolfile gpu > false
pub fn resolve_pack_config(
    cli_image: Option<String>,
    cli_entrypoint: Option<String>,
    cli_cpus: Option<u8>,
    cli_mem: Option<u32>,
    cli_oci_platform: Option<String>,
    cli_gpu: bool,
    smolfile_path: Option<PathBuf>,
) -> smolvm::Result<PackConfig> {
    resolve_pack_config_with_defaults(
        PackConfigInputs {
            cli_image,
            cli_entrypoint,
            cli_cpus,
            cli_mem,
            cli_oci_platform,
            cli_gpu,
            smolfile_path,
        },
        (
            DEFAULT_MICROVM_CPU_COUNT,
            crate::cli::pack::PACK_DEFAULT_MEMORY_MIB,
        ),
    )
}

#[derive(Default)]
pub struct PackConfigInputs {
    pub cli_image: Option<String>,
    pub cli_entrypoint: Option<String>,
    pub cli_cpus: Option<u8>,
    pub cli_mem: Option<u32>,
    pub cli_oci_platform: Option<String>,
    pub cli_gpu: bool,
    pub smolfile_path: Option<PathBuf>,
}

/// For `pack create --from-vm`, use the source VM's resource caps only when no
/// explicit CLI or Smolfile value overrides them.
pub fn resolve_pack_config_with_defaults(
    inputs: PackConfigInputs,
    (default_cpus, default_mem): (u8, u32),
) -> smolvm::Result<PackConfig> {
    let PackConfigInputs {
        cli_image,
        cli_entrypoint,
        cli_cpus,
        cli_mem,
        cli_oci_platform,
        cli_gpu,
        smolfile_path,
    } = inputs;
    let sf = match smolfile_path {
        Some(path) => load(&path)?,
        None => {
            return Ok(PackConfig {
                image: cli_image,
                entrypoint: cli_entrypoint_override(cli_entrypoint).unwrap_or_default(),
                cmd: vec![],
                cpus: cli_cpus.unwrap_or(default_cpus),
                mem: cli_mem.unwrap_or(default_mem),
                oci_platform: cli_oci_platform,
                env: vec![],
                workdir: None,
                user: None,
                net: None,
                block_private: None,
                allowed_cidrs: None,
                dns_filter_hosts: None,
                egress_rules: Vec::new(),
                gpu: cli_gpu,
                secret_refs: Default::default(),
            });
        }
    };

    // Resolve [artifact] (preferred) or [pack] (alias)
    let artifact = sf.artifact.or(sf.pack).unwrap_or_default();

    // Image: CLI > Smolfile top-level
    let image = cli_image.or(sf.image);

    // Entrypoint: CLI > [artifact] > top-level
    let entrypoint = if let Some(ep) = cli_entrypoint_override(cli_entrypoint) {
        ep
    } else if !artifact.entrypoint.is_empty() {
        artifact.entrypoint
    } else {
        sf.entrypoint
    };

    // Cmd: [artifact] > top-level
    let cmd = if !artifact.cmd.is_empty() {
        artifact.cmd
    } else {
        sf.cmd
    };

    // Scalars: CLI non-default > [artifact] > top-level > default
    // Resource caps: CLI > [artifact] > Smolfile > default.
    let cpus = cli_cpus
        .or(artifact.cpus)
        .or(sf.cpus)
        .unwrap_or(default_cpus);
    let mem = cli_mem
        .or(artifact.memory)
        .or(sf.memory)
        .unwrap_or(default_mem);

    // oci_platform: CLI > [artifact]
    let oci_platform = cli_oci_platform.or(artifact.oci_platform);

    let (block_private, allowed_cidrs, dns_filter_hosts, egress_rules) = match sf.network.as_ref() {
        Some(network) => {
            let cidrs = network
                .allow_cidrs
                .iter()
                .map(|s| parse_cidr(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| smolvm::Error::config("smolfile [network] allow_cidrs", e))?;
            if network.deny_all_hosts
                && (!network.allow_hosts.is_empty() || !network.allow_host_patterns.is_empty())
            {
                return Err(smolvm::Error::config(
                    "smolfile [network] deny_all_hosts",
                    "cannot combine deny_all_hosts with allow_hosts or allow_host_patterns",
                ));
            }
            let mut hosts = network.allow_hosts.clone();
            for pattern in &network.allow_host_patterns {
                hosts.push(
                    smolvm_protocol::host_pattern::encode_strict(pattern).map_err(|e| {
                        smolvm::Error::config("smolfile [network] allow_host_patterns", e)
                    })?,
                );
            }
            let dns_filter_hosts = if network.deny_all_hosts {
                Some(Vec::new())
            } else {
                (!hosts.is_empty()).then_some(hosts)
            };
            let deny_cidrs = network
                .deny_cidrs
                .iter()
                .map(|s| parse_cidr(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| smolvm::Error::config("smolfile [network] deny_cidrs", e))?;
            let mut rules = crate::cli::vm_common::deny_cidr_rules(&deny_cidrs);
            let allow_udp = network
                .allow_udp
                .iter()
                .map(|s| smolvm::smolfile::parse_allow_udp(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| smolvm::Error::config("smolfile [network] allow_udp", e))?;
            rules.extend(allow_udp);
            let block_private = (network.block_private || !network.allow_private.is_empty())
                .then(|| {
                    network
                        .allow_private
                        .iter()
                        .map(|cidr| parse_cidr(cidr))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| smolvm::Error::config("smolfile [network] allow_private", e))
                })
                .transpose()?;
            (
                block_private,
                (!cidrs.is_empty()).then_some(cidrs),
                dns_filter_hosts,
                rules,
            )
        }
        None => (None, None, None, Vec::new()),
    };

    Ok(PackConfig {
        image,
        entrypoint,
        cmd,
        cpus,
        mem,
        oci_platform,
        env: sf.env.into_iter().map(|e| e.trim().to_string()).collect(),
        workdir: sf.workdir,
        user: sf.user,
        // [network] host entries / allow_cidrs / deny_cidrs / allow_udp implies net = true,
        // matching the same logic in build_create_params().
        // Preserve the tri-state: None = unspecified, Some = explicit.
        net: {
            let network_section_implies_net = sf.network.as_ref().is_some_and(|n| {
                !n.allow_hosts.is_empty()
                    || !n.allow_host_patterns.is_empty()
                    || n.deny_all_hosts
                    || !n.allow_cidrs.is_empty()
                    || !n.deny_cidrs.is_empty()
                    || !n.allow_udp.is_empty()
                    || n.block_private
                    || !n.allow_private.is_empty()
                    || !n.credentials.is_empty()
            });
            if network_section_implies_net {
                Some(true)
            } else {
                sf.net // None if key absent, Some(true/false) if explicit
            }
        },
        block_private,
        allowed_cidrs,
        dns_filter_hosts,
        egress_rules,
        // CLI --gpu wins; Smolfile gpu = true also enables it.
        gpu: cli_gpu || sf.gpu.unwrap_or(false),
        secret_refs: sf.secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use smolvm::data::network::PortMapping;

    fn vars(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Result<String, std::env::VarError> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
                .ok_or(std::env::VarError::NotPresent)
        }
    }

    #[test]
    fn smolfile_volume_expands_environment_variables_only_in_the_host_path() {
        let lookup = vars(&[("ROOT", "/srv"), ("DRIVE", "C:")]);
        for (spec, expanded) in [
            (
                "$ROOT/data:/workspace/$GUEST:ro",
                "/srv/data:/workspace/$GUEST:ro",
            ),
            ("${DRIVE}\\src:/app:uid=1000", "C:\\src:/app:uid=1000"),
            ("${ROOT}/a:/b:staged", "/srv/a:/b:staged"),
            ("$ROOT/a:/b:ro:uid=1,gid=2", "/srv/a:/b:ro:uid=1,gid=2"),
            // A guest path alone names no host path to expand.
            ("/var/lib/$GUEST", "/var/lib/$GUEST"),
            // `$$` is a literal `$`; a `$` before no name stays as written.
            ("./cost$$1/$ROOT:/app", "./cost$1//srv:/app"),
            ("./a$/b-$1:/app", "./a$/b-$1:/app"),
        ] {
            assert_eq!(
                expand_smolfile_volume(spec, &lookup).unwrap(),
                expanded,
                "{spec}"
            );
        }
    }

    #[test]
    fn smolfile_volume_rejects_a_missing_or_empty_environment_variable() {
        let lookup = vars(&[("EMPTY", "")]);
        for (spec, name) in [
            ("$MISSING/data:/app", "MISSING"),
            ("${EMPTY}/data:/app", "EMPTY"),
        ] {
            let error = expand_smolfile_volume(spec, &lookup)
                .unwrap_err()
                .to_string();
            assert!(error.contains(name), "{error}");
        }
    }

    fn build_from_smolfile(path: PathBuf) -> smolvm::Result<CreateVmParams> {
        build_create_params(
            "test-vm".to_string(),
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(path),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
    }

    /// Through the real environment: cargo sets `CARGO_MANIFEST_DIR` for the
    /// test process, so nothing here changes the environment other tests read.
    #[test]
    fn smolfile_volume_expansion_follows_dev_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "volumes = [\"$HOME/top:/top\"]\n[dev]\nvolumes = [\"${HOME}/dev:/dev\"]\n",
        )
        .unwrap();

        let params = build_from_smolfile(path).unwrap();

        // HOME, not CARGO_MANIFEST_DIR: only `cargo test` sets the latter, so
        // running the test binary directly failed here.
        let root = std::env::var("HOME").unwrap();
        assert_eq!(params.volume, vec![format!("{root}/dev:/dev")]);
    }

    /// `[health]` and `[restart]` durations are read in every accepted form,
    /// and one that cannot be read is refused by its key instead of being
    /// dropped for the monitor's default.
    #[test]
    fn smolfile_durations_are_read_or_refused_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "[health]\nexec = [\"true\"]\ninterval = \"2m\"\ntimeout = \"3s\"\n\
             startup_grace = \"1h\"\n[restart]\npolicy = \"always\"\nmax_backoff = \"45\"\n",
        )
        .unwrap();
        let params = build_from_smolfile(path.clone()).unwrap();
        assert_eq!(params.health_interval_secs, Some(120));
        assert_eq!(params.health_timeout_secs, Some(3));
        assert_eq!(params.health_startup_grace_secs, Some(3600));
        assert_eq!(params.restart_max_backoff_secs, Some(45));

        for (section, key, value) in [
            ("health", "interval", "1m30s"),
            ("health", "timeout", "500ms"),
            ("health", "startup_grace", "ten seconds"),
            ("restart", "max_backoff", "1.5m"),
        ] {
            std::fs::write(&path, format!("[{section}]\n{key} = \"{value}\"\n")).unwrap();
            let Err(error) = build_from_smolfile(path.clone()) else {
                panic!("{key} = \"{value}\" must be refused");
            };
            let error = error.to_string();
            assert!(
                error.contains(&format!("[{section}] {key} = \"{value}\"")),
                "{error}"
            );
        }
    }

    /// Every launch setting a Smolfile can express must reach every carrier
    /// it is later read from. Each hop below is the one function that path
    /// uses, so a setting added to the Smolfile but not carried by one of them
    /// fails here instead of surfacing as a machine that silently ignores it
    /// (which is how `user` was lost once on the record and once on the pack
    /// manifest). Add a line per hop when adding a launch setting.
    #[test]
    fn every_launch_setting_survives_every_hop() {
        use crate::cli::pack_run::{effective_pack_allow_list, resolve_packed_launch};
        use crate::cli::vm_common::{apply_overrides, build_vm_record, DefaultVmOverrides};
        use smolvm::config::VmRecord;
        use smolvm::pack_export::{seed_manifest_from_vm, FromVmAssets};
        use smolvm_pack::format::{PackManifest, PackMode};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            r#"
image = "library/alpine:latest"
net = true
net_backend = "virtio-net"
entrypoint = ["/bin/sh", "-c"]
cmd = ["sleep infinity"]
env = ["GREETING=hello", "EMPTY="]
workdir = "/srv/app"
user = "501:20"
init = ["echo init"]

[network]
allow_cidrs = ["1.1.1.1/32"]
allow_host_patterns = ["*.example.com"]
deny_cidrs = ["10.0.0.0/8"]
block_private = true
allow_private = ["192.168.1.0/24"]
"#,
        )
        .unwrap();
        let params = build_from_smolfile(path.clone()).unwrap();

        // Hop 1: Smolfile -> create params.
        assert_eq!(params.image.as_deref(), Some("library/alpine:latest"));
        assert_eq!(params.entrypoint, vec!["/bin/sh", "-c"]);
        assert_eq!(params.cmd, vec!["sleep infinity"]);
        assert_eq!(params.env, vec!["GREETING=hello", "EMPTY="]);
        assert_eq!(params.workdir.as_deref(), Some("/srv/app"));
        assert_eq!(params.user.as_deref(), Some("501:20"));
        assert_eq!(params.init, vec!["echo init"]);
        assert_eq!(params.network_backend, Some(NetworkBackend::VirtioNet));
        assert_eq!(params.allowed_cidrs, Some(vec!["1.1.1.1/32".to_string()]));
        assert_eq!(
            params.dns_filter_hosts,
            Some(vec!["*.example.com".to_string()])
        );
        assert_eq!(params.egress_rules.len(), 1);
        assert_eq!(params.egress_rules[0].cidr.as_deref(), Some("10.0.0.0/8"));

        // Hop 1b: Smolfile -> pack config, the `pack create --smolfile` path.
        let pack_config =
            resolve_pack_config(None, None, None, None, None, false, Some(path)).unwrap();
        assert_eq!(pack_config.allowed_cidrs, params.allowed_cidrs);
        assert_eq!(pack_config.dns_filter_hosts, params.dns_filter_hosts);
        assert_eq!(pack_config.egress_rules, params.egress_rules);
        assert_eq!(pack_config.block_private, params.block_private);

        // Hop 2a: create params -> record, the `machine create` path.
        let created = build_vm_record(&params).unwrap();
        assert_eq!(created.image, params.image);
        assert_eq!(created.entrypoint, params.entrypoint);
        assert_eq!(created.cmd, params.cmd);
        assert_eq!(
            created.env,
            vec![
                ("GREETING".to_string(), "hello".to_string()),
                ("EMPTY".to_string(), String::new())
            ]
        );
        assert_eq!(created.workdir, params.workdir);
        assert_eq!(created.user, params.user);
        assert_eq!(created.init, params.init);
        assert_eq!(created.network_backend, params.network_backend);
        assert_eq!(created.allowed_cidrs, params.allowed_cidrs);
        assert_eq!(created.dns_filter_hosts, params.dns_filter_hosts);
        assert_eq!(created.egress_rules, params.egress_rules);

        // Hop 2b: create params -> overrides -> record, the `run` and
        // first-launch paths.
        let overrides =
            DefaultVmOverrides::from_create_params(&params, vec![], vec![], vec![]).unwrap();
        let mut persisted = VmRecord::new("parity".to_string(), 1, 512, vec![], vec![], true);
        apply_overrides(&mut persisted, &overrides);
        assert_eq!(persisted.image, params.image);
        assert_eq!(persisted.entrypoint, params.entrypoint);
        assert_eq!(persisted.cmd, params.cmd);
        assert_eq!(persisted.env, created.env);
        assert_eq!(persisted.workdir, params.workdir);
        assert_eq!(persisted.user, params.user);
        assert_eq!(persisted.init, params.init);
        assert_eq!(persisted.network_backend, params.network_backend);
        assert_eq!(persisted.allowed_cidrs, params.allowed_cidrs);
        assert_eq!(persisted.dns_filter_hosts, params.dns_filter_hosts);
        assert_eq!(persisted.egress_rules, params.egress_rules);

        // Hop 3: record -> pack manifest, the `pack create --from-vm` path.
        let mut manifest = PackManifest::new(
            "library/alpine:latest".to_string(),
            "sha256:0".to_string(),
            "linux/arm64".to_string(),
            "darwin/arm64".to_string(),
        );
        let assets = FromVmAssets {
            mode: PackMode::Container,
            image: params.image.clone(),
            image_env: vec![],
            image_user: None,
            layer_bytes: 0,
        };
        seed_manifest_from_vm(&mut manifest, &persisted, &assets);
        assert_eq!(manifest.entrypoint, params.entrypoint);
        assert_eq!(manifest.cmd, params.cmd);
        assert!(manifest.env.contains(&"GREETING=hello".to_string()));
        assert_eq!(manifest.workdir, params.workdir);
        assert_eq!(manifest.user, params.user);
        assert_eq!(manifest.allowed_cidrs, params.allowed_cidrs);
        assert_eq!(manifest.dns_filter_hosts, params.dns_filter_hosts);
        assert_eq!(manifest.egress_rules, params.egress_rules);

        // Hop 4: pack manifest -> what a packed machine launches with, the
        // `pack run` and standalone-binary paths. The manifest fills every
        // setting the command line leaves out, and the command line wins for
        // each one it gives.
        let no_secrets = std::collections::BTreeMap::new();
        let launch = resolve_packed_launch(&manifest, &[], &[], &no_secrets, None, None).unwrap();
        assert_eq!(launch.command, vec!["/bin/sh", "-c", "sleep infinity"]);
        assert!(launch
            .env
            .contains(&("GREETING".to_string(), "hello".to_string())));
        assert_eq!(launch.workdir, params.workdir);
        assert_eq!(launch.user, params.user);
        assert_eq!(
            effective_pack_allow_list(None, &manifest).unwrap(),
            smolvm::pack_export::ValidatedManifestEgress {
                block_private: params.block_private.clone(),
                enforce_sni: params.enforce_sni,
                allowed_cidrs: params.allowed_cidrs.clone(),
                dns_filter_hosts: params.dns_filter_hosts.clone(),
                egress_rules: params.egress_rules.clone(),
            }
        );
        let overridden = resolve_packed_launch(
            &manifest,
            &["id".to_string()],
            &["GREETING=bye".to_string()],
            &no_secrets,
            Some("/tmp".to_string()),
            Some("0".to_string()),
        )
        .unwrap();
        assert_eq!(overridden.command, vec!["id"]);
        assert!(overridden
            .env
            .contains(&("GREETING".to_string(), "bye".to_string())));
        assert_eq!(overridden.workdir.as_deref(), Some("/tmp"));
        assert_eq!(overridden.user.as_deref(), Some("0"));
    }

    /// A Smolfile must be able to express the backend the workload needs, so a
    /// checked-in file fully describes the machine instead of relying on a flag
    /// the next person forgets. Both spellings are the CLI's own, and are
    /// parsed by the CLI's own value parser. See smol-machines/smolvm#1153.
    #[test]
    fn a_smolfile_can_select_either_networking_backend() {
        for (declared, expected) in [
            ("virtio-net", NetworkBackend::VirtioNet),
            ("tsi", NetworkBackend::Tsi),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("Smolfile");
            std::fs::write(
                &path,
                format!("image = \"alpine\"\nnet = true\nnet_backend = \"{declared}\"\n"),
            )
            .unwrap();

            let params = build_from_smolfile(path).unwrap();

            assert_eq!(
                params.network_backend,
                Some(expected),
                "net_backend = \"{declared}\" must select {expected:?}"
            );
        }
    }

    #[test]
    fn deny_cidrs_become_deny_rules_ahead_of_cli_denies_and_imply_net() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\ndeny_cidrs = [\"10.0.0.0/8\", \"169.254.169.254\"]\n",
        )
        .unwrap();

        let mut params = build_from_smolfile(path).unwrap();
        assert!(params.net, "a deny list implies networking");
        params.prepend_deny_cidrs(&["192.168.0.0/16".to_string()]);

        let cidrs: Vec<_> = params
            .egress_rules
            .iter()
            .map(|rule| (rule.cidr.as_deref().unwrap(), rule.action))
            .collect();
        assert_eq!(
            cidrs,
            [
                ("192.168.0.0/16", smolvm_protocol::RuleAction::Deny),
                ("10.0.0.0/8", smolvm_protocol::RuleAction::Deny),
                ("169.254.169.254/32", smolvm_protocol::RuleAction::Deny),
            ]
        );
    }

    #[test]
    fn a_malformed_deny_cidr_is_rejected_at_parse_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\ndeny_cidrs = [\"10.0.0.0/33\"]\n",
        )
        .unwrap();
        let error = match build_from_smolfile(path) {
            Ok(_) => panic!("a malformed deny CIDR must be rejected"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("deny_cidrs"), "{error}");
    }

    #[test]
    fn allow_udp_becomes_udp_allow_rules_after_every_deny_and_implies_net() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\ndeny_cidrs = [\"10.0.0.0/8\"]\nallow_udp = [\"192.0.2.0/24:3478-3480\", \"1.1.1.1\"]\n",
        )
        .unwrap();

        let mut params = build_from_smolfile(path).unwrap();
        assert!(params.net, "a UDP allow implies networking");
        params.prepend_deny_cidrs(&["192.168.0.0/16".to_string()]);
        params
            .append_allow_udp(&[smolvm::smolfile::parse_allow_udp("203.0.113.0/24:443").unwrap()]);

        let rules: Vec<_> = params
            .egress_rules
            .iter()
            .map(|rule| {
                (
                    rule.transport,
                    rule.cidr.as_deref().unwrap(),
                    rule.ports.map(|ports| (ports.start, ports.end)),
                    rule.action,
                )
            })
            .collect();
        use smolvm_protocol::{FlowTransport::Udp, RuleAction::Allow, RuleAction::Deny};
        assert_eq!(
            rules,
            [
                (None, "192.168.0.0/16", None, Deny),
                (None, "10.0.0.0/8", None, Deny),
                (Some(Udp), "192.0.2.0/24", Some((3478, 3480)), Allow),
                (Some(Udp), "1.1.1.1/32", None, Allow),
                (Some(Udp), "203.0.113.0/24", Some((443, 443)), Allow),
            ]
        );
    }

    #[test]
    fn a_malformed_allow_udp_is_rejected_at_parse_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\nallow_udp = [\"10.0.0.0/8:0\"]\n",
        )
        .unwrap();
        let error = match build_from_smolfile(path) {
            Ok(_) => panic!("a malformed UDP allow must be rejected"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("allow_udp"), "{error}");
    }

    /// An unusable value must be rejected where it is written, naming the flag
    /// it mirrors and the values it accepts -- not deep in a launch failure
    /// after the machine is already created.
    #[test]
    fn an_unknown_networking_backend_is_rejected_with_the_accepted_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\nnet = true\nnet_backend = \"virtio\"\n",
        )
        .unwrap();

        // `unwrap_err` would require CreateVmParams: Debug, which it is not.
        let error = match build_from_smolfile(path) {
            Ok(_) => panic!("an unknown networking backend must be rejected"),
            Err(error) => error.to_string(),
        };

        assert!(
            error.contains("virtio"),
            "must quote what was written: {error}"
        );
        assert!(
            error.contains("tsi"),
            "must list the accepted values: {error}"
        );
        assert!(
            error.contains("virtio-net"),
            "must list the accepted values: {error}"
        );
        assert!(
            error.contains("--net-backend"),
            "must name the flag it mirrors: {error}"
        );
    }

    /// CLI over Smolfile, the same precedence every other scalar here follows.
    #[test]
    fn the_net_backend_flag_overrides_the_smolfile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\nnet = true\nnet_backend = \"tsi\"\n",
        )
        .unwrap();

        let params = build_create_params(
            "test-vm".to_string(),
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            Some(NetworkBackend::VirtioNet),
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(path),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .unwrap();

        assert_eq!(params.network_backend, Some(NetworkBackend::VirtioNet));
    }

    /// Absent stays absent: the launcher picks the default backend, and a
    /// Smolfile without the key must not start pinning one.
    #[test]
    fn a_smolfile_without_the_key_leaves_the_backend_unset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "image = \"alpine\"\nnet = true\n").unwrap();

        assert_eq!(build_from_smolfile(path).unwrap().network_backend, None);
    }

    #[test]
    fn smolfile_port_ranges_expand_before_create() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "[dev]\nports = [\"5173-5175:6173-6175\"]\n").unwrap();

        let params = build_from_smolfile(path).unwrap();

        assert_eq!(
            params.port,
            vec![
                PortMapping::new(5173, 6173),
                PortMapping::new(5174, 6174),
                PortMapping::new(5175, 6175),
            ]
        );
    }

    #[test]
    fn auto_graph_smolfile_enables_cuda_and_framework_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "auto_graph = true\nenv = [\"KEEP=yes\", \"TORCHINDUCTOR_CUDAGRAPHS=0\"]\n",
        )
        .unwrap();

        let params = build_create_params(
            "graph-vm".to_string(),
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(path),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .unwrap();

        assert!(params.cuda);
        assert_eq!(
            params.env,
            vec![
                "KEEP=yes".to_string(),
                "SMOLVM_CUDA_AUTO_GRAPH=1".to_string(),
                "TORCHINDUCTOR_CUDAGRAPHS=1".to_string(),
            ]
        );
    }

    #[test]
    fn disk_durability_smolfile_selects_deferred() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "disk_durability = \"deferred\"\n").unwrap();

        let params = build_from_smolfile(path).unwrap();
        assert_eq!(params.disk_durability, DiskDurability::Deferred);
    }

    #[test]
    fn block_io_smolfile_selects_async_engine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "block_io = \"async\"\n").unwrap();

        let params = build_from_smolfile(path).unwrap();
        assert_eq!(params.block_io, BlockIoEngine::Async);
    }

    #[test]
    fn stop_settings_in_a_smolfile_reach_the_machine_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\nstop_signal = \"SIGINT\"\nstop_timeout = 45\n",
        )
        .unwrap();
        let params = build_from_smolfile(path).unwrap();
        let record = crate::cli::vm_common::build_vm_record(&params).unwrap();
        assert_eq!(record.stop_signal.as_deref(), Some("SIGINT"));
        assert_eq!(record.stop_timeout_secs, Some(45));

        for bad in [
            "image = \"alpine\"\nstop_signal = \"SIGNOPE\"\n",
            "image = \"alpine\"\nstop_timeout = 301\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("Smolfile");
            std::fs::write(&path, bad).unwrap();
            assert!(build_from_smolfile(path).is_err(), "{bad}");
        }
    }

    #[test]
    fn stop_on_exit_smolfile_reaches_the_machine_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\nnet = true\nstop_on_exit = true\n",
        )
        .unwrap();
        let params = build_from_smolfile(path).unwrap();
        assert!(params.stop_on_exit);
        let record = crate::cli::vm_common::build_vm_record(&params).unwrap();
        assert!(record.stop_on_exit);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "image = \"alpine\"\nnet = true\n").unwrap();
        assert!(
            !build_from_smolfile(path).unwrap().stop_on_exit,
            "off unless asked for"
        );
    }

    #[test]
    fn fork_smolfile_persists_launch_and_cuda_capacity_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "cuda = true\n[fork]\nenabled = true\npool_size = 8\ncuda_vram_limit_mib = 6144\n",
        )
        .unwrap();

        let params = build_from_smolfile(path).unwrap();
        assert!(params.forkable);
        assert_eq!(params.cuda_fork_pool_size, Some(8));
        assert_eq!(params.cuda_vram_limit_mib, Some(6144));

        let record = crate::cli::vm_common::build_vm_record(&params).unwrap();
        assert!(record.forkable_on_start());
        assert_eq!(record.cuda_fork_pool_size, Some(8));
        assert_eq!(record.cuda_vram_limit_mib, Some(6144));
    }

    #[test]
    fn auto_ports_smolfile_reaches_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("auto_ports = true\n", Some(vec![])),
            (
                "auto_ports_exclude = [6379, 5432, 6379]\n",
                Some(vec![5432, 6379]),
            ),
            ("auto_ports = false\nauto_ports_exclude = [5432]\n", None),
            ("net = true\n", None),
        ];
        for (contents, expected) in cases {
            let path = dir.path().join("Smolfile");
            std::fs::write(&path, contents).unwrap();
            let params = build_from_smolfile(path).unwrap();
            let record = crate::cli::vm_common::build_vm_record(&params).unwrap();
            assert_eq!(
                record.auto_ports.map(|auto| auto.exclude),
                expected,
                "{contents:?}"
            );
        }
    }

    #[test]
    fn fork_pool_requires_cuda() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "[fork]\npool_size = 8\n").unwrap();

        let error = build_from_smolfile(path).err().unwrap().to_string();
        assert!(error.contains("requires cuda = true"), "{error}");
    }

    #[test]
    fn cuda_vram_limit_requires_pool_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "cuda = true\n[fork]\ncuda_vram_limit_mib = 6144\n").unwrap();

        let error = build_from_smolfile(path).err().unwrap().to_string();
        assert!(error.contains("requires pool_size"), "{error}");
    }
}

#[cfg(test)]
mod resource_cap_precedence_tests {
    use super::*;
    use smolvm::data::resources::{
        default_microvm_memory_mib, DEFAULT_MICROVM_CPU_COUNT, DEFAULT_MICROVM_MEMORY_MIB,
    };

    fn smolfile(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, contents).expect("write");
        (dir, path)
    }

    /// `build_create_params` with only the resource caps and trailing args
    /// varied; everything else is off.
    fn create(
        cli_cpus: Option<u8>,
        cli_mem: Option<u32>,
        cli_cmd: Vec<String>,
        smolfile_path: Option<PathBuf>,
    ) -> CreateVmParams {
        build_create_params(
            "m".to_string(),
            None,
            None,
            cli_cmd,
            cli_cpus,
            cli_mem,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            smolfile_path,
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .expect("params")
    }

    /// The bug: `--cpus 4` against a Smolfile saying 8 yielded 8, because 4 is
    /// the default and the resolver could not tell "typed the default" from
    /// "typed nothing". An explicit flag must win regardless of its value.
    #[test]
    fn an_explicit_default_valued_flag_still_overrides_the_smolfile() {
        let (_d, path) = smolfile("image = \"alpine\"\ncpus = 8\nmemory = 16384\n");

        let p = create(
            Some(DEFAULT_MICROVM_CPU_COUNT),
            Some(DEFAULT_MICROVM_MEMORY_MIB),
            vec![],
            Some(path),
        );

        assert_eq!(
            p.cpus, DEFAULT_MICROVM_CPU_COUNT,
            "--cpus was silently dropped"
        );
        assert_eq!(
            p.mem, DEFAULT_MICROVM_MEMORY_MIB,
            "--mem was silently dropped"
        );
    }

    /// With no flag, the Smolfile's cap applies.
    #[test]
    fn the_smolfile_cap_applies_when_no_flag_is_given() {
        let (_d, path) = smolfile("image = \"alpine\"\ncpus = 8\nmemory = 16384\n");

        let p = create(None, None, vec![], Some(path));

        assert_eq!((p.cpus, p.mem), (8, 16384));
    }

    /// With neither, the default applies exactly once.
    #[test]
    fn the_default_applies_only_when_nothing_else_spoke() {
        let (_d, path) = smolfile("image = \"alpine\"\n");

        let with_smolfile = create(None, None, vec![], Some(path));
        let without = create(None, None, vec![], None);

        for p in [with_smolfile, without] {
            assert_eq!(
                (p.cpus, p.mem),
                (DEFAULT_MICROVM_CPU_COUNT, default_microvm_memory_mib())
            );
        }
    }

    /// The pack route has one more layer, `[artifact]`, and the same bug.
    #[test]
    fn an_explicit_default_valued_flag_overrides_the_artifact_and_smolfile() {
        let (_d, path) = smolfile(
            "image = \"alpine\"\ncpus = 8\nmemory = 16384\n[artifact]\ncpus = 16\nmemory = 32768\n",
        );

        let cfg = resolve_pack_config(
            None,
            None,
            Some(DEFAULT_MICROVM_CPU_COUNT),
            Some(crate::cli::pack::PACK_DEFAULT_MEMORY_MIB),
            None,
            false,
            Some(path.clone()),
        )
        .expect("resolves");
        assert_eq!(cfg.cpus, DEFAULT_MICROVM_CPU_COUNT);
        assert_eq!(cfg.mem, crate::cli::pack::PACK_DEFAULT_MEMORY_MIB);

        // And without a flag, [artifact] outranks the top level.
        let cfg =
            resolve_pack_config(None, None, None, None, None, false, Some(path)).expect("resolves");
        assert_eq!((cfg.cpus, cfg.mem), (16, 32768));
    }

    #[test]
    fn packing_a_vm_inherits_resources_unless_the_smolfile_or_cli_overrides_them() {
        let resolve = |cpus, mem, smolfile| {
            resolve_pack_config_with_defaults(
                PackConfigInputs {
                    cli_cpus: cpus,
                    cli_mem: mem,
                    smolfile_path: smolfile,
                    ..Default::default()
                },
                (1, 1024),
            )
            .expect("pack configuration")
        };

        let inherited = resolve(None, None, None);
        assert_eq!((inherited.cpus, inherited.mem), (1, 1024));

        let (_dir, path) = smolfile("cpus = 2\nmemory = 2048\n[artifact]\ncpus = 3\n");
        let from_smolfile = resolve(None, None, Some(path.clone()));
        assert_eq!((from_smolfile.cpus, from_smolfile.mem), (3, 2048));

        // An explicit CLI flag overrides even an [artifact] setting; the
        // untouched memory value still comes from the Smolfile.
        let from_cli = resolve(Some(4), None, Some(path));
        assert_eq!((from_cli.cpus, from_cli.mem), (4, 2048));
    }

    /// A trailing `""` is not a command, any more than `--entrypoint ""` is an
    /// entrypoint; the Smolfile's cmd must survive it.
    #[test]
    fn an_empty_trailing_arg_does_not_replace_the_smolfile_cmd() {
        let (_d, path) = smolfile("image = \"alpine\"\ncmd = [\"sleep\", \"infinity\"]\n");

        let p = create(None, None, vec![String::new()], Some(path));

        assert_eq!(p.cmd, vec!["sleep", "infinity"]);
    }

    /// `[dev]` lists override the top level only when set.
    #[test]
    fn an_empty_dev_list_falls_back_to_the_top_level() {
        assert_eq!(dev_or_top(Vec::<u8>::new(), vec![1, 2]), vec![1, 2]);
        assert_eq!(dev_or_top(vec![3], vec![1, 2]), vec![3]);
    }
}

#[cfg(test)]
mod smolfile_local_image_tests {
    use super::*;
    use smolvm::data::image_source::{classify, ImageSource};

    /// A Smolfile `image = "./x.tar"` reached `create` verbatim and was stored
    /// as a registry reference, so `start` asked the registry for
    /// `./x.tar:latest`. The merged image a Smolfile produces must classify
    /// as the local archive it is, exactly as the same value on `--image` does.
    #[test]
    fn a_smolfile_archive_image_is_a_local_source_like_the_flag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("debian-trixie.tar");
        std::fs::write(&archive, b"not really a tar").expect("write");
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, format!("image = \"{}\"\n", archive.display())).expect("write");

        let params = build_create_params(
            "m".to_string(),
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(path),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .expect("params");

        let image = params.image.expect("smolfile image is carried");
        assert!(
            matches!(classify(&image), ImageSource::Archive(_)),
            "smolfile image {image} must classify as a local archive"
        );

        // And the flag, given the same value, agrees — one rule, two routes.
        let flagged = build_create_params(
            "m".to_string(),
            Some(archive.display().to_string()),
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            None,
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .expect("params");
        assert_eq!(flagged.image, Some(image));
    }
}

#[cfg(test)]
mod cli_entrypoint_tests {
    use super::{build_create_spec, resolve_pack_config};

    /// `--entrypoint ""` used to become an entrypoint of one empty string,
    /// which the runtime then tried to execute. It must resolve to no
    /// override at all.
    #[test]
    fn an_empty_cli_entrypoint_is_not_an_entrypoint() {
        let cfg = resolve_pack_config(
            Some("alpine".to_string()),
            Some(String::new()),
            None,
            None,
            None,
            false,
            None,
        )
        .expect("resolves");

        assert!(cfg.entrypoint.is_empty(), "got {:?}", cfg.entrypoint);
    }

    /// Same through the Smolfile route, where the CLI value competes with an
    /// [artifact] entrypoint: an empty flag must not shadow it.
    #[test]
    fn an_empty_cli_entrypoint_does_not_shadow_a_smolfile_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\nentrypoint = [\"/from/smolfile\"]\n",
        )
        .expect("write");

        let cfg = resolve_pack_config(
            None,
            Some(String::new()),
            None,
            None,
            None,
            false,
            Some(path),
        )
        .expect("resolves");

        assert_eq!(cfg.entrypoint, vec!["/from/smolfile"]);
    }

    /// A Smolfile `user` reaches an image pack's config; without one the
    /// field stays empty so the image's USER applies at pack time.
    #[test]
    fn a_smolfile_user_reaches_the_pack_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "image = \"alpine\"\nuser = \"501:20\"\n").expect("write");
        let cfg =
            resolve_pack_config(None, None, None, None, None, false, Some(path)).expect("resolves");
        assert_eq!(cfg.user.as_deref(), Some("501:20"));

        let cfg = resolve_pack_config(
            Some("alpine".to_string()),
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .expect("resolves");
        assert!(cfg.user.is_none());
    }

    #[test]
    fn a_real_cli_entrypoint_is_kept() {
        let cfg = resolve_pack_config(
            Some("alpine".to_string()),
            Some("/app/run".to_string()),
            None,
            None,
            None,
            false,
            None,
        )
        .expect("resolves");

        assert_eq!(cfg.entrypoint, vec!["/app/run"]);
    }

    #[test]
    fn smolfile_deny_cidrs_and_allow_udp_reach_pack_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\ndeny_cidrs = [\"10.0.0.0/8\"]\nallow_udp = [\"1.1.1.1/32:53\"]\n",
        )
        .expect("write");

        let cfg =
            resolve_pack_config(None, None, None, None, None, false, Some(path)).expect("resolves");
        assert_eq!(cfg.net, Some(true));
        assert_eq!(cfg.egress_rules.len(), 2);
        assert_eq!(cfg.egress_rules[0].cidr.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(
            cfg.egress_rules[0].action,
            smolvm_protocol::RuleAction::Deny
        );
        assert_eq!(cfg.egress_rules[1].cidr.as_deref(), Some("1.1.1.1/32"));
        assert_eq!(
            cfg.egress_rules[1].action,
            smolvm_protocol::RuleAction::Allow
        );
    }
    #[test]
    fn cli_network_name_enables_networking_when_a_smolfile_is_loaded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, "image = \"alpine\"\n").expect("write");

        let params = super::build_create_params(
            "m".to_string(),
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            Some("fabric".to_string()),
            vec![],
            vec![],
            None,
            None,
            Some(path),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .expect("params");

        assert!(params.net);
        assert_eq!(params.network_name.as_deref(), Some("fabric"));
    }

    #[test]
    fn smolfile_deny_all_hosts_sets_empty_dns_filter_and_rejects_allow_lists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            "image = \"alpine\"\n[network]\ndeny_all_hosts = true\nallow_cidrs = [\"198.51.100.0/24\"]\n",
        )
        .expect("write");

        let created = build_create_spec(
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(path.clone()),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .expect("build_create_spec");
        assert!(created.spec.net);
        assert_eq!(created.spec.allowed_hosts, Some(vec![]));
        assert_eq!(
            created.spec.allowed_cidrs,
            Some(vec!["198.51.100.0/24".to_string()])
        );

        let pack =
            resolve_pack_config(None, None, None, None, None, false, Some(path.clone())).unwrap();
        assert_eq!(pack.net, Some(true));
        assert_eq!(pack.dns_filter_hosts, Some(vec![]));

        let bad = dir.path().join("BadSmolfile");
        std::fs::write(
            &bad,
            "image = \"alpine\"\n[network]\ndeny_all_hosts = true\nallow_host_patterns = [\"api.example.com\"]\n",
        )
        .expect("write");
        assert!(
            resolve_pack_config(None, None, None, None, None, false, Some(bad.clone())).is_err()
        );
        assert!(build_create_spec(
            None,
            None,
            vec![],
            None,
            None,
            vec![],
            vec![],
            false,
            None,
            None,
            None,
            vec![],
            vec![],
            None,
            None,
            Some(bad),
            None,
            None,
            None,
            vec![],
            Default::default(),
        )
        .is_err());
    }
}
