//! The merge rules, and the parity matrix: every option on every creation
//! path, applied or refused by name, never dropped.

use super::*;
use crate::config::VmRecord;
use crate::embedded::MachineSpec;
use smolvm_pack::format::{CheckpointNetwork, CheckpointPort, CheckpointWorkload};

const IMAGE: &str = "example/image:1";
const PACKED_IMAGE: &str = "example/packed:1";

/// A pack whose defaults differ from every value the cases ask for.
fn pack_manifest() -> PackManifest {
    let mut manifest = PackManifest::new(
        PACKED_IMAGE.into(),
        "sha256:00".into(),
        "linux/amd64".into(),
        String::new(),
    );
    manifest.cpus = 2;
    manifest.mem = 2048;
    manifest.env = vec!["PACKED=1".into(), "SHARED=pack".into()];
    manifest.workdir = Some("/packed".into());
    manifest.entrypoint = vec!["/pack-entry".into()];
    manifest.cmd = vec!["pack-cmd".into()];
    manifest
}

/// A live checkpoint of an image machine with a network and one published
/// port, captured on virtio-net.
fn checkpoint_manifest() -> PackManifest {
    let mut manifest = pack_manifest();
    let mut checkpoint = crate::portable_checkpoint::test_checkpoint_manifest();
    checkpoint.network = Some(CheckpointNetwork {
        enabled: true,
        backend: Some("virtio-net".into()),
        ports: vec![CheckpointPort {
            host: 8080,
            guest: 80,
        }],
        ..Default::default()
    });
    checkpoint.workload = Some(CheckpointWorkload {
        image: PACKED_IMAGE.into(),
        user: None,
        overlay_owner: "captured".into(),
        restart_policy: "never".into(),
        restart_max_retries: 0,
        restart_max_backoff_secs: 0,
    });
    manifest.checkpoint = Some(checkpoint);
    manifest
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Src {
    Image,
    Pack,
    Checkpoint,
}

const SOURCES: [Src; 3] = [Src::Image, Src::Pack, Src::Checkpoint];

fn resolve_from(src: Src, spec: CreateSpec, caller: Caller) -> Result<VmRecord> {
    let pack = pack_manifest();
    let checkpoint = checkpoint_manifest();
    let source = match src {
        Src::Image => SpecSource::Image(IMAGE),
        Src::Pack => SpecSource::from_manifest(&pack),
        Src::Checkpoint => SpecSource::from_manifest(&checkpoint),
    };
    resolve(source, spec, caller)?.to_record("m")
}

fn fresh(spec: CreateSpec, src: Src) -> VmRecord {
    resolve_from(src, spec, Caller::Cli).unwrap()
}

fn refusal(spec: CreateSpec, src: Src) -> String {
    resolve_from(src, spec, Caller::Cli)
        .expect_err("should be refused")
        .to_string()
}

// ---------------------------------------------------------------------------
// Merge rules
// ---------------------------------------------------------------------------

#[test]
fn a_pack_supplies_defaults_and_explicit_options_override_them() {
    let defaults = fresh(CreateSpec::default(), Src::Pack);
    assert_eq!((defaults.cpus, defaults.mem), (2, 2048));
    assert_eq!(defaults.image.as_deref(), Some(PACKED_IMAGE));
    assert_eq!(defaults.entrypoint, ["/pack-entry"]);
    assert_eq!(defaults.cmd, ["pack-cmd"]);
    assert_eq!(defaults.workdir.as_deref(), Some("/packed"));

    let explicit = fresh(
        CreateSpec {
            cpus: Some(4),
            mem: Some(1024),
            cmd: Some(vec!["mine".into()]),
            workdir: Some("/mine".into()),
            env: vec![("SHARED".into(), "mine".into())],
            ..Default::default()
        },
        Src::Pack,
    );
    assert_eq!((explicit.cpus, explicit.mem), (4, 1024));
    // An explicit command replaces the packed entrypoint and command together.
    assert!(explicit.entrypoint.is_empty());
    assert_eq!(explicit.cmd, ["mine"]);
    assert_eq!(explicit.workdir.as_deref(), Some("/mine"));
    // Environment merges by name, the explicit value winning.
    assert_eq!(
        explicit.env,
        [
            ("PACKED".to_string(), "1".to_string()),
            ("SHARED".to_string(), "mine".to_string())
        ]
    );
}

#[test]
fn a_pack_turns_on_the_devices_and_network_it_was_made_with() {
    let mut manifest = pack_manifest();
    manifest.network = true;
    manifest.gpu = true;
    manifest.cuda = true;
    manifest.user = Some("1000:1000".into());
    let record = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec::default(),
        Caller::Api,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(record.network);
    assert_eq!(record.gpu, Some(true));
    // The pack only asks for CUDA; the caller grants the host bridge.
    assert!(!record.cuda);
    assert_eq!(record.user.as_deref(), Some("1000:1000"));
    let granted = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec {
            cuda: true,
            ..Default::default()
        },
        Caller::Api,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(granted.cuda);
}

#[test]
fn a_pack_preserves_its_egress_policy_and_lets_the_caller_override_it() {
    let mut manifest = pack_manifest();
    manifest.allowed_cidrs = Some(vec!["198.51.100.1/32".into()]);
    manifest.dns_filter_hosts = Some(vec!["pypi.org".into(), "*.files.pythonhosted.org".into()]);
    manifest.egress_rules = vec![smolvm_protocol::EgressRule {
        transport: None,
        cidr: Some("10.0.0.0/8".into()),
        ports: None,
        action: smolvm_protocol::RuleAction::Deny,
    }];

    let inherited = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec::default(),
        Caller::Api,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(inherited.network);
    assert_eq!(inherited.allowed_cidrs, manifest.allowed_cidrs);
    assert_eq!(inherited.dns_filter_hosts, manifest.dns_filter_hosts);
    assert_eq!(inherited.egress_rules, manifest.egress_rules);

    // An explicit host pattern replaces the pack's allow list as a unit so old
    // baked host IPs do not remain open.
    let host_only = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec {
            allowed_hosts: Some(vec!["=only.test".into()]),
            ..Default::default()
        },
        Caller::Cli,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(host_only.network);
    assert_eq!(host_only.allowed_cidrs, None);
    assert_eq!(host_only.dns_filter_hosts, Some(vec!["=only.test".into()]));
    assert_eq!(host_only.egress_rules, manifest.egress_rules);

    // CLI deny rules prepend ahead of the pack's rules and UDP allows append.
    let cli_layered = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec {
            egress_rules: vec![
                smolvm_protocol::EgressRule {
                    transport: None,
                    cidr: Some("192.168.0.0/16".into()),
                    ports: None,
                    action: smolvm_protocol::RuleAction::Deny,
                },
                smolvm_protocol::EgressRule {
                    transport: Some(smolvm_protocol::FlowTransport::Udp),
                    cidr: Some("1.1.1.1/32".into()),
                    ports: None,
                    action: smolvm_protocol::RuleAction::Allow,
                },
            ],
            ..Default::default()
        },
        Caller::Cli,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    let rule_cidrs: Vec<_> = cli_layered
        .egress_rules
        .iter()
        .map(|r| r.cidr.as_deref().unwrap())
        .collect();
    assert_eq!(rule_cidrs, ["192.168.0.0/16", "10.0.0.0/8", "1.1.1.1/32"]);
}

#[test]
fn a_vm_mode_pack_is_not_an_image_machine() {
    let mut manifest = pack_manifest();
    manifest.mode = PackMode::Vm;
    let record = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec::default(),
        Caller::Cli,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert_eq!(record.image, None);
}

#[test]
fn a_packed_secret_reference_must_be_bound_by_the_caller() {
    let mut manifest = pack_manifest();
    manifest
        .secret_refs
        .insert("TOKEN".into(), crate::secrets::env_ref("TOKEN"));
    let unbound = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec::default(),
        Caller::Cli,
    )
    .unwrap_err()
    .to_string();
    assert!(unbound.contains("secret 'TOKEN'"), "{unbound}");

    let mut spec = CreateSpec::default();
    spec.secret_refs
        .insert("TOKEN".into(), crate::secrets::env_ref("HOST_TOKEN"));
    let bound = resolve(SpecSource::Pack(&manifest), spec, Caller::Cli)
        .unwrap()
        .to_record("m")
        .unwrap();
    assert_eq!(
        bound.secret_refs["TOKEN"].from_env.as_deref(),
        Some("HOST_TOKEN")
    );
}

#[test]
fn an_api_caller_may_not_name_host_secrets() {
    let mut spec = CreateSpec::default();
    spec.secret_refs
        .insert("TOKEN".into(), crate::secrets::env_ref("HOST_TOKEN"));
    assert!(resolve(SpecSource::Image(IMAGE), spec, Caller::Api).is_err());
}

#[test]
fn options_that_need_a_network_turn_it_on() {
    for spec in [
        CreateSpec {
            block_private: Some(Vec::new()),
            ..Default::default()
        },
        CreateSpec {
            allowed_cidrs: Some(vec!["10.0.0.0/8".into()]),
            ..Default::default()
        },
        CreateSpec {
            guest_subnet: Some("10.200.0.0/30".into()),
            ..Default::default()
        },
    ] {
        assert!(fresh(spec, Src::Image).network);
    }
    assert!(!fresh(CreateSpec::default(), Src::Image).network);
}

#[test]
fn an_image_platform_is_os_arch_with_an_optional_variant() {
    for platform in ["linux/amd64", "linux/arm64", "linux/arm/v7"] {
        let spec = CreateSpec {
            oci_platform: Some(platform.into()),
            ..Default::default()
        };
        let record = fresh(spec, Src::Image);
        assert_eq!(record.oci_platform.as_deref(), Some(platform));
        assert_eq!(record.image_platform(), Some(platform));
    }
    for platform in ["", "amd64", "linux/", "/amd64", "linux amd64", "a/b/c/d"] {
        let spec = CreateSpec {
            oci_platform: Some(platform.into()),
            ..Default::default()
        };
        assert!(
            refusal(spec, Src::Image).contains("os/arch"),
            "{platform:?}"
        );
    }
}

#[test]
fn a_rosetta_machine_pulls_amd64_on_every_start() {
    let rosetta = CreateSpec {
        rosetta: true,
        ..Default::default()
    };
    let record = fresh(rosetta.clone(), Src::Image);
    assert_eq!(record.oci_platform, None);
    assert_eq!(record.image_platform(), Some("linux/amd64"));

    let asked = CreateSpec {
        oci_platform: Some("linux/arm64".into()),
        ..rosetta
    };
    assert_eq!(
        fresh(asked, Src::Image).image_platform(),
        Some("linux/arm64")
    );
    assert_eq!(
        fresh(CreateSpec::default(), Src::Image).image_platform(),
        None
    );
}

#[test]
fn keeping_an_identity_needs_a_checkpoint() {
    let spec = CreateSpec {
        keep_identity: true,
        ..Default::default()
    };
    assert!(refusal(spec.clone(), Src::Image).contains("checkpoint"));
    assert!(refusal(spec.clone(), Src::Pack).contains("checkpoint"));
    assert!(fresh(spec, Src::Checkpoint).keep_identity);
}

/// A paused machine resumed elsewhere keeps the filesystems and buckets its
/// guest has mounted, so its next start mounts them too. The checkpoint names
/// them and never what opens them.
#[test]
fn a_checkpoint_with_remote_volumes_is_restored_with_exactly_those() {
    use crate::remote_volume::{describe, filesystem, from_parts, FilesystemAccess};
    let access = |pass: &str| FilesystemAccess {
        endpoint: "https://api.test".into(),
        pass: pass.into(),
        store: None,
    };
    let work = filesystem("work", "/work", false, access("smfs_first")).unwrap();
    let bucket = from_parts("s3://bucket/p", "/s3", true).unwrap();
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.device_profile = crate::portable_checkpoint::DEVICE_PROFILE_REMOTE_VOLUMES.into();
    checkpoint.remote_volumes = describe(&[work.clone(), bucket.clone()]);
    assert!(!serde_json::to_string(checkpoint)
        .unwrap()
        .contains("smfs_first"));
    crate::portable_checkpoint::validate_compatibility(checkpoint).unwrap();
    let restore = |remote_volumes| {
        let spec = CreateSpec {
            remote_volumes,
            ..Default::default()
        };
        resolve(SpecSource::from_manifest(&manifest), spec, Caller::Api)
            .and_then(|resolved| resolved.to_record("moved"))
            .map(|record| record.remote_volumes)
            .map_err(|error| error.to_string())
    };

    let given = filesystem("work", "/work", false, access("given")).unwrap();
    assert_eq!(restore(vec![given.clone()]).unwrap(), [given, bucket]);
    // Without its pass, at another place, or with another right.
    assert!(restore(vec![]).unwrap_err().contains("'work'"));
    for other in [
        filesystem("work", "/elsewhere", false, access("given")).unwrap(),
        filesystem("work", "/work", true, access("given")).unwrap(),
        filesystem("other", "/work", false, access("given")).unwrap(),
    ] {
        assert!(restore(vec![other])
            .unwrap_err()
            .contains("not one of them"));
    }

    // A reader that does not know the mounts must not take the checkpoint.
    let mut plain = manifest.checkpoint.clone().unwrap();
    plain.device_profile = crate::portable_checkpoint::DEVICE_PROFILE.into();
    assert!(crate::portable_checkpoint::validate_compatibility(&plain).is_err());
}

#[test]
fn checkpoint_mount_ownership_is_inherited_when_relocating_a_directory() {
    let directory = tempfile::tempdir().unwrap();
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.device_profile = crate::portable_checkpoint::DEVICE_PROFILE_MOUNT_OWNERSHIP.into();
    checkpoint.host_mounts = vec![smolvm_pack::format::CheckpointHostMount {
        host_path: directory
            .path()
            .join("missing-source")
            .display()
            .to_string(),
        guest_path: "/data".into(),
        read_only: false,
        recorded_ownership: true,
        owner: Some((42001, 42002)),
    }];
    let mount = HostMount::parse(&[format!("{}:/data", directory.path().display())])
        .unwrap()
        .remove(0);
    for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
        let resolved = resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                mounts: vec![mount.clone()],
                ..Default::default()
            },
            caller,
        )
        .unwrap()
        .to_record("relocated-owned")
        .unwrap();
        assert!(resolved.recorded_ownership);
        assert_eq!(resolved.mount_owners, [(0, 42001, 42002)]);
        assert_eq!(resolved.mounts, [mount.to_storage_tuple()]);
    }
    for owner in [Some((42001, 42002)), Some((1, 2))] {
        let mut asked = mount.clone();
        asked.owner = owner;
        let resolved = resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                mounts: vec![asked],
                ..Default::default()
            },
            Caller::Embedded,
        );
        assert_eq!(resolved.is_ok(), owner == Some((42001, 42002)));
    }
}

#[test]
fn checkpoint_mount_relocation_keeps_device_order_for_every_caller() {
    let original = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.host_mounts = ["/data", "/config"]
        .into_iter()
        .enumerate()
        .map(|(i, target)| smolvm_pack::format::CheckpointHostMount {
            host_path: original.path().join(i.to_string()).display().to_string(),
            guest_path: target.into(),
            read_only: i == 1,
            ..Default::default()
        })
        .collect();
    // The source machine's paths no longer exist on the destination host.
    drop(original);
    let mounts = HostMount::parse(&[
        format!("{}:/config:ro", destination.path().display()),
        format!("{}:/data:rw", destination.path().display()),
    ])
    .unwrap();
    let expected = vec![mounts[1].to_storage_tuple(), mounts[0].to_storage_tuple()];
    let before = serde_json::to_value(&manifest).unwrap();
    for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
        let record = resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                mounts: mounts.clone(),
                ..Default::default()
            },
            caller,
        )
        .unwrap()
        .to_record("relocated")
        .unwrap();
        assert_eq!(record.mounts, expected);
    }
    assert_eq!(serde_json::to_value(&manifest).unwrap(), before);
}

#[test]
fn checkpoint_mounts_attach_only_where_the_user_names_them() {
    let original = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let mut manifest = checkpoint_manifest();
    manifest.checkpoint.as_mut().unwrap().host_mounts = ["/data", "/config"]
        .into_iter()
        .map(|target| smolvm_pack::format::CheckpointHostMount {
            host_path: original.path().display().to_string(),
            guest_path: target.into(),
            read_only: false,
            ..Default::default()
        })
        .collect();
    let original_path = original.path().display().to_string();
    let mounts = HostMount::parse(&[
        format!("{}:/data", destination.path().display()),
        format!("{original_path}:/config"),
    ])
    .unwrap();
    let restore = |mounts| {
        resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                mounts,
                ..Default::default()
            },
            Caller::Embedded,
        )
    };
    // The checkpoint alone attaches nothing, and names what to pass.
    let unnamed = restore(Vec::new()).unwrap_err().to_string();
    assert!(
        unnamed.contains(&format!("-v {original_path}:/data")),
        "{unnamed}"
    );
    let partly = restore(mounts[..1].to_vec()).unwrap_err().to_string();
    assert!(partly.contains("/config"), "{partly}");
    let record = restore(mounts.clone())
        .unwrap()
        .to_record("relocated")
        .unwrap();
    assert_eq!(record.mounts[0], mounts[0].to_storage_tuple());
    assert_eq!(record.mounts[1], mounts[1].to_storage_tuple());
    // A file or missing directory cannot substitute for the captured share.
    let mut invalid = mounts.clone();
    invalid[0].source = destination.path().join("file");
    std::fs::write(&invalid[0].source, b"not a directory").unwrap();
    assert!(restore(invalid)
        .unwrap_err()
        .to_string()
        .contains("does not exist"));
    drop(destination);
    assert!(restore(mounts.clone())
        .unwrap_err()
        .to_string()
        .contains("/data"));
    drop(original);
    assert!(restore(Vec::new())
        .unwrap_err()
        .to_string()
        .contains("/data"));
}

#[test]
fn checkpoint_mount_relocation_refuses_topology_and_permission_changes() {
    let directory = tempfile::tempdir().unwrap();
    let mut manifest = checkpoint_manifest();
    manifest.checkpoint.as_mut().unwrap().host_mounts =
        vec![smolvm_pack::format::CheckpointHostMount {
            host_path: directory.path().display().to_string(),
            guest_path: "/data".into(),
            read_only: true,
            ..Default::default()
        }];
    let mount = HostMount::parse(&[format!("{}:/data:ro", directory.path().display())])
        .unwrap()
        .remove(0);
    for change in 0..6 {
        let mut changed = mount.clone();
        match change {
            0 => changed.target = "/new-device".into(),
            1 => changed.read_only = false,
            2 => changed.staged = true,
            3 => changed.owner = Some((1000, 1000)),
            4 => changed.recorded_ownership = true,
            _ => {}
        }
        let mut mounts = vec![changed];
        if change == 5 {
            mounts.push(mount.clone());
        }
        assert!(
            resolve(
                SpecSource::from_manifest(&manifest),
                CreateSpec {
                    mounts,
                    ..Default::default()
                },
                Caller::Embedded,
            )
            .is_err(),
            "accepted change {change}"
        );
    }
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint
        .host_mounts
        .push(checkpoint.host_mounts[0].clone());
    assert!(resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Embedded,
    )
    .unwrap_err()
    .to_string()
    .contains("duplicate captured mount target"));
}

#[test]
fn waypipe_needs_an_image() {
    let spec = CreateSpec {
        waypipe: Some(WaypipeMode::Host),
        ..Default::default()
    };
    let mut vm_pack = pack_manifest();
    vm_pack.mode = PackMode::Vm;
    for source in [SpecSource::Bare, SpecSource::Pack(&vm_pack)] {
        let error = resolve(source, spec.clone(), Caller::Cli)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("waypipe forwarding needs an image"),
            "{error}"
        );
    }
    assert_eq!(fresh(spec, Src::Image).waypipe, Some(WaypipeMode::Host));
}

#[test]
fn a_checkpoint_restores_what_it_captured() {
    let record = fresh(CreateSpec::default(), Src::Checkpoint);
    assert_eq!((record.cpus, record.mem), (1, 512));
    assert!(record.network);
    assert_eq!(record.network_backend, Some(NetworkBackend::VirtioNet));
    assert_eq!(record.ports, [(8080, 80)]);
    assert_eq!(record.image.as_deref(), Some(PACKED_IMAGE));
    assert_eq!(record.fork_overlay_owner.as_deref(), Some("captured"));
    assert!(
        record.init_completed,
        "the captured guest already ran its init"
    );
    assert!(record.forkable);
    assert_eq!(record.host_uid_owner.as_deref(), Some("m"));
}

#[test]
fn a_checkpoint_keeps_block_private_udp_ports_and_its_settings() {
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    let network = checkpoint.network.as_mut().unwrap();
    network.block_private = Some(vec!["100.64.0.0/10".into()]);
    network.udp_ports = vec![CheckpointPort {
        host: 5353,
        guest: 53,
    }];
    checkpoint.nested_virt = true;
    checkpoint.settings.stop_signal = Some("SIGINT".into());
    checkpoint.settings.health_cmd = Some(vec!["true".into()]);
    let record = resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec {
            nested_virt: true,
            ..Default::default()
        },
        Caller::Embedded,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert_eq!(record.block_private, Some(vec!["100.64.0.0/10".into()]));
    assert_eq!(record.udp_ports, [(5353, 53)]);
    assert_eq!(record.nested_virt, Some(true));
    assert_eq!(record.stop_signal.as_deref(), Some("SIGINT"));
    assert_eq!(record.health_cmd, Some(vec!["true".to_string()]));
}

// Nested virtualization exposes the host's virtualization extensions to the
// guest, and a checkpoint is its author's: one captured with it restores only
// when the restore asks for it too. The API's consent is its operator's, which
// the handler checks on the resolved value.
#[test]
fn a_checkpoint_cannot_turn_on_nested_virtualization_by_itself() {
    let mut manifest = checkpoint_manifest();
    manifest.checkpoint.as_mut().unwrap().nested_virt = true;
    let restore = |nested_virt, caller| {
        resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                nested_virt,
                ..Default::default()
            },
            caller,
        )
        .and_then(|resolved| resolved.to_record("m"))
    };
    for caller in [Caller::Cli, Caller::Embedded] {
        let error = restore(false, caller).unwrap_err().to_string();
        assert!(error.contains("--nested"), "{caller:?}: {error}");
        let record = restore(true, caller).unwrap();
        assert_eq!(record.nested_virt, Some(true), "{caller:?}");
    }
    let record = restore(false, Caller::Api).unwrap();
    assert_eq!(record.nested_virt, Some(true));
}

// An artifact's `local-dir:` image names a directory on its author's host. A
// pack that ships no layers, or a checkpoint, would share that directory with
// the guest here, so either is refused; a pack that ships its layers is not.
#[test]
fn an_artifact_cannot_name_a_host_directory_as_its_image() {
    let mut layerless = pack_manifest();
    layerless.image = "local-dir:/".into();
    let mut checkpoint = checkpoint_manifest();
    checkpoint
        .checkpoint
        .as_mut()
        .unwrap()
        .workload
        .as_mut()
        .unwrap()
        .image = "local-dir:/etc".into();
    for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
        for manifest in [&layerless, &checkpoint] {
            let refused = resolve(
                SpecSource::from_manifest(manifest),
                CreateSpec::default(),
                caller,
            );
            assert!(refused.is_err(), "{caller:?}");
        }
    }
    let mut layered = layerless.clone();
    layered.assets.layers.push(smolvm_pack::format::LayerEntry {
        digest: "sha256:00".into(),
        path: "layers/00.tar".into(),
        size: 1,
    });
    assert!(resolve(
        SpecSource::from_manifest(&layered),
        CreateSpec::default(),
        Caller::Cli
    )
    .is_ok());
}

// A checkpoint's own allow entries are its author's: one that reaches the
// host (loopback, link-local metadata, or every address) is refused, unless the
// restore brings an egress policy of its own.
#[test]
fn network_membership_requires_an_explicit_choice() {
    let mut manifest = checkpoint_manifest();
    manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .network_name = Some("private".into());
    assert!(resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Api
    )
    .is_err());
}

#[test]
fn network_contract_checkpoint_resolver_requires_consent() {
    let mut manifest = checkpoint_manifest();
    let resolver = std::net::Ipv4Addr::new(192, 0, 2, 53);
    manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .dns = Some(resolver.to_string());
    for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
        assert!(resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec::default(),
            caller
        )
        .is_err());
        let mismatch = CreateSpec {
            dns: Some([192, 0, 2, 54].into()),
            ..Default::default()
        };
        assert!(resolve(SpecSource::from_manifest(&manifest), mismatch, caller).is_err());
    }
    let spec = CreateSpec {
        dns: Some(resolver),
        ..Default::default()
    };
    let record = resolve(SpecSource::from_manifest(&manifest), spec, Caller::Cli)
        .unwrap()
        .to_record("dns")
        .unwrap();
    assert_eq!(record.dns, Some(resolver));
}

#[test]
fn network_contract_caller_list_keeps_private_block_without_exceptions() {
    for mut manifest in [checkpoint_manifest(), pack_manifest()] {
        let ranges = Some(vec!["192.168.1.0/24".to_string()]);
        if let Some(checkpoint) = manifest.checkpoint.as_mut() {
            checkpoint.network.as_mut().unwrap().block_private = ranges;
        } else {
            manifest.block_private = ranges;
        }
        for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
            let spec = CreateSpec {
                allowed_hosts: Some(vec!["=only.test".into()]),
                ..Default::default()
            };
            let record = resolve(SpecSource::from_manifest(&manifest), spec, caller)
                .unwrap()
                .to_record("restricted")
                .unwrap();
            assert_eq!(record.block_private, Some(vec![]));
            let requested = Some(vec!["10.1.0.0/16".to_string()]);
            let spec = CreateSpec {
                block_private: requested.clone(),
                ..Default::default()
            };
            let record = resolve(SpecSource::from_manifest(&manifest), spec, caller)
                .unwrap()
                .to_record("explicit")
                .unwrap();
            assert_eq!(record.block_private, requested);
            let spec = CreateSpec {
                egress: Some(crate::data::network::EgressPolicy::hosts(["only.test"])),
                ..Default::default()
            };
            let record = resolve(SpecSource::from_manifest(&manifest), spec, caller)
                .unwrap()
                .to_record("restricted")
                .unwrap();
            assert_eq!(record.block_private, Some(vec![]));
        }
    }
}

#[test]
fn a_caller_allow_list_excludes_artifact_grants() {
    for mut manifest in [checkpoint_manifest(), pack_manifest()] {
        let rule = EgressRule {
            transport: None,
            cidr: Some("192.0.2.5/32".into()),
            ports: None,
            action: smolvm_protocol::RuleAction::Allow,
        };
        if let Some(checkpoint) = manifest.checkpoint.as_mut() {
            let network = checkpoint.network.as_mut().unwrap();
            network.allowed_cidrs = Some(vec!["192.0.2.2/32".into()]);
            network.egress_rules = vec![rule];
        } else {
            manifest.egress_rules = vec![rule];
        }
        let spec = CreateSpec {
            allowed_hosts: Some(vec!["=only.test".into()]),
            ..Default::default()
        };
        let record = resolve(SpecSource::from_manifest(&manifest), spec, Caller::Api)
            .unwrap()
            .to_record("filtered")
            .unwrap();
        assert!(record.egress_rules.is_empty());
        assert!(record.allowed_cidrs.is_none());
    }
    let mut pack = pack_manifest();
    pack.allowed_cidrs = Some(vec!["127.0.0.0/8".into()]);
    assert!(crate::pack_export::validated_manifest_egress(&pack).is_err());
}

#[test]
fn a_checkpoint_policy_that_reaches_the_host_is_refused() {
    let reaching: [fn(&mut CheckpointNetwork); 9] = [
        |n| n.block_private = Some(vec!["127.0.0.0/8".into()]),
        |n| n.dns_filter_hosts = Some(vec!["=localhost".into()]),
        |n| n.dns_filter_hosts = Some(vec!["bad/entry".into()]),
        |n| n.allowed_cidrs = Some(vec!["0.0.0.0/32".into()]),
        |n| n.allowed_cidrs = Some(vec!["127.0.0.0/8".into()]),
        |n| n.allowed_cidrs = Some(vec!["0.0.0.0/0".into()]),
        |n| n.dns_filter_hosts = Some(vec!["localhost".into()]),
        |n| {
            n.egress_rules = vec![EgressRule {
                transport: None,
                cidr: Some("169.254.169.254/32".into()),
                ports: None,
                action: smolvm_protocol::RuleAction::Allow,
            }]
        },
        |n| {
            n.egress_rules = vec![EgressRule {
                transport: None,
                cidr: None,
                ports: None,
                action: smolvm_protocol::RuleAction::Allow,
            }]
        },
    ];
    for set in reaching {
        let mut manifest = checkpoint_manifest();
        set(manifest
            .checkpoint
            .as_mut()
            .unwrap()
            .network
            .as_mut()
            .unwrap());
        for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
            let refused = resolve(
                SpecSource::from_manifest(&manifest),
                CreateSpec::default(),
                caller,
            );
            assert!(refused.is_err(), "{caller:?}");
        }
        // The user's own policy replaces the captured one.
        let replaced = resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                allowed_cidrs: Some(vec!["10.1.0.0/16".into()]),
                allowed_hosts: Some(vec!["example.com".into()]),
                egress_rules: vec![EgressRule {
                    transport: None,
                    cidr: Some("10.1.0.0/16".into()),
                    ports: None,
                    action: smolvm_protocol::RuleAction::Allow,
                }],
                ..Default::default()
            },
            Caller::Cli,
        );
        assert!(replaced.is_ok(), "{:?}", replaced.err());
    }
    // An ordinary captured allow list still restores.
    let mut manifest = checkpoint_manifest();
    manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .allowed_cidrs = Some(vec!["10.1.0.0/16".into()]);
    assert!(resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Cli
    )
    .is_ok());
}

// A pack or checkpoint chose the image of a machine made from it, which is
// what keeps the host's registry logins out of that machine's pulls.
#[test]
fn an_artifact_chosen_image_is_recorded_as_such() {
    let record = |source| {
        resolve(source, CreateSpec::default(), Caller::Cli)
            .unwrap()
            .to_record("m")
            .unwrap()
    };
    let (pack, checkpoint) = (pack_manifest(), checkpoint_manifest());
    assert!(!record(SpecSource::Image("alpine")).image_from_artifact);
    assert!(record(SpecSource::from_manifest(&pack)).image_from_artifact);
    assert!(record(SpecSource::from_manifest(&checkpoint)).image_from_artifact);
}

#[test]
fn a_checkpoint_refuses_a_network_it_was_captured_without() {
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.network = Some(CheckpointNetwork::default());
    for spec in [
        CreateSpec {
            net: true,
            ..Default::default()
        },
        CreateSpec {
            allowed_cidrs: Some(Vec::new()),
            ..Default::default()
        },
        CreateSpec {
            block_private: Some(Vec::new()),
            ..Default::default()
        },
    ] {
        let error = resolve(SpecSource::from_manifest(&manifest), spec, Caller::Cli)
            .unwrap_err()
            .to_string();
        assert!(error.contains("networking"), "{error}");
    }
}

#[test]
fn a_tsi_checkpoint_refuses_an_egress_policy() {
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.network = Some(CheckpointNetwork {
        enabled: true,
        backend: Some("tsi".into()),
        ..Default::default()
    });
    let error = resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec {
            allowed_cidrs: Some(vec!["10.0.0.0/8".into()]),
            ..Default::default()
        },
        Caller::Cli,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("egress policy"), "{error}");
}

#[test]
fn a_checkpoint_moves_host_ports_but_keeps_its_guest_ports() {
    let moved = fresh(
        CreateSpec {
            ports: vec![PortMapping::new(9090, 80)],
            ..Default::default()
        },
        Src::Checkpoint,
    );
    assert_eq!(moved.ports, [(9090, 80)]);
    for ports in [
        vec![PortMapping::new(9090, 81)],
        vec![PortMapping::new(9090, 80), PortMapping::new(9091, 81)],
    ] {
        let error = refusal(
            CreateSpec {
                ports,
                ..Default::default()
            },
            Src::Checkpoint,
        );
        assert!(error.contains("ports"), "{error}");
    }
}

#[test]
fn a_checkpoint_with_bindings_keeps_its_placeholders_and_takes_supplied_values() {
    let mut manifest = checkpoint_manifest();
    let network = manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap();
    network.dns_filter_hosts = Some(vec!["api.example.com".into()]);
    network.credential_policy = Some(
        serde_json::from_str(r#"{"credentials":[{"name":"api","environment_variable":"API","allowed_hosts":["api.example.com"]}]}"#)
            .unwrap(),
    );
    network
        .credential_placeholders
        .insert("api".into(), "placeholder".into());
    let record = resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Cli,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert_eq!(record.credential_placeholders["api"], "placeholder");
    assert!(record.credentials_supplied_by_api);
}

#[test]
fn a_checkpoint_with_a_mediator_needs_it_rebound() {
    let mut manifest = checkpoint_manifest();
    manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap()
        .mediated_egress_required = true;
    let record = resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Cli,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(record.mediated_egress_required);
    assert!(record.external_interceptor_required);
}

#[test]
fn cli_credential_values_come_from_the_host_and_others_are_supplied() {
    let policy: CredentialPolicy = serde_json::from_str(
        r#"{"credentials":[{"name":"api","environment_variable":"API","allowed_hosts":["api.example.com"]}]}"#,
    )
    .unwrap();
    let spec = CreateSpec {
        credentials: Some(policy),
        ..Default::default()
    };
    let cli = resolve(SpecSource::Image(IMAGE), spec.clone(), Caller::Cli)
        .unwrap()
        .to_record("m")
        .unwrap();
    assert!(!cli.credentials_supplied_by_api);
    assert!(cli.network, "a binding implies networking");
    assert!(cli.credential_placeholders.contains_key("api"));
    let api = resolve(SpecSource::Image(IMAGE), spec.clone(), Caller::Api)
        .unwrap()
        .to_record("m")
        .unwrap();
    assert!(api.credentials_supplied_by_api);
    let embedded = resolve(
        SpecSource::Image(IMAGE),
        CreateSpec {
            credentials_supplied_only: true,
            ..spec
        },
        Caller::Embedded,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert!(embedded.credentials_supplied_by_api);
}

#[test]
fn overlay_lays_flags_over_a_base_spec() {
    let base = CreateSpec {
        cpus: Some(2),
        env: vec![("A".into(), "base".into()), ("B".into(), "base".into())],
        labels: [("owner".to_string(), "sdk".to_string())].into(),
        cmd: Some(vec!["base".into()]),
        ..Default::default()
    };
    let top = CreateSpec {
        cpus: Some(3),
        env: vec![("B".into(), "top".into())],
        labels: [("run".to_string(), "1".to_string())].into(),
        gpu: true,
        ..Default::default()
    };
    let merged = base.overlay(top);
    assert_eq!(merged.cpus, Some(3));
    assert_eq!(
        merged.env,
        [
            ("A".to_string(), "base".to_string()),
            ("B".to_string(), "top".to_string())
        ]
    );
    assert_eq!(merged.labels.len(), 2);
    assert!(merged.gpu);
    assert_eq!(merged.cmd, Some(vec!["base".to_string()]));
    // The spec an embedder sends survives the trip over stdin.
    let json = serde_json::to_string(&merged).unwrap();
    assert_eq!(serde_json::from_str::<CreateSpec>(&json).unwrap(), merged);
}

// ---------------------------------------------------------------------------
// The parity matrix
// ---------------------------------------------------------------------------

/// What a path does with an option.
#[derive(Clone, Copy, Debug)]
enum Outcome {
    /// The record carries it.
    Applied,
    /// Refused with an error naming it (a lowercase fragment of the message).
    Refused(&'static str),
}
use Outcome::{Applied, Refused};

/// How `machine create` sets an option.
enum Cli {
    /// Flags; `{tmp}` is a scratch directory with a file `{tmp}/file`.
    Flags(&'static [&'static str]),
    /// A Smolfile's contents, for options only a Smolfile sets.
    Smolfile(&'static str),
    /// `machine create` has no way to set it.
    No,
}

/// How the serve API's create request sets an option.
enum Api {
    /// A request body (`{tmp}` substituted), and the cache disk the server
    /// would have resolved from it.
    Json(fn(&str) -> (serde_json::Value, Option<CacheDisk>)),
    No,
}

/// What an SDK hands the embedded runtime: a machine spec plus the workload
/// settings and credential bindings it passes beside it.
struct EmbeddedIn {
    spec: MachineSpec,
    env: Vec<(String, String)>,
    workdir: Option<String>,
    user: Option<String>,
    credentials: Option<CredentialPolicy>,
}

enum Embedded {
    Set(fn(&mut EmbeddedIn, &str)),
    No,
}

struct Case {
    field: &'static str,
    cli: Cli,
    api: Api,
    /// The API's own answer when it differs from the source's.
    api_outcome: Option<Outcome>,
    embedded: Embedded,
    /// The option set directly on the spec, as an SDK sends it for a pack.
    spec: fn(&mut CreateSpec, &str),
    /// Whether a record carries the option.
    applied: fn(&VmRecord) -> bool,
    /// What an image or a pack does with it.
    fresh: Outcome,
    /// What a live checkpoint does with it.
    checkpoint: Outcome,
}

impl Case {
    fn new(
        field: &'static str,
        spec: fn(&mut CreateSpec, &str),
        applied: fn(&VmRecord) -> bool,
    ) -> Self {
        Self {
            field,
            cli: Cli::No,
            api: Api::No,
            api_outcome: None,
            embedded: Embedded::No,
            spec,
            applied,
            fresh: Applied,
            checkpoint: Applied,
        }
    }
    fn cli(mut self, flags: &'static [&'static str]) -> Self {
        self.cli = Cli::Flags(flags);
        self
    }
    fn smolfile(mut self, contents: &'static str) -> Self {
        self.cli = Cli::Smolfile(contents);
        self
    }
    fn api(mut self, body: fn(&str) -> (serde_json::Value, Option<CacheDisk>)) -> Self {
        self.api = Api::Json(body);
        self
    }
    fn api_outcome(mut self, outcome: Outcome) -> Self {
        self.api_outcome = Some(outcome);
        self
    }
    fn embedded(mut self, set: fn(&mut EmbeddedIn, &str)) -> Self {
        self.embedded = Embedded::Set(set);
        self
    }
    fn fresh(mut self, outcome: Outcome) -> Self {
        self.fresh = outcome;
        self
    }
    fn checkpoint(mut self, outcome: Outcome) -> Self {
        self.checkpoint = outcome;
        self
    }
}

fn json(value: serde_json::Value) -> (serde_json::Value, Option<CacheDisk>) {
    (value, None)
}

fn policy(environment_variable: &str) -> CredentialPolicy {
    serde_json::from_str(&format!(
        r#"{{"credentials":[{{"name":"gh","environment_variable":"{environment_variable}","allowed_hosts":["api.github.com"]}}]}}"#
    ))
    .unwrap()
}

/// The CA certificate the parity matrix writes to `{tmp}/roots.pem`.
fn roots_pem(tmp: &str) -> String {
    std::fs::read_to_string(format!("{tmp}/roots.pem")).unwrap()
}

fn write_roots_pem(dir: &std::path::Path) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    std::fs::write(
        dir.join("roots.pem"),
        params.self_signed(&key).unwrap().pem(),
    )
    .unwrap();
}

fn test_cache_disk(tmp: &str) -> CacheDisk {
    CacheDisk::parse(&format!("{tmp}/file:/cache")).unwrap()
}

/// One case per option. `CreateSpec` is destructured without `..` and every
/// binding must be used, so a new option fails to compile here until it has
/// a case saying how every path applies or refuses it.
#[deny(unused_variables)]
fn cases() -> Vec<Case> {
    let CreateSpec {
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
        mounts,
        remote_volumes,
        disk_volumes,
        net,
        egress,
        network_backend,
        dns,
        dns_options,
        network_name,
        guest_subnet,
        switch,
        ports,
        auto_ports,
        allowed_cidrs,
        allowed_hosts,
        block_private,
        enforce_sni,
        egress_rules,
        credentials,
        credentials_supplied_only,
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
        waypipe,
        x11,
        ssh_agent,
        forkable,
        cuda_fork_pool_size,
        cuda_vram_limit_mib,
        keep_identity,
        ephemeral,
        detached,
        runtime_managed,
        labels,
    } = CreateSpec::default();
    macro_rules! case {
        ($field:ident, $spec:expr, $applied:expr) => {{
            let _ = &$field;
            Case::new(stringify!($field), $spec, $applied)
        }};
    }
    let async_io = if cfg!(target_os = "linux") {
        Applied
    } else {
        Refused("async block i/o")
    };
    vec![
        // Workload.
        case!(entrypoint, |s, _| s.entrypoint = Some(vec!["/ep".into()]), |r| r.entrypoint == ["/ep"])
            .smolfile("entrypoint = [\"/ep\"]\n")
            .api(|_| json(serde_json::json!({"entrypoint": ["/ep"]})))
            .checkpoint(Refused("workload command")),
        case!(cmd, |s, _| s.cmd = Some(vec!["run".into()]), |r| r.cmd == ["run"])
            .cli(&["--", "run"])
            .api(|_| json(serde_json::json!({"cmd": ["run"]})))
            .embedded(|e, _| e.spec.command = vec!["run".into()])
            .checkpoint(Refused("workload command")),
        case!(env, |s, _| s.env = vec![("K".into(), "v".into())], |r| r
            .env
            .contains(&("K".into(), "v".into())))
        .cli(&["-e", "K=v"])
        .api(|_| json(serde_json::json!({"env": [{"name": "K", "value": "v"}]})))
        .embedded(|e, _| e.env = vec![("K".into(), "v".into())]),
        case!(workdir, |s, _| s.workdir = Some("/srv".into()), |r| r.workdir.as_deref()
            == Some("/srv"))
        .cli(&["-w", "/srv"])
        .api(|_| json(serde_json::json!({"workdir": "/srv"})))
        .embedded(|e, _| e.workdir = Some("/srv".into())),
        case!(user, |s, _| s.user = Some("1000".into()), |r| r.user.as_deref() == Some("1000"))
            .cli(&["-u", "1000"])
            .embedded(|e, _| e.user = Some("1000".into()))
            .checkpoint(Refused("workload user")),
        case!(init, |s, _| s.init = vec!["echo hi".into()], |r| r.init == ["echo hi"])
            .cli(&["--init", "echo hi"])
            .checkpoint(Refused("init")),
        case!(
            secret_refs,
            |s, _| {
                s.secret_refs
                    .insert("TOKEN".into(), crate::secrets::env_ref("HOST_TOKEN"));
            },
            |r| r.secret_refs.contains_key("TOKEN")
        )
        .cli(&["--secret-env", "TOKEN=HOST_TOKEN"])
        .api(|_| json(serde_json::json!({"secrets": {"TOKEN": {"from_env": "HOST_TOKEN"}}})))
        .api_outcome(Refused("secret")),
        case!(
            restart_policy,
            |s, _| s.restart_policy = Some(RestartPolicy::Always),
            |r| r.restart.policy == RestartPolicy::Always
        )
        .smolfile("[restart]\npolicy = \"always\"\n")
        .api(|_| json(serde_json::json!({"restart": {"policy": "always"}}))),
        case!(
            restart_max_retries,
            |s, _| s.restart_max_retries = Some(7),
            |r| r.restart.max_retries == 7
        )
        .smolfile("[restart]\nmax_retries = 7\n")
        .api(|_| json(serde_json::json!({"restart": {"maxRetries": 7}}))),
        case!(
            restart_max_backoff_secs,
            |s, _| s.restart_max_backoff_secs = Some(90),
            |r| r.restart.max_backoff_secs == 90
        )
        .smolfile("[restart]\nmax_backoff = \"90s\"\n"),
        case!(health_cmd, |s, _| s.health_cmd = Some(vec!["true".into()]), |r| r
            .health_cmd
            .is_some())
        .smolfile("[health]\nexec = [\"true\"]\n"),
        case!(
            health_interval_secs,
            |s, _| s.health_interval_secs = Some(11),
            |r| r.health_interval_secs == Some(11)
        )
        .smolfile("[health]\nexec = [\"true\"]\ninterval = \"11s\"\n"),
        case!(
            health_timeout_secs,
            |s, _| s.health_timeout_secs = Some(3),
            |r| r.health_timeout_secs == Some(3)
        )
        .smolfile("[health]\nexec = [\"true\"]\ntimeout = \"3s\"\n"),
        case!(
            health_retries,
            |s, _| s.health_retries = Some(4),
            |r| r.health_retries == Some(4)
        )
        .smolfile("[health]\nexec = [\"true\"]\nretries = 4\n"),
        case!(
            health_startup_grace_secs,
            |s, _| s.health_startup_grace_secs = Some(20),
            |r| r.health_startup_grace_secs == Some(20)
        )
        .smolfile("[health]\nexec = [\"true\"]\nstartup_grace = \"20s\"\n"),
        case!(stop_on_exit, |s, _| s.stop_on_exit = true, |r| r.stop_on_exit).cli(&["--stop-on-exit"]),
        case!(
            stop_signal,
            |s, _| s.stop_signal = Some("SIGINT".into()),
            |r| r.stop_signal.as_deref() == Some("SIGINT")
        )
        .cli(&["--stop-signal", "SIGINT"])
        .api(|_| json(serde_json::json!({"stopSignal": "SIGINT"}))),
        case!(
            stop_timeout_secs,
            |s, _| s.stop_timeout_secs = Some(45),
            |r| r.stop_timeout_secs == Some(45)
        )
        .cli(&["--stop-timeout", "45"])
        .api(|_| json(serde_json::json!({"stopTimeoutSecs": 45}))),
        case!(shm_size, |s, _| s.shm_size = Some("1g".into()), |r| r.shm_size.as_deref()
            == Some("1g"))
        .cli(&["--shm-size", "1g"])
        .embedded(|e, _| e.spec.resources.shm_size = Some("1g".into()))
        .checkpoint(Refused("/dev/shm")),
        // Resources.
        case!(cpus, |s, _| s.cpus = Some(3), |r| r.cpus == 3)
            .cli(&["--cpus", "3"])
            .api(|_| json(serde_json::json!({"cpus": 3})))
            .embedded(|e, _| e.spec.resources.cpus = 3)
            .checkpoint(Refused("cpus")),
        case!(mem, |s, _| s.mem = Some(3072), |r| r.mem == 3072)
            .cli(&["--mem", "3072"])
            .api(|_| json(serde_json::json!({"memoryMb": 3072})))
            .embedded(|e, _| e.spec.resources.memory_mib = 3072)
            .checkpoint(Refused("memory")),
        case!(storage_gb, |s, _| s.storage_gb = Some(33), |r| r.storage_gb == Some(33))
            .cli(&["--storage", "33"])
            .api(|_| json(serde_json::json!({"storageGb": 33})))
            .embedded(|e, _| e.spec.resources.storage_gib = Some(33))
            .checkpoint(Refused("storage disk size")),
        case!(overlay_gb, |s, _| s.overlay_gb = Some(12), |r| r.overlay_gb == Some(12))
            .cli(&["--overlay", "12"])
            .api(|_| json(serde_json::json!({"overlayGb": 12})))
            .embedded(|e, _| e.spec.resources.overlay_gib = Some(12))
            .checkpoint(Refused("overlay disk size")),
        case!(
            block_io,
            |s, _| s.block_io = Some(BlockIoEngine::Async),
            |r| r.block_io == BlockIoEngine::Async
        )
        .cli(&["--block-io", "async"])
        .api(|_| json(serde_json::json!({"blockIo": "async"})))
        .embedded(|e, _| e.spec.resources.block_io = BlockIoEngine::Async)
        .fresh(async_io)
        .checkpoint(async_io),
        case!(
            disk_durability,
            |s, _| s.disk_durability = Some(DiskDurability::Deferred),
            |r| r.disk_durability == DiskDurability::Deferred
        )
        .cli(&["--disk-durability", "deferred"])
        .api(|_| json(serde_json::json!({"diskDurability": "deferred"})))
        .embedded(|e, _| e.spec.resources.disk_durability = DiskDurability::Deferred),
        case!(
            disks,
            |s, tmp| s.disks = vec![AttachedDisk::parse(&format!("{tmp}/file:ro")).unwrap()],
            |r| r.disks.len() == 1
        )
        .cli(&["--disk", "{tmp}/file:ro"])
        .embedded(|e, tmp| {
            e.spec.resources.disks = vec![AttachedDisk::parse(&format!("{tmp}/file:ro")).unwrap()]
        })
        .checkpoint(Refused("attached disks")),
        case!(cache_disk, |s, tmp| s.cache_disk = Some(test_cache_disk(tmp)), |r| r
            .cache_disk
            .is_some())
        .cli(&["--cache-disk", "{tmp}/file:/cache"])
        .api(|tmp| (serde_json::json!({}), Some(test_cache_disk(tmp))))
        .embedded(|e, tmp| e.spec.resources.cache_disk = Some(test_cache_disk(tmp))),
        // Filesystems.
        case!(
            mounts,
            |s, tmp| {
                s.mounts = vec![HostMount {
                    source: tmp.into(),
                    target: "/data".into(),
                    read_only: true,
                    staged: false,
                    recorded_ownership: false,
                    owner: None,
                }]
            },
            |r| r.mounts.len() == 1
        )
        .cli(&["-v", "{tmp}:/data:ro"])
        .api(|tmp| json(serde_json::json!({"mounts": [{"source": tmp, "target": "/data", "readonly": true}]})))
        .embedded(|e, tmp| {
            e.spec.mounts = vec![HostMount {
                source: tmp.into(),
                target: "/data".into(),
                read_only: true,
                staged: false,
                recorded_ownership: false,
                owner: None,
            }]
        })
        .checkpoint(Refused("volume mounts")),
        case!(
            remote_volumes,
            |s, _| {
                s.net = true;
                s.remote_volumes = vec![crate::remote_volume::from_parts("s3://bucket/p", "/s3", true).unwrap()];
            },
            |r| r.remote_volumes.len() == 1
        )
        .cli(&["--net", "-v", "s3://bucket/p:/s3:ro"])
        .api(|_| json(serde_json::json!({"network": true, "mounts": [{"source": "s3://bucket/p", "target": "/s3", "readonly": true}]})))
        .embedded(|e, _| {
            e.spec.resources.network = true;
            e.spec.remote_volumes = vec![crate::remote_volume::from_parts("s3://bucket/p", "/s3", true).unwrap()];
        })
        .checkpoint(Refused("remote volumes")),
        case!(
            disk_volumes,
            |s, _| s.disk_volumes = vec!["/var/lib/docker".into()],
            |r| r.disk_volumes == ["/var/lib/docker"]
        )
        .cli(&["-v", "/var/lib/docker"])
        .api(|_| json(serde_json::json!({"diskVolumes": ["/var/lib/docker"]})))
        .embedded(|e, _| e.spec.resources.disk_volumes = vec!["/var/lib/docker".into()])
        .checkpoint(Refused("disk volumes")),
        // Network.
        case!(net, |s, _| s.net = true, |r| r.network)
            .cli(&["--net"])
            .api(|_| json(serde_json::json!({"network": true})))
            .embedded(|e, _| e.spec.resources.network = true),
        case!(
            egress,
            |s, _| s.egress = Some(crate::data::network::EgressPolicy::hosts(["only.test"])),
            |r| r.dns_filter_hosts.as_deref() == Some(&["=only.test".to_string()])
        ),
        case!(
            network_backend,
            |s, _| {
                s.net = true;
                s.network_backend = Some(NetworkBackend::Tsi);
            },
            |r| r.network_backend == Some(NetworkBackend::Tsi)
        )
        .cli(&["--net", "--net-backend", "tsi"])
        .api(|_| json(serde_json::json!({"network": true, "networkBackend": "tsi"})))
        .embedded(|e, _| {
            e.spec.resources.network = true;
            e.spec.resources.network_backend = Some(NetworkBackend::Tsi);
        })
        .checkpoint(Refused("network backend")),
        case!(dns, |s, _| s.dns = Some([1, 1, 1, 1].into()), |r| r.dns == Some([1, 1, 1, 1].into()))
            .cli(&["--dns", "1.1.1.1"])
            .embedded(|e, _| e.spec.resources.dns = Some([1, 1, 1, 1].into()))
            .checkpoint(Refused("dns resolver")),
        case!(
            dns_options,
            |s, _| s.dns_options = vec!["ndots:2".into()],
            |r| r.dns_options == ["ndots:2"]
        )
        .cli(&["--dns-option", "ndots:2"])
        .embedded(|e, _| e.spec.resources.dns_options = vec!["ndots:2".into()])
        .checkpoint(Refused("dns options")),
        case!(
            network_name,
            |s, _| s.network_name = Some("fabric".into()),
            |r| r.network_name.as_deref() == Some("fabric")
        )
        .cli(&["--network", "fabric"])
        .embedded(|e, _| e.spec.resources.network_name = Some("fabric".into()))
        .checkpoint(Refused("named network")),
        case!(
            guest_subnet,
            |s, _| s.guest_subnet = Some("10.200.0.0/30".into()),
            |r| r.guest_subnet.as_deref() == Some("10.200.0.0/30")
        )
        .cli(&["--guest-subnet", "10.200.0.0/30"])
        .api(|_| json(serde_json::json!({"guestSubnet": "10.200.0.0/30"})))
        .embedded(|e, _| e.spec.resources.guest_subnet = Some("10.200.0.0/30".into()))
        .checkpoint(Refused("guest subnet")),
        case!(ports, |s, _| s.ports = vec![PortMapping::new(8081, 81)], |r| r.ports
            == [(8081, 81)])
        .cli(&["-p", "8081:81"])
        .api(|_| json(serde_json::json!({"ports": [{"host": 8081, "guest": 81}]})))
        .embedded(|e, _| e.spec.ports = vec![PortMapping::new(8081, 81)])
        .checkpoint(Refused("ports")),
        // Host-side and local-CLI only: no API or embedded way to ask for it.
        case!(
            auto_ports,
            |s, _| s.auto_ports = Some(AutoPorts::excluding([5432])),
            |r| r.auto_ports.as_ref().is_some_and(|a| a.exclude == [5432])
        )
        .cli(&["--auto-ports-exclude", "5432"])
        .checkpoint(Refused("auto ports")),
        case!(
            allowed_cidrs,
            |s, _| s.allowed_cidrs = Some(vec!["10.0.0.0/8".into()]),
            |r| r.allowed_cidrs == Some(vec!["10.0.0.0/8".into()])
        )
        .cli(&["--allow-cidr", "10.0.0.0/8"])
        .api(|_| json(serde_json::json!({"network": true, "allowedCidrs": ["10.0.0.0/8"]})))
        .embedded(|e, _| e.spec.resources.allowed_cidrs = Some(vec!["10.0.0.0/8".into()])),
        case!(
            allowed_hosts,
            |s, _| s.allowed_hosts = Some(vec!["example.com".into()]),
            |r| r.dns_filter_hosts.is_some()
        )
        .cli(&["--allow-host-pattern", "example.com"])
        .api(|_| json(serde_json::json!({"network": true, "allowedHosts": ["example.com"]})))
        .embedded(|e, _| e.spec.allowed_hosts = vec!["example.com".into()]),
        case!(
            block_private,
            |s, _| s.block_private = Some(vec!["10.1.0.0/16".into()]),
            |r| r.block_private == Some(vec!["10.1.0.0/16".into()])
        )
        .cli(&["--block-private", "--allow-private", "10.1.0.0/16"])
        .embedded(|e, _| e.spec.resources.block_private = Some(vec!["10.1.0.0/16".into()])),
        case!(
            enforce_sni,
            |s, _| {
                s.allowed_hosts = Some(vec!["example.com".into()]);
                s.enforce_sni = true;
            },
            |r| r.enforce_sni
        )
        // We need a list of names to enforce, so we also have to set allow-host-pattern here.
        .cli(&["--allow-host-pattern", "example.com", "--enforce-sni"])
        .embedded(|e, _| {
            e.spec.allowed_hosts = vec!["example.com".into()];
            e.spec.resources.enforce_sni = true;
        }),
        case!(
            egress_rules,
            |s, _| s.egress_rules = crate::cli::vm_common::deny_cidr_rules(&["192.0.2.0/24".into()]),
            |r| r.egress_rules.len() == 1
        )
        .cli(&["--deny-cidr", "192.0.2.0/24"])
        .api(|_| json(serde_json::json!({"network": true, "egressRules": [{"cidr": "192.0.2.0/24", "action": "deny"}]})))
        .embedded(|e, _| {
            e.spec.resources.egress_rules =
                crate::cli::vm_common::deny_cidr_rules(&["192.0.2.0/24".into()])
        }),
        case!(credentials, |s, _| s.credentials = Some(policy("GH_TOKEN")), |r| r
            .credential_policy
            .is_some())
        .cli(&["--credential", "gh=GH_TOKEN@api.github.com"])
        .api(|_| json(serde_json::json!({"credentials": {"credentials": [{"name": "gh", "environment_variable": "GH_TOKEN", "allowed_hosts": ["api.github.com"]}]}})))
        .embedded(|e, _| e.spec.credentials = Some(policy("GH_TOKEN")))
        .checkpoint(Refused("credential bindings")),
        case!(
            credentials_supplied_only,
            |s, _| {
                s.credentials = Some(policy("GH_TOKEN"));
                s.credentials_supplied_only = true;
            },
            |r| r.credentials_supplied_by_api
        )
        .api(|_| json(serde_json::json!({"credentials": {"credentials": [{"name": "gh", "environment_variable": "GH_TOKEN", "allowed_hosts": ["api.github.com"]}]}})))
        .embedded(|e, _| {
            e.spec.resources.network = true;
            e.credentials = Some(policy("GH_TOKEN"));
        })
        .checkpoint(Refused("credential bindings")),
        // PEM content on every path but the CLI's, which reads a file; a checkpoint carries none, so the restoring
        // user names them again.
        case!(
            extra_ca_roots,
            |s, tmp| s.extra_ca_roots = Some(roots_pem(tmp)),
            |r| r
                .extra_ca_roots
                .as_deref()
                .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE"))
        )
        .cli(&["--extra-ca-roots", "{tmp}/roots.pem"])
        .api(|tmp| json(serde_json::json!({ "extraCaRoots": roots_pem(tmp) })))
        .embedded(|e, tmp| e.spec.extra_ca_roots = Some(roots_pem(tmp)))
        // the matrix's checkpoint was captured without the mount
        .checkpoint(Refused("extra ca roots cannot be set")),
        case!(
            published_sockets,
            |s, _| {
                s.published_sockets = vec![PublishedSocketConfig {
                    guest_path: "/run/app.sock".into(),
                    host_path: None,
                    baud: None,
                    direction: crate::config::SocketDirection::Expose,
                }]
            },
            |r| r.published_sockets.len() == 1
        )
        .cli(&["--expose-socket", "/run/app.sock"])
        .checkpoint(Refused("published sockets")),
        // Devices.
        case!(gpu, |s, _| s.gpu = true, |r| r.gpu == Some(true))
            .cli(&["--gpu"])
            .api(|_| json(serde_json::json!({"gpu": true})))
            .embedded(|e, _| e.spec.resources.gpu = true)
            .checkpoint(Refused("gpu")),
        case!(
            gpu_vram_mib,
            |s, _| {
                s.gpu = true;
                s.gpu_vram_mib = Some(2048);
            },
            |r| r.gpu_vram_mib == Some(2048)
        )
        .cli(&["--gpu", "--gpu-vram", "2048"])
        .embedded(|e, _| {
            e.spec.resources.gpu = true;
            e.spec.resources.gpu_vram_mib = Some(2048);
        })
        .checkpoint(Refused("gpu")),
        case!(rosetta, |s, _| s.rosetta = true, |r| r.rosetta == Some(true))
            .cli(&["--rosetta"])
            .embedded(|e, _| e.spec.resources.rosetta = true)
            .checkpoint(Refused("rosetta")),
        case!(no_workspace, |s, _| s.no_workspace = true, |r| r.no_workspace == Some(true))
            .cli(&["--no-workspace"])
            .api(|_| json(serde_json::json!({"noWorkspace": true})))
            .embedded(|e, _| e.spec.resources.no_workspace = true)
            .checkpoint(Applied),
        case!(
            oci_platform,
            |s, _| s.oci_platform = Some("linux/amd64".into()),
            |r| r.oci_platform.as_deref() == Some("linux/amd64")
        )
        .cli(&["--oci-platform", "linux/amd64"])
        .checkpoint(Refused("image platform")),
        case!(nested_virt, |s, _| s.nested_virt = true, |r| r.nested_virt == Some(true))
            .cli(&["--nested"])
            .api(|_| json(serde_json::json!({"nestedVirt": true})))
            .embedded(|e, _| e.spec.resources.nested_virt = true)
            .checkpoint(Refused("nested virtualization")),
        case!(cuda, |s, _| s.cuda = true, |r| r.cuda)
            .cli(&["--cuda"])
            .api(|_| json(serde_json::json!({"cuda": true})))
            .embedded(|e, _| e.spec.resources.cuda = true)
            .checkpoint(Refused("cuda")),
        case!(docker_socket, |s, _| s.docker_socket = true, |r| r.docker_socket)
            .cli(&["--docker-socket"])
            .api(|_| json(serde_json::json!({"dockerSocket": true})))
            .checkpoint(Refused("docker socket")),
        case!(
            waypipe,
            |s, _| s.waypipe = Some(WaypipeMode::Container),
            |r| r.waypipe == Some(WaypipeMode::Container)
        )
        .cli(&["--waypipe=container"])
        .checkpoint(Refused("waypipe")),
        case!(x11, |s, _| s.x11 = true, |r| r.x11)
            .cli(&["--x11"])
            .checkpoint(Refused("x11")),
        case!(ssh_agent, |s, _| s.ssh_agent = true, |r| r.ssh_agent)
            .cli(&["--ssh-agent"])
            .checkpoint(Refused("ssh agent")),
        // Branching and lifecycle.
        case!(forkable, |s, _| s.forkable = true, |r| r.forkable)
            .smolfile("[fork]\nenabled = true\n")
            .embedded(|e, _| e.spec.forkable = true),
        case!(
            cuda_fork_pool_size,
            |s, _| {
                s.cuda = true;
                s.cuda_fork_pool_size = Some(2);
            },
            |r| r.cuda_fork_pool_size == Some(2)
        )
        .smolfile("cuda = true\n[fork]\npool_size = 2\n")
        .checkpoint(Refused("cuda")),
        case!(
            cuda_vram_limit_mib,
            |s, _| {
                s.cuda = true;
                s.cuda_fork_pool_size = Some(2);
                s.cuda_vram_limit_mib = Some(4096);
            },
            |r| r.cuda_vram_limit_mib == Some(4096)
        )
        .smolfile("cuda = true\n[fork]\npool_size = 2\ncuda_vram_limit_mib = 4096\n")
        .checkpoint(Refused("cuda")),
        case!(keep_identity, |s, _| s.keep_identity = true, |r| r.keep_identity)
            .cli(&["--keep-identity"])
            .fresh(Refused("checkpoint")),
        case!(ephemeral, |s, _| s.ephemeral = true, |r| r.ephemeral)
            .embedded(|e, _| e.spec.persistent = false),
        case!(detached, |s, _| s.detached = true, |r| r.detached)
            .embedded(|e, _| e.spec.detached = true),
        case!(runtime_managed, |s, _| s.runtime_managed = true, |r| r.runtime_managed)
            .embedded(|e, _| e.spec.runtime_managed = true),
        case!(
            switch,
            |s, _| {
                s.switch = Some(crate::data::network::SwitchAttachment {
                    dir: "/sw".into(),
                    endpoint: "e1".into(),
                })
            },
            |r| r.switch.as_ref().is_some_and(|s| s.endpoint == "e1") && r.network
        )
        .embedded(|e, _| {
            e.spec.resources.switch = Some(crate::data::network::SwitchAttachment {
                dir: "/sw".into(),
                endpoint: "e1".into(),
            })
        }),
        case!(
            labels,
            |s, _| {
                s.labels.insert("owner".into(), "ci".into());
            },
            |r| r.labels.get("owner").map(String::as_str) == Some("ci")
        )
        .cli(&["--label", "owner=ci"])
        .embedded(|e, _| {
            e.spec.labels.insert("owner".into(), "ci".into());
        }),
    ]
}

#[derive(clap::Parser)]
struct Harness {
    #[command(subcommand)]
    command: crate::cli::machine::MachineCmd,
}

/// `machine create` with `args`, as far as its spec: the flags merged over a
/// Smolfile, exactly as the command builds it.
fn cli_spec(args: &[String]) -> Result<(CreateSpec, Caller)> {
    use clap::Parser;
    let mut argv: Vec<String> = ["smolvm", "create", "--name", "m"]
        .into_iter()
        .map(String::from)
        .collect();
    argv.extend(args.iter().cloned());
    let crate::cli::machine::MachineCmd::Create(cmd) = Harness::try_parse_from(argv)
        .map_err(|e| Error::config("parse", e.to_string()))?
        .command
    else {
        panic!("expected machine create");
    };
    let (_, spec, caller) = cmd.create_spec()?;
    Ok((spec, caller))
}

/// The spec an embedder's SDK sends for a pack: serialized over stdin to
/// `machine create --spec-stdin`, with no flags on top.
fn over_stdin(spec: CreateSpec) -> CreateSpec {
    let sent = serde_json::to_vec(&spec).unwrap();
    let received: CreateSpec = serde_json::from_slice(&sent).unwrap();
    let (no_flags, _) = cli_spec(&[]).unwrap();
    received.overlay(no_flags)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Front {
    Cli,
    Api,
    Embedded,
    Spec,
}

fn front_spec(
    case: &Case,
    front: Front,
    src: Src,
    tmp: &str,
) -> Option<Result<(CreateSpec, Caller)>> {
    let sub = |s: &str| s.replace("{tmp}", tmp);
    Some(match front {
        Front::Cli => match &case.cli {
            Cli::Flags(flags) => cli_spec(&flags.iter().map(|f| sub(f)).collect::<Vec<_>>()),
            Cli::Smolfile(contents) => {
                let path = format!("{tmp}/Smolfile");
                std::fs::write(&path, contents).unwrap();
                cli_spec(&["-s".to_string(), path])
            }
            Cli::No => return None,
        },
        Front::Api => match &case.api {
            Api::Json(body) => {
                let (mut value, cache) = body(tmp);
                value["name"] = "m".into();
                let request: crate::api::types::CreateMachineRequest =
                    serde_json::from_value(value).unwrap();
                crate::api::handlers::machines::create_spec_from_request(&request, cache)
                    .map(|spec| (spec, Caller::Api))
                    .map_err(|e| Error::config("api", format!("{e:?}")))
            }
            Api::No => return None,
        },
        Front::Embedded => match &case.embedded {
            Embedded::Set(set) => {
                let mut input = EmbeddedIn {
                    spec: MachineSpec {
                        name: "m".into(),
                        image: (src == Src::Image).then(|| IMAGE.to_string()),
                        persistent: true,
                        resources: crate::data::resources::VmResources {
                            cpus: crate::data::resources::DEFAULT_MICROVM_CPU_COUNT,
                            memory_mib: crate::data::resources::default_microvm_memory_mib(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    env: Vec::new(),
                    workdir: None,
                    user: None,
                    credentials: None,
                };
                set(&mut input, tmp);
                let EmbeddedIn {
                    spec,
                    env,
                    workdir,
                    user,
                    credentials,
                } = input;
                spec.create_spec_with(env, workdir, user, credentials.as_ref())
                    .map(|create| {
                        let mut create = create;
                        if src != Src::Image {
                            // A machine spec always carries resources; an SDK
                            // sends a pack only the ones its caller set.
                            if case.field != "cpus" {
                                create.cpus = None;
                            }
                            if case.field != "mem" {
                                create.mem = None;
                            }
                            create = over_stdin(create);
                        }
                        (create, Caller::Embedded)
                    })
            }
            Embedded::No => return None,
        },
        Front::Spec => {
            let mut spec = CreateSpec::default();
            (case.spec)(&mut spec, tmp);
            Ok((over_stdin(spec), Caller::Embedded))
        }
    })
}

/// A checkpoint whose network captured one `gh` binding.
fn credentialed_checkpoint_manifest() -> PackManifest {
    let mut manifest = checkpoint_manifest();
    let network = manifest
        .checkpoint
        .as_mut()
        .and_then(|c| c.network.as_mut())
        .unwrap();
    network.credential_policy = Some(policy("GH_TOKEN"));
    network.credential_placeholders =
        BTreeMap::from([("gh".to_string(), "SMOL_PLACEHOLDER_GH_1".to_string())]);
    manifest
}

/// Extra CA roots from any caller are checked: garbage and private keys are
/// refused with the reason, certificates are stored re-encoded.
#[test]
fn extra_ca_roots_are_validated_for_every_caller() {
    let tmp = tempfile::tempdir().unwrap();
    write_roots_pem(tmp.path());
    let good = roots_pem(tmp.path().to_str().unwrap());
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    for caller in [Caller::Cli, Caller::Api, Caller::Embedded] {
        let resolve_with = |pem: &str| {
            resolve(
                SpecSource::Image(IMAGE),
                CreateSpec {
                    extra_ca_roots: Some(pem.to_string()),
                    ..CreateSpec::default()
                },
                caller,
            )
            .and_then(|spec| spec.to_record("m"))
        };
        let error = resolve_with("not pem").unwrap_err().to_string();
        assert!(error.contains("no PEM certificate"), "{caller:?}: {error}");
        let error = resolve_with(&format!("{good}{key}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("private key"), "{caller:?}: {error}");
        let record = resolve_with(&format!("comment\n{good}")).unwrap();
        assert_eq!(record.operator_ca_roots, caller == Caller::Cli);
        let stored = record.extra_ca_roots.unwrap();
        assert!(stored.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(!stored.contains("comment"));
    }
}

/// A checkpoint whose guest had the extra roots mount restores with it, empty
/// or with the roots the user names again (they never travel); one captured
/// without it refuses roots, since the guest resumes with its devices.
#[test]
fn a_restore_keeps_the_extra_roots_mount_its_guest_had() {
    let tmp = tempfile::tempdir().unwrap();
    write_roots_pem(tmp.path());
    let pem = roots_pem(tmp.path().to_str().unwrap());
    let mut with_mount = checkpoint_manifest();
    with_mount
        .checkpoint
        .as_mut()
        .unwrap()
        .settings
        .extra_ca_roots_mount = true;
    let restore = |manifest: &PackManifest, roots: Option<String>| {
        resolve(
            SpecSource::from_manifest(manifest),
            CreateSpec {
                extra_ca_roots: roots,
                ..CreateSpec::default()
            },
            Caller::Cli,
        )
        .and_then(|spec| spec.to_record("m"))
    };

    let empty = restore(&with_mount, None).unwrap();
    assert!(empty.extra_ca_roots_mount && empty.extra_ca_roots.is_none());
    let named = restore(&with_mount, Some(pem.clone())).unwrap();
    assert!(named.extra_ca_roots_mount && named.extra_ca_roots.is_some());

    let without = checkpoint_manifest();
    let plain = restore(&without, None).unwrap();
    assert!(!plain.extra_ca_roots_mount);
    let error = restore(&without, Some(pem)).unwrap_err().to_string();
    assert!(error.contains("captured without them"), "{error}");
}

/// A checkpoint records whether its guest had the extra roots mount, never the roots.
#[test]
fn a_checkpoint_records_the_extra_roots_mount_not_the_roots() {
    let mut record = VmRecord::new("m".into(), 1, 128, vec![], vec![], false);
    assert!(!crate::portable_checkpoint::test_checkpoint_settings(&record).extra_ca_roots_mount);
    record.extra_ca_roots = Some("roots".into());
    let settings = crate::portable_checkpoint::test_checkpoint_settings(&record);
    assert!(settings.extra_ca_roots_mount);
    assert!(!serde_json::to_string(&settings)
        .unwrap()
        .contains("roots\""));
    record.extra_ca_roots = None;
    record.extra_ca_roots_mount = true;
    assert!(crate::portable_checkpoint::test_checkpoint_settings(&record).extra_ca_roots_mount);
}

/// A checkpoint's bindings read this host's environment only when the CLI
/// user names each one exactly as captured; the guest keeps its placeholders.
#[test]
fn a_cli_restore_reauthorizes_the_checkpoints_own_bindings_and_nothing_else() {
    let manifest = credentialed_checkpoint_manifest();
    let restore = |credentials: Option<CredentialPolicy>, caller: Caller| {
        resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                credentials,
                ..CreateSpec::default()
            },
            caller,
        )
        .and_then(|spec| spec.to_record("m"))
    };

    // Without the flag the bindings stay supplied-only, as before.
    let silent = restore(None, Caller::Cli).unwrap();
    assert!(silent.credentials_supplied_by_api);

    // The same binding, named from the CLI, reads this host's environment.
    let reauthorized = restore(Some(policy("GH_TOKEN")), Caller::Cli).unwrap();
    assert!(!reauthorized.credentials_supplied_by_api);
    assert_eq!(
        reauthorized
            .credential_placeholders
            .get("gh")
            .map(String::as_str),
        Some("SMOL_PLACEHOLDER_GH_1"),
        "the guest's placeholders are kept"
    );

    // A different variable, an extra host, or another binding is refused.
    let mut other_host = policy("GH_TOKEN");
    other_host.credentials[0]
        .allowed_hosts
        .push("attacker.example".into());
    let mut other_name = policy("GH_TOKEN");
    other_name.credentials[0].name = "other".into();
    for (requested, why) in [
        (
            policy("AWS_SECRET_ACCESS_KEY"),
            "was captured as gh=gh_token@api.github.com",
        ),
        (other_host, "was captured as gh=gh_token@api.github.com"),
        (other_name, "no binding named 'other'"),
    ] {
        let error = restore(Some(requested), Caller::Cli)
            .unwrap_err()
            .to_string();
        assert!(error.to_lowercase().contains(why), "{error}");
    }

    // Naming only some of the captured bindings is refused.
    let mut two = credentialed_checkpoint_manifest();
    let network = two
        .checkpoint
        .as_mut()
        .and_then(|c| c.network.as_mut())
        .unwrap();
    let mut npm = policy("NPM_TOKEN").credentials.remove(0);
    npm.name = "npm".into();
    network
        .credential_policy
        .as_mut()
        .unwrap()
        .credentials
        .push(npm);
    network
        .credential_placeholders
        .insert("npm".into(), "SMOL_PLACEHOLDER_NPM_2".into());
    let error = resolve(
        SpecSource::from_manifest(&two),
        CreateSpec {
            credentials: Some(policy("GH_TOKEN")),
            ..CreateSpec::default()
        },
        Caller::Cli,
    )
    .and_then(|spec| spec.to_record("m"))
    .unwrap_err()
    .to_string();
    assert!(error.contains("binding 'npm'"), "{error}");

    // An API or SDK caller never gets this host's environment.
    for caller in [Caller::Api, Caller::Embedded] {
        let error = restore(Some(policy("GH_TOKEN")), caller)
            .unwrap_err()
            .to_string();
        assert!(error.contains("credential bindings"), "{caller:?}: {error}");
    }
}

/// Every option, on every creation path (`machine create` flags and
/// Smolfile, the serve API's create request, the embedded runtime the SDKs
/// drive, and the spec an SDK sends for a pack), from every source (an
/// image, a pack, a live checkpoint): the record carries it, or the path
/// refuses it with an error naming it. A path that has no way to set an
/// option is listed as such in the case.
#[test]
fn every_option_is_applied_or_refused_on_every_path() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp_path = tmp.path().to_str().unwrap().to_string();
    std::fs::write(tmp.path().join("file"), b"disk").unwrap();
    write_roots_pem(tmp.path());
    let mut checked = 0;
    let mut table = Vec::new();
    for case in cases() {
        // The check must tell the option apart from a machine without it.
        let baseline = fresh(CreateSpec::default(), Src::Image);
        assert!(
            !(case.applied)(&baseline),
            "{}: the check passes without the option",
            case.field
        );
        let mut row = vec![case.field.to_string()];
        for front in [Front::Cli, Front::Api, Front::Embedded, Front::Spec] {
            for src in SOURCES {
                let Some(spec) = front_spec(&case, front, src, &tmp_path) else {
                    row.push("-".into());
                    continue;
                };
                let expected = match (front, case.api_outcome) {
                    (Front::Api, Some(outcome)) => outcome,
                    _ if src == Src::Checkpoint => case.checkpoint,
                    _ => case.fresh,
                };
                let result = spec.and_then(|(spec, caller)| resolve_from(src, spec, caller));
                let at = format!("{} via {front:?} from {src:?}", case.field);
                row.push(match expected {
                    Applied => "applied".into(),
                    Refused(_) => "refused".into(),
                });
                match (expected, result) {
                    (Applied, Ok(record)) => {
                        assert!((case.applied)(&record), "{at}: dropped")
                    }
                    (Refused(why), Err(error)) => {
                        let message = error.to_string().to_lowercase();
                        assert!(message.contains(why), "{at}: refused with {message:?}");
                    }
                    (Applied, Err(error)) => panic!("{at}: refused: {error}"),
                    (Refused(why), Ok(_)) => panic!("{at}: applied, expected a refusal ({why})"),
                }
                checked += 1;
            }
        }
        table.push(row);
    }
    // `SMOLVM_PRINT_PARITY=1 cargo test every_option -- --nocapture` prints
    // the matrix: option, then CLI, API, embedded and spec paths, each from an
    // image, a pack and a checkpoint (`-`: the path has no way to set it).
    if std::env::var_os("SMOLVM_PRINT_PARITY").is_some() {
        for row in &table {
            println!("{}", row.join("\t"));
        }
    }
    assert!(checked > 300, "only {checked} cells checked");
}

/// Every record field is either written from the spec or named as state a
/// path owns; [`ResolvedSpec::to_record`] builds the record with a literal,
/// so a new field fails to compile there until it is decided.
#[test]
fn the_record_carries_every_resolved_setting() {
    let record = fresh(
        CreateSpec {
            labels: [("a".to_string(), "b".to_string())].into(),
            ..Default::default()
        },
        Src::Image,
    );
    assert_eq!(record.name, "m");
    assert_eq!(record.state, crate::config::RecordState::Created);
    assert_eq!(record.labels["a"], "b");
}

// `machine create --allow-host` stores the name, not the addresses it resolved
// to, so removing the name later, also from a running machine, leaves none of
// them allowed, while an --allow-cidr stays (#2487).
#[test]
fn a_cli_allowed_host_leaves_no_addresses_behind_when_it_is_removed() {
    let (spec, caller) = cli_spec(&[
        "--allow-host".into(),
        "198.51.100.7".into(),
        "--allow-cidr".into(),
        "192.0.2.0/24".into(),
    ])
    .unwrap();
    let record = resolve_from(Src::Image, spec, caller).unwrap();
    let explicit = Some(vec!["192.0.2.0/24".to_string()]);
    assert_eq!(record.allowed_cidrs, explicit);
    assert_eq!(
        record.dns_filter_hosts,
        Some(vec!["198.51.100.7".to_string()])
    );

    let removed = record
        .updated_egress(&crate::config::EgressUpdate {
            remove_allow_hosts: vec!["198.51.100.7".into()],
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(removed.allowed_cidrs, explicit);
    assert_eq!(removed.dns_filter_hosts, None);
    // The running machine takes the same list: `apply_live_egress_policy`
    // sends it the record's CIDRs and hosts.
    record.check_live_egress(&removed).unwrap();
}

// A checkpoint restored with `--allow-host` alone keeps none of the CIDRs it
// captured, as when the name's addresses were stored as CIDRs.
#[test]
fn a_cli_allowed_host_replaces_a_checkpoints_captured_cidrs() {
    use clap::Parser;
    let argv = [
        "smolvm",
        "create",
        "--name",
        "m",
        "--allow-host",
        "198.51.100.7",
    ];
    let crate::cli::machine::MachineCmd::Create(cmd) =
        Harness::try_parse_from(argv).unwrap().command
    else {
        panic!("expected machine create");
    };
    let (_, spec, caller) = cmd.create_spec().unwrap();
    let mut manifest = checkpoint_manifest();
    let network = manifest
        .checkpoint
        .as_mut()
        .unwrap()
        .network
        .as_mut()
        .unwrap();
    network.allowed_cidrs = Some(vec!["192.0.2.0/24".into()]);
    let record = resolve(
        SpecSource::from_manifest(&manifest),
        cmd.artifact_spec(spec),
        caller,
    )
    .unwrap()
    .to_record("m")
    .unwrap();
    assert_eq!(record.allowed_cidrs, Some(vec![]));
    assert_eq!(
        record.dns_filter_hosts,
        Some(vec!["198.51.100.7".to_string()])
    );
}

// Explicit policy must be resolved before any caller publishes a machine.
#[test]
fn explicit_egress_replaces_inherited_policy_in_the_first_record() {
    use crate::data::network::EgressPolicy;
    let mut manifest = pack_manifest();
    manifest.network = true;
    manifest.allowed_cidrs = Some(vec!["198.51.100.1/32".into()]);
    manifest.dns_filter_hosts = Some(vec!["old.test".into()]);
    manifest.egress_rules = crate::cli::vm_common::deny_cidr_rules(&["10.0.0.0/8".into()]);
    for policy in [
        EgressPolicy::default(),
        EgressPolicy::allow_all(),
        EgressPolicy::deny_all(),
        EgressPolicy::hosts(["only.test", "*.sub.test"]),
    ] {
        let spec = CreateSpec {
            egress: Some(policy.clone()),
            ..Default::default()
        };
        // The bundled CLI receives the canonical spec over stdin.
        let spec = serde_json::from_slice(&serde_json::to_vec(&spec).unwrap()).unwrap();
        let record = resolve(SpecSource::Pack(&manifest), spec, Caller::Embedded)
            .unwrap()
            .to_record("atomic-policy")
            .unwrap();
        let mut expected = resolve(
            SpecSource::Pack(&manifest),
            CreateSpec::default(),
            Caller::Embedded,
        )
        .unwrap()
        .to_record("atomic-policy")
        .unwrap();
        expected.apply_egress_policy(&policy).unwrap();
        assert_eq!(record.network, expected.network);
        assert_eq!(record.allowed_cidrs, expected.allowed_cidrs);
        assert_eq!(record.dns_filter_hosts, expected.dns_filter_hosts);
        assert_eq!(record.egress_rules, expected.egress_rules);
        assert_eq!(record.launch_network_plan(), expected.launch_network_plan());
    }
}

#[test]
fn explicit_egress_is_replaced_as_a_unit_when_specs_are_overlaid() {
    use crate::data::network::EgressPolicy;
    let base = CreateSpec {
        egress: Some(EgressPolicy::hosts(["old.test"])),
        ..Default::default()
    };
    assert_eq!(
        base.clone().overlay(CreateSpec::default()).egress,
        base.egress
    );
    let top = CreateSpec {
        egress: Some(EgressPolicy::default()),
        ..Default::default()
    };
    assert_eq!(base.overlay(top).egress, Some(EgressPolicy::default()));
}

#[test]
fn enforcing_sni_needs_an_allow_host_list_to_enforce() {
    let spec = |allowed_hosts, allowed_cidrs| CreateSpec {
        enforce_sni: true,
        allowed_hosts,
        allowed_cidrs,
        ..Default::default()
    };
    for src in SOURCES {
        // With no names listed there is nothing to enforce, so refuse instead
        // of letting the flag silently do nothing. An allow-CIDR list is not a
        // list of names.
        for (hosts, cidrs) in [
            (None, None),
            (Some(vec![]), None),
            (None, Some(vec!["10.0.0.0/8".into()])),
        ] {
            let error = refusal(spec(hosts, cidrs), src);
            assert!(error.contains("--enforce-sni"), "{src:?}: {error}");
        }
        let record = fresh(spec(Some(vec!["example.com".into()]), None), src);
        assert!(record.enforce_sni, "{src:?}");
    }
}

#[test]
fn explicit_egress_rejects_invalid_hosts_cidrs_and_unenforceable_backends() {
    use crate::data::network::EgressPolicy;
    for policy in [
        EgressPolicy::hosts(["https://bad.test/path"]),
        EgressPolicy {
            network: true,
            cidrs: vec!["invalid".into()],
            hosts: vec![],
        },
    ] {
        for src in SOURCES {
            assert!(refusal(
                CreateSpec {
                    egress: Some(policy.clone()),
                    ..Default::default()
                },
                src
            )
            .contains("egress policy"));
        }
    }
    let error = refusal(
        CreateSpec {
            egress: Some(EgressPolicy::hosts(["only.test"])),
            network_backend: Some(NetworkBackend::Tsi),
            ..Default::default()
        },
        Src::Pack,
    );
    assert!(error.contains("TSI"), "{error}");
}

#[test]
fn explicit_egress_preserves_checkpoint_topology_even_without_lineage() {
    use crate::data::network::EgressPolicy;
    let mut manifest = checkpoint_manifest();
    let checkpoint = manifest.checkpoint.as_mut().unwrap();
    checkpoint.lineage = None;
    checkpoint.network.as_mut().unwrap().ports.clear();
    for policy in [EgressPolicy::deny_all(), EgressPolicy::hosts(["only.test"])] {
        let record = resolve(
            SpecSource::from_manifest(&manifest),
            CreateSpec {
                egress: Some(policy),
                ..Default::default()
            },
            Caller::Embedded,
        )
        .unwrap()
        .to_record("restored")
        .unwrap();
        assert_eq!(
            record.launch_network_plan().backend,
            crate::network::EffectiveNetworkBackend::VirtioNet
        );
    }
    let error = resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec {
            egress: Some(EgressPolicy::default()),
            ..Default::default()
        },
        Caller::Embedded,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("checkpoint's network backend"), "{error}");
}

#[test]
fn explicit_egress_cannot_silently_reenable_outbound_access() {
    use crate::data::network::EgressPolicy;
    for mut spec in [
        CreateSpec {
            block_private: Some(vec![]),
            ..Default::default()
        },
        CreateSpec {
            guest_subnet: Some("192.168.90.0/24".into()),
            ..Default::default()
        },
        CreateSpec {
            network_name: Some("private".into()),
            ..Default::default()
        },
        CreateSpec {
            credentials: Some(policy("GH_TOKEN")),
            ..Default::default()
        },
    ] {
        spec.egress = Some(EgressPolicy::default());
        let error = refusal(spec, Src::Pack);
        assert!(error.contains("require outbound networking"), "{error}");
    }
}

#[test]
fn explicit_egress_keeps_credential_reachability_and_host_source_checks() {
    use crate::data::network::EgressPolicy;
    let error = refusal(
        CreateSpec {
            credentials: Some(policy("GH_TOKEN")),
            egress: Some(EgressPolicy::hosts(["unrelated.test"])),
            ..Default::default()
        },
        Src::Pack,
    );
    assert!(error.contains("api.github.com"), "{error}");
    let mut credentials = policy("GH_TOKEN");
    credentials.credentials[0].environment_variable.clear();
    let error = refusal(
        CreateSpec {
            credentials: Some(credentials),
            egress: Some(EgressPolicy::hosts(["api.github.com"])),
            ..Default::default()
        },
        Src::Pack,
    );
    assert!(
        error.contains("source") || error.contains("environment"),
        "{error}"
    );
}

#[test]
fn a_request_can_enforce_names_over_a_packs_allow_list() {
    let mut manifest = pack_manifest();
    manifest.dns_filter_hosts = Some(vec!["old.test".into()]);
    for caller in [Caller::Cli, Caller::Embedded] {
        let make = |hosts: Option<&str>, cidr: Option<&str>| {
            let spec = CreateSpec {
                enforce_sni: true,
                allowed_hosts: hosts.map(|host| vec![host.into()]),
                allowed_cidrs: cidr.map(|cidr| vec![cidr.into()]),
                ..Default::default()
            };
            resolve(SpecSource::Pack(&manifest), spec, caller).and_then(|spec| spec.to_record("m"))
        };
        // Over the pack's own hosts, or over other names that replace them.
        for (hosts, want) in [(None, "old.test"), (Some("new.test"), "new.test")] {
            let record = make(hosts, None).unwrap();
            assert!(record.enforce_sni, "{caller:?}");
            assert_eq!(record.dns_filter_hosts, Some(vec![want.into()]));
        }
        // Addresses in their place leave nothing to enforce, so it is refused.
        let error = make(None, Some("10.0.0.0/8")).unwrap_err().to_string();
        assert!(error.contains("--enforce-sni"), "{caller:?}: {error}");
    }
}

#[test]
fn packed_private_network_restrictions_survive_import_and_cli_overrides() {
    let mut manifest = pack_manifest();
    manifest.block_private = Some(vec!["192.168.1.0/24".into()]);
    manifest.allowed_cidrs = Some(vec!["198.51.100.1/32".into()]);
    manifest.dns_filter_hosts = Some(vec!["old.test".into()]);
    manifest.egress_rules = crate::cli::vm_common::deny_cidr_rules(&["10.0.0.0/8".into()]);
    let extra_rules = crate::cli::vm_common::deny_cidr_rules(&["172.16.0.0/12".into()]);
    let packed = crate::pack_export::validated_manifest_egress(&manifest)
        .unwrap()
        .with_cli_overrides(None, None, None, false, extra_rules.clone());
    assert_eq!(packed.allowed_cidrs, manifest.allowed_cidrs);
    assert_eq!(packed.dns_filter_hosts, manifest.dns_filter_hosts);
    assert_eq!(packed.block_private, Some(vec![]));
    assert_eq!(packed.egress_rules.len(), 2);
    assert_eq!(
        packed.egress_rules[0].cidr.as_deref(),
        Some("172.16.0.0/12")
    );
    let record = resolve(
        SpecSource::Pack(&manifest),
        CreateSpec {
            egress_rules: extra_rules,
            ..Default::default()
        },
        Caller::Cli,
    )
    .unwrap()
    .to_record("scoped")
    .unwrap();
    assert!(record.network);
    assert_eq!(record.block_private, packed.block_private);
    assert_eq!(record.allowed_cidrs, packed.allowed_cidrs);
    assert_eq!(record.dns_filter_hosts, packed.dns_filter_hosts);
    assert_eq!(record.egress_rules, packed.egress_rules);
    manifest.block_private = Some(vec!["not-a-cidr".into()]);
    assert!(resolve(
        SpecSource::Pack(&manifest),
        CreateSpec::default(),
        Caller::Cli
    )
    .is_err());
}

#[test]
fn an_image_reference_that_is_a_pack_gets_only_what_the_caller_asks_for() {
    let mut manifest = pack_manifest();
    manifest.network = true;
    manifest.gpu = true;
    manifest.block_private = Some(vec!["10.0.0.0/8".into()]);
    manifest.allowed_cidrs = Some(vec!["198.51.100.1/32".into()]);
    manifest.egress_rules = vec![
        smolvm_protocol::EgressRule {
            transport: None,
            cidr: Some("198.51.100.7/32".into()),
            ports: None,
            action: smolvm_protocol::RuleAction::Deny,
        },
        smolvm_protocol::EgressRule {
            transport: Some(smolvm_protocol::FlowTransport::Udp),
            cidr: Some("192.0.2.1/32".into()),
            ports: None,
            action: smolvm_protocol::RuleAction::Allow,
        },
    ];
    for caller in [Caller::Cli, Caller::Api] {
        let record = |spec| {
            resolve(SpecSource::ImageReference(&manifest), spec, caller)
                .unwrap()
                .to_record("m")
                .unwrap()
        };
        let plain = record(CreateSpec::default());
        assert!(!plain.network, "{caller:?}");
        assert!(!plain.launch_network_plan().outbound, "{caller:?}");
        assert_eq!(plain.gpu, None, "{caller:?}");
        assert_eq!(plain.image.as_deref(), Some(PACKED_IMAGE));

        let asked = record(CreateSpec {
            net: true,
            gpu: true,
            ..Default::default()
        });
        assert!(asked.network, "{caller:?}");
        assert_eq!(asked.gpu, Some(true), "{caller:?}");
        // The pack still limits the network it is given, and widens nothing.
        assert_eq!(asked.allowed_cidrs, manifest.allowed_cidrs);
        assert_eq!(asked.block_private, Some(vec![]));
        assert_eq!(asked.egress_rules, manifest.egress_rules[..1]);

        // The same pack named as a pack is unchanged.
        let named = resolve(SpecSource::Pack(&manifest), CreateSpec::default(), caller)
            .unwrap()
            .to_record("m")
            .unwrap();
        assert!(named.network);
        assert_eq!(named.gpu, Some(true));
    }
}

#[test]
fn an_image_reference_that_is_a_networked_checkpoint_needs_net() {
    let mut manifest = checkpoint_manifest();
    let network = &mut manifest.checkpoint.as_mut().unwrap().network;
    network.get_or_insert_with(Default::default).enabled = true;
    let source = SpecSource::ImageReference(&manifest);
    let error = resolve(source, CreateSpec::default(), Caller::Cli).unwrap_err();
    assert!(error.to_string().contains("--net"), "{error}");
    let net = CreateSpec {
        net: true,
        ..Default::default()
    };
    assert!(resolve(source, net, Caller::Cli).is_ok());
    assert!(resolve(
        SpecSource::from_manifest(&manifest),
        CreateSpec::default(),
        Caller::Cli
    )
    .is_ok());
}
