//! The oldest engine that can continue a saved machine.
//!
//! An engine skips manifest fields it does not know, so an older one can read a
//! newer checkpoint and still get it wrong: it would, say, forget a mounted
//! bucket. The engine that saves therefore records which release first
//! understood everything the checkpoint uses, and whoever picks an engine to
//! continue it compares against that instead of the version that saved it.
//!
//! Every field is named below, with no `..`, so a new one does not compile until
//! it is given a release here.

use crate::format::{
    CheckpointAsset, CheckpointBase, CheckpointCacheDisk, CheckpointClock, CheckpointDisk,
    CheckpointGeneration, CheckpointHostImage, CheckpointHostMount, CheckpointLineage,
    CheckpointNetwork, CheckpointPackedLayers, CheckpointRemoteVolume, CheckpointSettings,
    CheckpointVolume, CheckpointWorkload, PortableCheckpointManifest,
};

/// An engine release, `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EngineRelease(pub u32, pub u32, pub u32);

impl std::fmt::Display for EngineRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The oldest engine that continues what this one saves when the machine uses
/// nothing newer. `scripts/check-older-engines.py` proves it for each release:
/// raise it when a change to the saved state makes that check fail.
pub const OLDEST_ENGINE: EngineRelease = EngineRelease(1, 38, 0);

/// First to find a paused machine's memory beside its file.
const MEMORY_KEPT_BESIDE: EngineRelease = EngineRelease(1, 39, 0);
/// First to give a restored machine its named volumes.
const VOLUMES: EngineRelease = EngineRelease(1, 39, 1);
/// First to check that a paused machine's volume was not attached since.
const VOLUME_HANDOFF: EngineRelease = EngineRelease(1, 44, 1);
/// First to keep mounted buckets and filesystems.
const REMOTE_VOLUMES: EngineRelease = EngineRelease(1, 46, 2);

impl PortableCheckpointManifest {
    /// The oldest engine that continues this checkpoint.
    pub fn oldest_engine(&self) -> EngineRelease {
        let Self {
            memory_kept_beside,
            volumes,
            remote_volumes,
            // Checked by a restore itself: an engine refuses values it does not know.
            version: _,
            runtime_abi: _,
            host_platform: _,
            cpu_contract: _,
            device_profile: _,
            payload: _,
            // Known to OLDEST_ENGINE.
            cpus: _,
            memory_mib: _,
            gpu_window_mib: _,
            storage_gib: _,
            overlay_gib: _,
            disk_durability: _,
            state: _,
            memory: _,
            layout: _,
            disks: _,
            workload: _,
            network: _,
            host_mounts: _,
            packed_layers: _,
            host_image: _,
            lineage: _,
            history: _,
            base: _,
            credential_ca: _,
            clock: _,
            guest_cpu_features: _,
            cache_disk: _,
            nested_virt: _,
            settings: _,
            agent_rootfs_digest: _,
        } = self;
        let mut oldest = OLDEST_ENGINE;
        if *memory_kept_beside {
            oldest = oldest.max(MEMORY_KEPT_BESIDE);
        }
        for volume in volumes {
            oldest = oldest.max(volume.oldest_engine());
        }
        if !remote_volumes.is_empty() {
            oldest = oldest.max(REMOTE_VOLUMES);
        }
        oldest
    }
}

impl CheckpointVolume {
    fn oldest_engine(&self) -> EngineRelease {
        let Self {
            handoff,
            name: _,
            snapshot: _,
            target: _,
            read_only: _,
            filesystem: _,
            moves: _,
        } = self;
        if handoff.is_some() {
            VOLUME_HANDOFF
        } else {
            VOLUMES
        }
    }
}

/// The oldest engine that will continue a machine with these mounts once it is
/// saved, for asking before saving it. `paused` says it is to be saved by
/// pausing it, which records more about its volumes.
pub fn oldest_engine_for(volumes: bool, remote_volumes: bool, paused: bool) -> EngineRelease {
    let mut oldest = OLDEST_ENGINE;
    if volumes {
        oldest = oldest.max(if paused { VOLUME_HANDOFF } else { VOLUMES });
    }
    if remote_volumes {
        oldest = oldest.max(REMOTE_VOLUMES);
    }
    oldest
}

/// Everything in the parts a checkpoint is made of that OLDEST_ENGINE knows. A
/// field added to one of them stops this compiling: give it a release above,
/// and name it here.
#[allow(dead_code, clippy::too_many_arguments)]
fn known_to_oldest_engine(
    CheckpointAsset {
        path: _,
        size: _,
        sha256: _,
    }: CheckpointAsset,
    CheckpointBase {
        id: _,
        index_sha256: _,
    }: CheckpointBase,
    CheckpointCacheDisk {
        base: _,
        sha256: _,
        mount_path: _,
        slot: _,
        slot_bytes: _,
    }: CheckpointCacheDisk,
    CheckpointClock {
        counter_hz: _,
        follows_counter_rate: _,
    }: CheckpointClock,
    CheckpointDisk { role: _, files: _ }: CheckpointDisk,
    CheckpointGeneration {
        lineage: _,
        data_bytes: _,
    }: CheckpointGeneration,
    CheckpointHostImage {
        reference: _,
        config_digest: _,
        archive_size: _,
        archive_mtime: _,
        archive: _,
    }: CheckpointHostImage,
    CheckpointHostMount {
        host_path: _,
        guest_path: _,
        read_only: _,
        recorded_ownership: _,
        owner: _,
    }: CheckpointHostMount,
    CheckpointLineage {
        id: _,
        parent: _,
        machine: _,
        created_at: _,
    }: CheckpointLineage,
    CheckpointNetwork {
        enabled: _,
        ports: _,
        udp_ports: _,
        backend: _,
        dns: _,
        dns_options: _,
        network_name: _,
        guest_subnet: _,
        allowed_cidrs: _,
        egress_rules: _,
        mediated_egress_required: _,
        external_interceptor_required: _,
        dns_filter_hosts: _,
        block_private: _,
        credential_policy: _,
        credential_placeholders: _,
    }: CheckpointNetwork,
    CheckpointPackedLayers {
        artifact_sha256: _,
        footer_checksum: _,
        registry_ref: _,
        dax_window_bytes: _,
    }: CheckpointPackedLayers,
    CheckpointRemoteVolume {
        source: _,
        guest_path: _,
        read_only: _,
    }: CheckpointRemoteVolume,
    CheckpointSettings {
        stop_signal: _,
        stop_timeout_secs: _,
        stop_on_exit: _,
        shm_size: _,
        health_cmd: _,
        health_interval_secs: _,
        health_timeout_secs: _,
        health_retries: _,
        health_startup_grace_secs: _,
        extra_ca_roots_mount: _,
    }: CheckpointSettings,
    CheckpointWorkload {
        image: _,
        user: _,
        overlay_owner: _,
        restart_policy: _,
        restart_max_retries: _,
        restart_max_backoff_secs: _,
    }: CheckpointWorkload,
) {
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{CheckpointCpuContract, PackManifest};

    fn checkpoint() -> PortableCheckpointManifest {
        serde_json::from_value(serde_json::json!({
            "version": 4, "runtime_abi": "abi", "host_platform": "linux/amd64",
            "cpu_contract": CheckpointCpuContract::LinuxKvmIntelPortableV1,
            "cpus": 1, "memory_mib": 512, "device_profile": "basic",
            "state": {"path": "s", "size": 1, "sha256": ""},
            "memory": {"path": "m", "size": 1, "sha256": ""},
            "layout": {"path": "l", "size": 1, "sha256": ""},
        }))
        .unwrap()
    }

    fn volume(handoff: Option<(u64, u64)>) -> CheckpointVolume {
        CheckpointVolume {
            name: "v".into(),
            snapshot: String::new(),
            target: "/v".into(),
            read_only: false,
            filesystem: "ext4".into(),
            moves: true,
            handoff,
        }
    }

    #[test]
    fn a_checkpoint_needs_the_newest_engine_any_part_of_it_needs() {
        let mut saved = checkpoint();
        assert_eq!(saved.oldest_engine(), OLDEST_ENGINE);
        saved.memory_kept_beside = true;
        assert_eq!(saved.oldest_engine(), EngineRelease(1, 39, 0));
        saved.volumes = vec![volume(None)];
        assert_eq!(saved.oldest_engine(), EngineRelease(1, 39, 1));
        saved.volumes.push(volume(Some((1, 2))));
        assert_eq!(saved.oldest_engine(), EngineRelease(1, 44, 1));
        saved.remote_volumes = vec![CheckpointRemoteVolume::default()];
        assert_eq!(saved.oldest_engine(), EngineRelease(1, 46, 2));
    }

    #[test]
    fn the_answer_before_saving_is_never_older_than_the_saved_one() {
        for paused in [false, true] {
            for volumes in [false, true] {
                for remote in [false, true] {
                    let mut saved = checkpoint();
                    if volumes {
                        saved.volumes = vec![volume(paused.then_some((1, 2)))];
                    }
                    if remote {
                        saved.remote_volumes = vec![CheckpointRemoteVolume::default()];
                    }
                    assert_eq!(
                        oldest_engine_for(volumes, remote, paused),
                        saved.oldest_engine()
                    );
                }
            }
        }
    }

    #[test]
    fn a_written_manifest_says_the_oldest_engine_whatever_changed_after_it_was_made() {
        let mut manifest =
            PackManifest::new("i".into(), "d".into(), "p".into(), "linux/amd64".into());
        let written = |m: &PackManifest| PackManifest::from_json(&m.to_json().unwrap()).unwrap();
        assert_eq!(written(&manifest).oldest_engine, None);
        manifest.checkpoint = Some(checkpoint());
        assert_eq!(written(&manifest).oldest_engine.as_deref(), Some("1.38.0"));
        let mut again = written(&manifest);
        again.checkpoint.as_mut().unwrap().remote_volumes = vec![Default::default()];
        assert_eq!(written(&again).oldest_engine.as_deref(), Some("1.46.2"));
    }
}
