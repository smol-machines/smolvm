//! Pack command for creating self-contained binaries.
//!
//! Creates a packed binary that contains:
//! - A stub executable
//! - Runtime libraries (libkrun, libkrunfw)
//! - Agent rootfs
//! - OCI image layers
//! - Configuration manifest

use clap::{Args, Subcommand};
use smolvm::agent::{AgentClient, AgentManager, LaunchFeatures, VmResources};

/// Default guest RAM for packed VMs, in MiB.
pub(crate) const PACK_DEFAULT_MEMORY_MIB: u32 = 8192;
use sha2::{Digest, Sha256};
use smolvm::config::{RecordState, SmolvmConfig};
use smolvm::platform::{Arch, Os, Platform, VmExecutor};
use smolvm::Error;
use smolvm_pack::assets::AssetCollector;
use smolvm_pack::format::PackManifest;
use smolvm_pack::packer::Packer;
use smolvm_pack::signing::sign_with_hypervisor_entitlements;
use smolvm_protocol::AgentResponse;
use std::path::PathBuf;
use tracing::{debug, info, warn};

/// Floor for the temporary pack VM's storage disk (GiB). Matches the export
/// helper's floor: a realistic image pull plus the agent rootfs needs more
/// than the 20 GiB machine default.
const PACK_VM_MIN_STORAGE_GIB: u64 = 64;

/// Multiplier on an image's compressed layer total when sizing the pack VM's
/// storage disk. Extraction inflates gzip'd layers ~3×; the rest is margin —
/// the disk is sparse, so over-sizing costs nothing on the host.
const PACK_VM_STORAGE_FACTOR: u64 = 8;

/// Where the pack VM's agent unpacks a local archive shared at `/packed_layers`:
/// the path a machine's first boot uses.
const LOCAL_ARCHIVE_ROOTFS: &str = "/storage/image-archives/packed_layers/0000_rootfs";

/// Package and run self-contained VM executables.
#[derive(Subcommand, Debug)]
pub enum PackCmd {
    /// Package an OCI image or VM snapshot into a self-contained executable
    Create(PackCreateCmd),

    /// Run a VM from a packed .smolmachine sidecar file
    Run(super::pack_run::PackRunCmd),

    /// Push a .smolmachine artifact to a registry
    Push(PackPushCmd),

    /// Pull a .smolmachine artifact from a registry
    Pull(PackPullCmd),

    /// List pulled .smolmachine artifacts and where they are stored
    #[command(alias = "ls")]
    List(PackListCmd),

    /// Inspect a .smolmachine artifact in a registry (without downloading)
    Inspect(PackInspectCmd),

    /// Clean up cached pack extractions to free disk space
    Prune(PackPruneCmd),
}

impl PackCmd {
    pub fn run(self) -> smolvm::Result<()> {
        match self {
            PackCmd::Create(cmd) => cmd.run(),
            PackCmd::Run(cmd) => cmd.run(),
            PackCmd::Push(cmd) => cmd.run(),
            PackCmd::Pull(cmd) => cmd.run(),
            PackCmd::List(cmd) => cmd.run(),
            PackCmd::Inspect(cmd) => cmd.run(),
            PackCmd::Prune(cmd) => cmd.run(),
        }
    }
}

/// Read the requirements of a portable source without interrupting it.
#[derive(Args, Debug)]
pub struct CheckpointRequirementsCmd {
    /// Running machine whose transfer requirements should be inspected.
    #[arg(long, value_name = "NAME")]
    pub name: String,
}

impl CheckpointRequirementsCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let requirements = smolvm::portable_checkpoint::capture_requirements(&self.name)?;
        println!(
            "{}",
            serde_json::to_string(&requirements).map_err(std::io::Error::other)?
        );
        Ok(())
    }
}

/// Persist one running machine, including RAM and execution state, as a
/// portable `.checkpoint` file.
#[derive(Args, Debug)]
pub struct CheckpointCmd {
    /// Running machine to checkpoint.
    #[arg(
        short = 'n',
        long,
        value_name = "NAME",
        required_unless_present = "export_from",
        conflicts_with = "export_from"
    )]
    pub name: Option<String>,

    /// Export a stored checkpoint directory as one portable file.
    #[arg(long, value_name = "CHECKPOINT", conflicts_with = "store")]
    pub export_from: Option<PathBuf>,
    /// With --export-from: which generation to export — `~N` (N back along
    /// the history, `~0` is the checkpoint itself), a generation id, or an id
    /// prefix. Quote `~N` in zsh, e.g. `--at '~1'`. See `machine checkpoint-log`.
    #[arg(long, value_name = "GENERATION", requires = "export_from")]
    pub at: Option<String>,
    /// How many earlier generations to carry: with --store, the new checkpoint
    /// retains them so any can be restored from it alone; with --export-from,
    /// the exported file carries them (0 exports one generation in the classic
    /// layout readable by older runtimes). Unchanged chunks are shared either
    /// way, so history costs only the differences.
    #[arg(long, value_name = "N", default_value_t = smolvm::portable_checkpoint::DEFAULT_HISTORY)]
    pub history: usize,

    /// Reuse unchanged chunks here; output becomes a self-contained directory
    /// on the same filesystem (copy the whole directory to move it).
    #[arg(long, value_name = "DIR")]
    pub store: Option<PathBuf>,

    /// Destination `.checkpoint` file (directory with --store).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: PathBuf,

    /// Directory under which large temporary checkpoint assets are staged.
    #[arg(long = "staging-dir", value_name = "DIR", conflicts_with = "store")]
    pub staging_dir: Option<PathBuf>,
    /// Keep host directory mounts in the checkpoint (their contents are not
    /// included). Restore at the same host paths, or transfer the contents and
    /// use `machine create --from CHECKPOINT -v NEW_HOST:GUEST[:ro|:rw]`.
    #[arg(long = "host-mounts")]
    pub host_mounts: bool,

    /// Path to library directory containing libkrun and libkrunfw.
    #[arg(long, value_name = "DIR", hide = true)]
    pub lib_dir: Option<PathBuf>,

    /// Path to agent rootfs directory.
    #[arg(long, value_name = "DIR", hide = true)]
    pub rootfs_dir: Option<PathBuf>,

    #[command(flatten, next_help_heading = "Network")]
    pub proxy_opts: crate::cli::proxy_opts::ProxyOpts,
}

impl CheckpointCmd {
    /// Capture and package a live machine at one RAM/disk consistency boundary.
    pub fn run(self) -> smolvm::Result<()> {
        if let Some(source) = self.export_from {
            let (bytes, carried) = smolvm::portable_checkpoint::export_checkpoint(
                &source,
                self.at.as_deref(),
                self.history,
                &self.output,
            )?;
            println!(
                "Exported checkpoint to {} ({} MiB{})",
                self.output.display(),
                bytes / (1024 * 1024),
                if carried > 0 {
                    format!(", carrying {carried} earlier generation(s)")
                } else {
                    String::new()
                }
            );
            return Ok(());
        }
        let name = self
            .name
            .ok_or_else(|| smolvm::Error::config("checkpoint", "--name is required"))?;
        let result = smolvm::portable_checkpoint::capture_to_path_with_history(
            &name,
            &self.output,
            &smolvm::portable_checkpoint::CaptureOptions {
                prepared_cache_budget_bytes: None,
                host_mounts: self.host_mounts,
                store_dir: self.store.clone(),
                staging_dir: self.staging_dir,
                lib_dir: self.lib_dir,
                rootfs_dir: self.rootfs_dir,
            },
            self.history,
        )?;
        println!(
            "Source resumed after {:.3}s; packaging continued in the background",
            result.source_pause.as_secs_f64()
        );
        println!(
            "Checkpointed '{}' to {} ({} MiB written, {:.3}s total, {:.3}s source pause)",
            name,
            self.output.display(),
            result.size_bytes / (1024 * 1024),
            result.elapsed.as_secs_f64(),
            result.source_pause.as_secs_f64()
        );
        if self.store.is_some() {
            println!(
                "Reused {} MiB from existing checkpoint objects",
                result.reused_bytes / (1024 * 1024)
            );
        }
        Ok(())
    }
}

/// Show the history a checkpoint carries, or every checkpoint a store knows.
#[derive(Args, Debug)]
pub struct CheckpointLogCmd {
    /// A stored checkpoint directory: lists its own generation and every
    /// earlier one it retains, newest first.
    #[arg(
        value_name = "CHECKPOINT",
        required_unless_present = "store",
        conflicts_with = "store"
    )]
    pub checkpoint: Option<PathBuf>,
    /// A checkpoint store: lists every checkpoint published into it, oldest
    /// first, with its parent.
    #[arg(long, value_name = "DIR")]
    pub store: Option<PathBuf>,
    /// Only checkpoints of this machine (with --store).
    #[arg(long, value_name = "NAME", requires = "store")]
    pub machine: Option<String>,
}

impl CheckpointLogCmd {
    pub fn run(self) -> smolvm::Result<()> {
        if let Some(store) = self.store {
            let records = smolvm::checkpoint_store::list_lineage(&store).map_err(|e| {
                smolvm::Error::agent("read checkpoint store lineage", e.to_string())
            })?;
            let mut shown = 0;
            for record in records.iter().filter(|r| {
                self.machine
                    .as_deref()
                    .is_none_or(|m| m == record_machine(r))
            }) {
                let present = if std::path::Path::new(&record.path).is_dir() {
                    ""
                } else {
                    "  (directory removed)"
                };
                println!(
                    "{}  {}  {:<20}  parent {}  {}{}",
                    &record.id[..12],
                    record.created_at,
                    record.machine,
                    record
                        .parent
                        .as_deref()
                        .map_or("-".to_string(), |p| p[..12].to_string()),
                    record.path,
                    present
                );
                shown += 1;
            }
            if shown == 0 {
                println!("no checkpoints recorded in {}", store.display());
            }
            return Ok(());
        }
        let checkpoint = self
            .checkpoint
            .expect("clap requires a checkpoint or --store");
        let generations = if checkpoint.is_file() {
            // Files describe their history in the manifest; no unpacking needed.
            let manifest = smolvm_pack::packer::read_manifest_from_sidecar(&checkpoint)
                .map_err(|e| smolvm::Error::agent("read checkpoint manifest", e.to_string()))?;
            let checkpoint_manifest = manifest.checkpoint.ok_or_else(|| {
                smolvm::Error::config("checkpoint-log", "not a checkpoint artifact")
            })?;
            if checkpoint_manifest.history.is_empty() {
                match checkpoint_manifest.lineage {
                    Some(lineage) => vec![smolvm::checkpoint_store::Generation {
                        id: lineage.id,
                        parent: lineage.parent,
                        machine: lineage.machine,
                        created_at: lineage.created_at,
                        data_bytes: 0,
                        retained: false,
                    }],
                    None => Vec::new(),
                }
            } else {
                smolvm::checkpoint_store::generations_from_history(&checkpoint_manifest.history)
            }
        } else {
            smolvm::checkpoint_store::lineage_of(&checkpoint)
                .map_err(|e| smolvm::Error::agent("read checkpoint history", e.to_string()))?
        };
        if generations.is_empty() {
            println!(
                "{} predates checkpoint history (no lineage recorded)",
                checkpoint.display()
            );
            return Ok(());
        }
        for (depth, generation) in generations.iter().enumerate() {
            let size = if generation.data_bytes > 0 {
                format!("{} MiB data", generation.data_bytes / (1024 * 1024))
            } else {
                String::new()
            };
            println!(
                "~{depth:<3} {}  {}  {:<20}  {size}{}",
                &generation.id[..12],
                generation.created_at,
                generation.machine,
                if generation.retained {
                    ""
                } else {
                    "  (this checkpoint)"
                }
            );
        }
        println!(
            "restore any of them: smolvm machine create --name <new> --from {} --at '~N'",
            checkpoint.display()
        );
        Ok(())
    }
}

/// How many restored checkpoints stay ready for a fast revisit.
#[derive(Args, Debug, Clone, Copy)]
pub struct RestoreCacheArgs {
    /// Recently restored checkpoints to keep ready, so jumping back to one
    /// clones it instead of rebuilding its RAM (0 turns the cache off)
    #[arg(
        long = "restore-cache-entries",
        value_name = "N",
        default_value_t = 3,
        value_parser = clap::value_parser!(u8).range(0..=64)
    )]
    pub entries: u8,

    /// Space the kept checkpoints may hold together, in GiB; each holds a whole
    /// checkpoint's RAM and disks
    #[arg(long = "restore-cache-gib", value_name = "GiB", default_value_t = 16)]
    pub gib: u64,
}

impl RestoreCacheArgs {
    pub fn cache(&self) -> smolvm::portable_checkpoint::RestoreCache {
        smolvm::portable_checkpoint::RestoreCache {
            entries: usize::from(self.entries),
            max_bytes: self.gib.saturating_mul(1024 * 1024 * 1024),
        }
    }
}

/// Prewarm the bounded checkpoint cache without reserving a machine or ports.
#[derive(Args, Debug)]
pub struct WarmCheckpointCmd {
    /// Incremental .smolcheckpoint directory to prepare
    #[arg(long = "from")]
    pub checkpoint: PathBuf,

    #[command(flatten)]
    pub restore_cache: RestoreCacheArgs,
}

impl WarmCheckpointCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let manifest = smolvm::checkpoint_store::read_manifest(&self.checkpoint)?;
        let checkpoint = manifest
            .checkpoint
            .as_ref()
            .ok_or_else(|| Error::config("warm checkpoint", "not a live checkpoint"))?;
        smolvm::portable_checkpoint::validate_compatibility(checkpoint)?;
        let base = smolvm::agent::restore_base_dir();
        let parent = base.parent().expect("restore base has parent");
        std::fs::create_dir_all(parent)?;
        let staging = tempfile::Builder::new()
            .prefix(".checkpoint-warm-")
            .tempdir_in(parent)?;
        smolvm::portable_checkpoint::materialize_for_restore(
            &self.checkpoint,
            &staging.path().join("payload"),
            self.restore_cache.cache(),
        )?;
        println!("Checkpoint preparation completed");
        Ok(())
    }
}

fn record_machine(record: &smolvm::checkpoint_store::LineageRecord) -> &str {
    &record.machine
}

/// Reclaim checkpoint cache objects that no retained checkpoint references.
#[derive(Args, Debug)]
pub struct PruneCheckpointStoreCmd {
    /// Store used by `machine checkpoint --store`.
    #[arg(long, value_name = "DIR")]
    pub store: PathBuf,
}

impl PruneCheckpointStoreCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let bytes = smolvm::checkpoint_store::prune(&self.store)
            .map_err(|e| smolvm::Error::agent("prune checkpoint store", e.to_string()))?;
        println!(
            "Reclaimed {} MiB of unreferenced checkpoint objects",
            bytes / (1024 * 1024)
        );
        Ok(())
    }
}

/// Package an OCI image or VM snapshot into a self-contained executable.
///
/// Creates a single binary that can be distributed and run without smolvm installed.
/// The packed binary includes:
/// - Runtime libraries (libkrun, libkrunfw)
/// - Agent rootfs
/// - OCI image layers or VM overlay disk
/// - Default configuration
///
/// Examples:
///   smolvm pack create alpine:latest -o my-alpine
///   smolvm pack create python:3.11-slim -o my-python --cpus 2 --mem 1024
///   smolvm pack create myapp:latest -o myapp --entrypoint /app/run.sh
///   smolvm pack create --from-vm myvm -o my-devenv
#[derive(Args, Debug)]
pub struct PackCreateCmd {
    /// Container image to pack: a registry reference (alpine:latest, python:3.11-slim), a
    /// `docker save` archive (./myapp.tar, or `-` to read one from stdin), or an unpacked
    /// rootfs directory (./rootfs/)
    #[arg(
        long,
        short = 'I',
        value_name = "IMAGE",
        required_unless_present_any = ["from_vm", "smolfile"],
        conflicts_with = "from_vm"
    )]
    pub image: Option<String>,

    /// Pack from a stopped VM snapshot instead of an OCI image
    #[arg(long = "from-vm", value_name = "VM_NAME")]
    pub from_vm: Option<String>,

    /// Re-pull the base image instead of preserving cached or imported layers (may resolve a newer image tag).
    #[arg(long = "rebase-from-image", requires = "from_vm")]
    pub rebase_from_image: bool,

    /// Also capture the machine's /workspace, so a machine made from the pack starts with those files. It lives on the storage disk, which packs otherwise never carry.
    #[arg(long = "include-workspace", requires = "from_vm")]
    pub include_workspace: bool,

    /// What to do with the named volumes the machine mounts: `copy` gives the pack a copy of each, which stays in the volume store; `none` leaves them out, and a machine made from the pack mounts what it is given then.
    #[arg(
        long,
        value_enum,
        default_value_t,
        value_name = "HOW",
        requires = "from_vm"
    )]
    pub volumes: smolvm::pack_export::PackVolumes,

    /// Output file path for the packed binary
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: PathBuf,

    /// Maximum vCPUs machines from this pack may use [default: 4, or the
    /// Smolfile/source VM value]. A cap on consumption, not a reservation.
    #[arg(long, value_name = "N")]
    pub cpus: Option<u8>,

    /// Maximum memory in MiB machines from this pack may use [default: 8192,
    /// or the Smolfile/source VM value]. On macOS and Linux the host commits
    /// only what the guest uses. On Windows a running machine that is not
    /// branchable reserves the full amount against the commit limit (RAM plus
    /// page file), and hands unused RAM back once idle.
    #[arg(long, value_name = "MiB")]
    pub mem: Option<u32>,

    /// Storage disk size in GiB for the temporary pack VM that pulls and
    /// flattens the image. When omitted, the disk is sized from the image's
    /// registry manifest (compressed layer total × headroom, floored at
    /// [`PACK_VM_MIN_STORAGE_GIB`], which is also used when the manifest
    /// can't be probed); pass this to override the estimate.
    #[arg(long, value_name = "GiB")]
    pub storage: Option<u64>,

    /// Target OCI platform for multi-arch images (e.g., linux/arm64, linux/amd64)
    ///
    /// By default, uses the host architecture. Use this to override, for example
    /// to pack x86_64 images for Rosetta on Apple Silicon.
    #[arg(long = "oci-platform", value_name = "OS/ARCH")]
    pub oci_platform: Option<String>,

    /// Override the image entrypoint
    #[arg(long, value_name = "CMD")]
    pub entrypoint: Option<String>,

    /// Skip code signing (macOS only)
    #[arg(long)]
    pub no_sign: bool,

    /// Pack as a single file (no sidecar)
    ///
    /// Creates one executable instead of binary + .smolmachine sidecar.
    /// Simpler to distribute but may have issues with macOS notarization.
    #[arg(long)]
    pub single_file: bool,

    /// Path to stub executable (defaults to built-in)
    #[arg(long, value_name = "PATH", hide = true)]
    pub stub: Option<PathBuf>,

    /// Path to library directory containing libkrun and libkrunfw
    #[arg(long, value_name = "DIR", hide = true)]
    pub lib_dir: Option<PathBuf>,

    /// Path to agent rootfs directory
    #[arg(long, value_name = "DIR", hide = true)]
    pub rootfs_dir: Option<PathBuf>,

    /// Load workload configuration from a Smolfile (TOML)
    #[arg(long = "smolfile", visible_short_alias = 's', value_name = "PATH")]
    pub smolfile: Option<PathBuf>,

    /// Enable GPU acceleration (Vulkan via virtio-gpu) in the packed VM
    ///
    /// The packed binary will launch with a virtio-gpu device. The guest image
    /// must include a compatible Vulkan ICD (e.g., Mesa Venus on Fedora via
    /// the slp/mesa-libkrun-vulkan COPR, or standard Mesa on Linux hosts).
    #[arg(long)]
    pub gpu: bool,

    /// Directory under which to stage pack assets (pulled layers, the merged
    /// layer, agent rootfs, and the ext4 template). Defaults to the smolvm cache
    /// dir; point this at a roomy disk-backed path when the default filesystem is
    /// small. Overrides the `SMOLVM_PACK_STAGING` env var.
    #[arg(long = "staging-dir", value_name = "DIR")]
    pub staging_dir: Option<PathBuf>,

    /// Custom DNS resolver for the VM that builds the pack. Defaults to the
    /// host's own resolver; use this when that is not the resolver the pull
    /// needs. For --from-vm, defaults to the machine's own --dns when it has one.
    #[arg(long, value_name = "IP", help_heading = "Network")]
    pub dns: Option<std::net::Ipv4Addr>,

    #[command(flatten, next_help_heading = "Network")]
    pub proxy_opts: crate::cli::proxy_opts::ProxyOpts,
}

/// The lock file a pack holds inside its staging directory while it runs.
const STAGING_LOCK: &str = ".in-use";

/// A pack's staging directory, held for as long as the pack runs. The lock is
/// declared first so it is released before the directory is removed.
struct Staging {
    _lock: std::fs::File,
    dir: tempfile::TempDir,
}

/// Create this pack's staging directory under `root`, first removing any left
/// by a pack that died without cleaning up (killed mid-run, the host restarted).
/// Nothing else removes those, and each is as large as the image it packed.
fn create_staging(root: &std::path::Path) -> smolvm::Result<Staging> {
    sweep_abandoned_staging(
        root,
        std::time::Duration::from_secs(60),
        std::time::Duration::from_secs(24 * 60 * 60),
    );
    let dir = tempfile::Builder::new()
        .prefix("pack-staging-")
        .tempdir_in(root)
        .map_err(|e| Error::agent("create temp directory", e.to_string()))?;
    let lock = std::fs::File::create(dir.path().join(STAGING_LOCK))
        .and_then(|lock| lock.lock().map(|()| lock))
        .map_err(|e| Error::agent("lock staging directory", e.to_string()))?;
    Ok(Staging { _lock: lock, dir })
}

/// Remove the staging directories under `root` that no running pack holds.
///
/// A directory belongs to a pack only while that pack holds its lock. One newer
/// than `settle` is left alone (its pack may not have locked it yet), and one
/// from before staging carried a lock is removed only once older than `legacy`.
fn sweep_abandoned_staging(
    root: &std::path::Path,
    settle: std::time::Duration,
    legacy: std::time::Duration,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let is_staging = entry
            .file_name()
            .to_string_lossy()
            .starts_with("pack-staging-")
            && entry.file_type().is_ok_and(|kind| kind.is_dir());
        if !is_staging {
            continue;
        }
        let age = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .unwrap_or_default();
        let path = entry.path();
        let abandoned = match std::fs::File::open(path.join(STAGING_LOCK)) {
            Ok(lock) => age >= settle && lock.try_lock().is_ok(),
            Err(_) => age >= legacy,
        };
        if abandoned {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => {
                    info!(path = %path.display(), "removed an abandoned pack staging directory")
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "could not remove an abandoned pack staging directory")
                }
            }
        }
    }
}

/// The path the stub is written to for `--output`. Windows runs the stub only
/// under `.exe`, so it is appended to any other name; the sidecar follows the
/// stub's full name. The stub is a copy of this host's smolvm, so `os` is the host's.
pub(super) fn stub_output_path(output: PathBuf, os: Os) -> PathBuf {
    if !os.is_windows()
        || output
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return output;
    }
    let mut name = output.into_os_string();
    name.push(".exe");
    name.into()
}

/// Refuses an `--output` whose directory does not exist, or that names a
/// directory rather than a file. The stub is written only after the pack VM
/// has pulled and packed the image, and that late write would fail as an
/// agent error naming no path.
///
/// `requested` is `--output` as given and `output` the path the stub is
/// written to (on Windows with `.exe` appended): a trailing separator is
/// looked for on the former, since appending `.exe` hides it.
fn check_output_dir(requested: &std::path::Path, output: &std::path::Path) -> smolvm::Result<()> {
    let trailing_separator = requested
        .as_os_str()
        .as_encoded_bytes()
        .last()
        .is_some_and(|b| std::path::is_separator(char::from(*b)));
    let problem = if output.is_dir() {
        Some("is a directory")
    } else if trailing_separator {
        Some("ends in a path separator")
    } else {
        None
    };
    if let Some(problem) = problem {
        return Err(Error::config(
            "pack create",
            format!(
                "--output {} {problem}; name the file to write",
                if trailing_separator {
                    requested
                } else {
                    output
                }
                .display()
            ),
        ));
    }
    let Some(dir) = output.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    let problem = match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => format!("{} is not a directory", dir.display()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            format!(
                "directory {} does not exist; create it first or pick another path",
                dir.display()
            )
        }
        // Anything else (a directory we cannot stat) is left to the write itself.
        Err(_) => return Ok(()),
    };
    Err(Error::config(
        "pack create",
        format!("--output {}: {problem}", output.display()),
    ))
}

impl PackCreateCmd {
    /// Storage disk size (GiB) for the temporary pack VM.
    ///
    /// `--storage` wins; otherwise the image's registry manifest is probed
    /// host-side and the disk is sized at `compressed ×
    /// PACK_VM_STORAGE_FACTOR`, floored at `PACK_VM_MIN_STORAGE_GIB`. The
    /// factor covers gzip's ~3× expansion on extraction plus margin; the floor
    /// matches the export helper's. A local source is sized the same way from
    /// its bytes on the host. When the manifest can't be probed (offline
    /// registry) the floor is used: the disk is sparse, so over-sizing is free,
    /// while under-sizing fails the pull mid-way.
    fn pack_vm_storage_gib(&self, image: &str, oci_platform: Option<&str>) -> u64 {
        if let Some(gib) = self.storage {
            return gib;
        }
        if let Some(dir) = smolvm::data::image_source::packed_layers_dir_for_ref(image) {
            return smolvm::pack_export::directory_apparent_bytes(&dir)
                .div_ceil(smolvm::data::consts::BYTES_PER_GIB)
                .saturating_mul(PACK_VM_STORAGE_FACTOR)
                .max(PACK_VM_MIN_STORAGE_GIB);
        }
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                warn!(error = %e, "cannot create runtime for image size probe; using the storage floor");
                return PACK_VM_MIN_STORAGE_GIB;
            }
        };
        match rt.block_on(smolvm::image_store::image_compressed_size(
            image,
            &smolvm::registry::PullAuth::FromConfig,
            oci_platform,
        )) {
            Ok(compressed_bytes) => {
                let compressed_gib = compressed_bytes.div_ceil(smolvm::data::consts::BYTES_PER_GIB);
                let gib = compressed_gib
                    .saturating_mul(PACK_VM_STORAGE_FACTOR)
                    .max(PACK_VM_MIN_STORAGE_GIB);
                info!(
                    image = %image,
                    compressed_gib, gib,
                    "sized pack VM storage from image manifest"
                );
                gib
            }
            Err(e) => {
                warn!(
                    image = %image,
                    error = %e,
                    "image size probe failed; using the pack VM storage floor"
                );
                PACK_VM_MIN_STORAGE_GIB
            }
        }
    }

    /// Resolve the directory under which the staging temp dir is created.
    ///
    /// Precedence: `--staging-dir` → `SMOLVM_PACK_STAGING` → the disk-backed
    /// cache dir (`<cache>/smolvm`) → `$TMPDIR`. The default must NOT be
    /// `$TMPDIR`: staging holds the whole image (the pulled layers, a merged
    /// copy, the agent rootfs, and the ext4 template), and on most Linux distros
    /// `$TMPDIR` is tmpfs (RAM-backed, small), so large images fail there with
    /// ENOSPC/EDQUOT.
    fn staging_root(&self) -> smolvm::Result<PathBuf> {
        let root = self
            .staging_dir
            .clone()
            .or_else(|| std::env::var_os("SMOLVM_PACK_STAGING").map(PathBuf::from))
            .or_else(|| smolvm_paths::cache_dir().map(|c| c.join("smolvm")))
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&root)
            .map_err(|e| Error::agent("create staging root", e.to_string()))?;
        Ok(root)
    }

    pub fn run(mut self) -> smolvm::Result<()> {
        // `--output foo.smolmachine` names the EXECUTABLE stub, so the sidecar
        // lands at `foo.smolmachine.smolmachine` — a footgun every time (QA
        // BUG-139). The extension belongs to the sidecar, which is derived
        // from the stub name automatically.
        if self
            .output
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("smolmachine"))
        {
            let stem = self.output.with_extension("");
            return Err(smolvm::Error::config(
                "pack create",
                format!(
                    "--output names the executable stub, not the .smolmachine sidecar \
                     (which is created automatically as '<output>.smolmachine'). Use \
                     --output {} instead.",
                    stem.display()
                ),
            ));
        }
        let requested = self.output.clone();
        self.output = stub_output_path(self.output, Os::current());
        check_output_dir(&requested, &self.output)?;
        if let Some(vm_name) = self.from_vm.clone() {
            if self.oci_platform.is_some() {
                warn!("--oci-platform is ignored with --from-vm (VM snapshot is arch-fixed)");
            }
            info!(vm = %vm_name, output = %self.output.display(), "packing from VM");
            return self.pack_from_vm(vm_name);
        }

        // Resolve config from Smolfile + CLI
        let pack_config = crate::cli::smolfile::resolve_pack_config(
            self.image.clone(),
            self.entrypoint.clone(),
            self.cpus,
            self.mem,
            self.oci_platform.clone(),
            self.gpu,
            self.smolfile.clone(),
        )?;

        let image = pack_config.image.ok_or_else(|| {
            Error::config(
                "pack create",
                "no image specified. Provide IMAGE argument or set 'image' in Smolfile",
            )
        })?;

        // A local archive or rootfs directory is staged on the host exactly as
        // `machine create` stages it, shared into the pack VM, and unpacked there
        // as on a machine's first boot. The manifest names the same `local:` or
        // `local-dir:` token the machine would carry, which the from-vm export and
        // `machine create --from` both read as the image's kind.
        use smolvm::data::image_source::{classify, resolve, ImageSource, ResolvedImage};
        let source = classify(&image);
        if let (ImageSource::Archive(_) | ImageSource::Directory(_), Some(platform)) =
            (&source, pack_config.oci_platform.as_deref())
        {
            return Err(Error::config(
                "pack create",
                format!(
                    "--oci-platform {platform} selects among a registry image's platforms, \
                     and the local image '{image}' carries only the one it was built for."
                ),
            ));
        }
        let (image, packed_layers_dir) = match resolve(source)? {
            ResolvedImage::Registry(reference) => (reference, None),
            ResolvedImage::Local {
                reference,
                packed_layers_dir,
            } => (reference, Some(packed_layers_dir)),
        };

        info!(image = %image, output = %self.output.display(), "packing image");

        // Create temporary staging directory
        let staging = create_staging(&self.staging_root()?)?;
        let temp_dir = &staging.dir;
        let staging_dir = temp_dir.path().join("staging");

        // Start a temporary agent VM with a unique identity so concurrent
        // pack runs and the user's "default" VM don't collide. The prefix
        // must start with an ascii-alphanumeric character to satisfy
        // `validate_vm_name` when `AgentManager::for_vm` receives the name
        // (see src/data/mod.rs). A leading underscore — the previous
        // `__pack_` convention — was rejected outright and made every
        // `smolvm pack create` invocation fail.
        // Use PID + epoch nanos to avoid PID-reuse collisions with orphaned VMs.
        let pack_vm_name = format!(
            "pack-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        // Guard ensures VM is stopped on early error. Only removes temp data
        // dir after confirmed stop — never deletes while VM may still be running.
        let vm_data_dir = smolvm::agent::vm_data_dir(&pack_vm_name);
        struct PackVmGuard {
            manager: AgentManager,
            data_dir: std::path::PathBuf,
            finalized: bool,
        }
        impl PackVmGuard {
            /// Stop VM and clean up temp dir. Propagates stop errors.
            fn stop_and_cleanup(&mut self) -> smolvm::Result<()> {
                self.manager.stop()?;
                self.finalized = true;
                if let Err(e) = std::fs::remove_dir_all(&self.data_dir) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(
                            error = %e,
                            dir = %self.data_dir.display(),
                            "failed to remove pack temp dir"
                        );
                    }
                }
                Ok(())
            }
        }
        impl Drop for PackVmGuard {
            fn drop(&mut self) {
                if self.finalized {
                    return;
                }
                match self.manager.stop() {
                    Ok(()) => {
                        if let Err(e) = std::fs::remove_dir_all(&self.data_dir) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                tracing::warn!(
                                    error = %e,
                                    dir = %self.data_dir.display(),
                                    "failed to remove pack temp dir"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "failed to stop pack VM; preserving temp data dir"
                        );
                    }
                }
            }
        }

        println!("Starting agent VM...");
        // Size the pack VM's storage disk for the image it has to hold. The
        // default 20 GiB cannot fit a CI-scale image's extracted layers, and
        // the disk cannot grow after boot — so the registry manifest (the only
        // pre-pull bound on pull size) sets the floor here.
        let pack_storage_gib =
            Some(self.pack_vm_storage_gib(&image, pack_config.oci_platform.as_deref()));
        let manager = AgentManager::for_vm_with_sizes(&pack_vm_name, pack_storage_gib, None)?;
        // A local source pulls nothing, so its pack VM has no network.
        let network = packed_layers_dir.is_none();
        manager.start_with_full_config(
            Vec::new(),
            Vec::new(),
            VmResources {
                cpus: 4,
                memory_mib: 8192,
                network,
                network_backend: None,
                dns: self.dns,
                dns_options: Vec::new(),
                shm_size: None,
                network_name: None,
                guest_subnet: None,
                switch: None,
                gpu: false,
                nested_virt: false,
                cuda: false,
                storage_gib: pack_storage_gib,
                overlay_gib: None,
                block_io: Default::default(),
                disk_durability: Default::default(),
                disks: Vec::new(),
                cache_disk: None,
                disk_volumes: Vec::new(),
                volume_mounts: Vec::new(),
                block_private: None,
                enforce_sni: false,
                gpu_vram_mib: None,
                rosetta: false,
                no_workspace: false,
                allowed_cidrs: None,
                egress_rules: Vec::new(),
            },
            LaunchFeatures {
                packed_layers_dir: packed_layers_dir.clone(),
                ..Default::default()
            },
        )?;
        let mut guard = PackVmGuard {
            manager,
            data_dir: vm_data_dir,
            finalized: false,
        };
        let mut client = guard.manager.connect()?;

        // Pull image
        let image_info = crate::cli::pull_with_progress(
            &mut client,
            &image,
            pack_config.oci_platform.as_deref(),
            self.proxy_opts.resolved_proxy()?.as_deref(),
            self.proxy_opts.no_proxy().as_deref(),
        )?;
        debug!(image_info = ?image_info, "image pulled");

        // The pull above unpacked a local archive onto the pack VM's disk, at the
        // path a machine's first boot uses, and refused one built for another
        // architecture; a rootfs directory is read in place from the share.
        // Either is exported below as the pack's single layer.
        let local_rootfs = packed_layers_dir.as_ref().map(|_| {
            if image.starts_with("local-dir:") {
                "/packed_layers"
            } else {
                LOCAL_ARCHIVE_ROOTFS
            }
        });
        if local_rootfs.is_none() {
            println!(
                "Image: {} ({} layers, {} bytes)",
                image, image_info.layer_count, image_info.size
            );
        }

        // Create asset collector and collect base assets
        let mut collector = AssetCollector::new(staging_dir.clone())
            .map_err(|e| Error::agent("collect assets", e.to_string()))?;
        self.collect_base_assets(&mut collector)?;

        // Export layers. For images with many layers (e.g., rocker/tidyverse
        // has 20), we pre-merge all layers into a single directory in the VM
        // so the packed binary has one lowerdir at runtime. Without this, the
        // overlayfs multi-lowerdir mount fails on virtiofs-backed layers and
        // falls back to a 15-second physical merge on every first exec.
        if local_rootfs.is_none() && image_info.layer_count <= 1 {
            // Single layer — export directly, no merge needed.
            let layer_digest = &image_info.layers[0];
            let prefix = format!("  Layer 1/1: {}", &layer_digest[..19]);
            print!("{}...", prefix);
            let _ = std::io::Write::flush(&mut std::io::stdout());
            let layer_file = collector.layer_staging_path(layer_digest);
            self.export_layer_to_file(&mut client, &image_info.digest, 0, &layer_file, &prefix)?;
            collector
                .register_layer(layer_digest)
                .map_err(|e| Error::agent("collect layers", e.to_string()))?;
        } else {
            // Multiple layers — merge in the VM so runtime gets a single
            // lowerdir that always mounts instantly. The merge is a read-only
            // overlay mount whose tar streams straight to the host: no merged
            // copy and no staged archive on the guest's RAM-sized /tmp, and
            // whiteouts/opaque markers resolve exactly as the runtime applies
            // them — a `cp -a` merge resurrected deleted paths.
            // The agent stacks lowerdirs topmost-first, the same order the
            // runtime container mount uses; image_info.layers lists them
            // bottom-up, so reverse. Driven agent-side rather than through
            // `mount(8)` over VmExec: `mount(8)` rejects a `lowerdir=` value
            // past ~255 bytes, which any image with four or more layers
            // exceeds. A single directory is archived as it is.
            let stack: Vec<String> = match local_rootfs {
                Some(rootfs) => vec![rootfs.to_string()],
                None => {
                    println!(
                        "Merging {} layers in VM (one-time cost)...",
                        image_info.layer_count
                    );
                    image_info
                        .layers
                        .iter()
                        .rev()
                        .map(|d| {
                            let id = d.strip_prefix("sha256:").unwrap_or(d);
                            format!("/storage/layers/{}", id)
                        })
                        .collect()
                }
            };

            // Stream the merged tar to disk (never buffered whole in memory,
            // never staged in the guest), then content-address it. Stage in
            // the layers dir so the final rename is atomic on the same
            // filesystem.
            print!("  Exporting merged layer...");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            let tmp_file = collector
                .layer_staging_path(&format!("sha256:{}", "0".repeat(64)))
                .with_file_name("merged-layers.tmp");
            let total_bytes = client
                .flatten_layers_to_path(
                    &stack,
                    &tmp_file,
                    smolvm::agent::pack_export_max_total(),
                    |_| {},
                )
                .map_err(|e| Error::agent("export merged layer", e.to_string()))?;
            if total_bytes == 0 {
                let _ = std::fs::remove_file(&tmp_file);
                return Err(Error::agent(
                    "export merged layer",
                    "merged layer tar is empty",
                ));
            }

            let mut hasher = Sha256::new();
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&tmp_file)
                    .map_err(|e| Error::agent("read merged layer", e.to_string()))?;
                let mut buf = vec![0u8; 4 * 1024 * 1024];
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| Error::agent("hash merged layer", e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
            let merged_digest = format!("sha256:{}", hex::encode(hasher.finalize()));
            let merged_file = collector.layer_staging_path(&merged_digest);
            std::fs::rename(&tmp_file, &merged_file)
                .map_err(|e| Error::agent("write merged layer", e.to_string()))?;
            collector
                .register_layer(&merged_digest)
                .map_err(|e| Error::agent("register merged layer", e.to_string()))?;
            println!(" {} MB done", total_bytes / (1024 * 1024));
        }

        // Stop agent and clean up temp VM data. Propagates stop errors
        // so pack fails visibly if VM cannot be stopped.
        guard.stop_and_cleanup()?;

        // Build manifest
        let platform = format!("{}/{}", image_info.os, image_info.architecture);
        let host_platform = Platform::current().host_oci_platform().to_string();
        let mut manifest =
            PackManifest::new(image, image_info.digest.clone(), platform, host_platform);
        manifest.image_size = image_info.size;
        manifest.cpus = pack_config.cpus;
        manifest.mem = pack_config.mem;
        manifest.network = pack_config.net.unwrap_or(false);
        manifest.block_private = pack_config.block_private;
        manifest.allowed_cidrs = pack_config.allowed_cidrs;
        manifest.dns_filter_hosts = pack_config.dns_filter_hosts;
        manifest.egress_rules = pack_config.egress_rules;
        manifest.gpu = pack_config.gpu;

        // Start with OCI image config as baseline
        manifest.entrypoint = image_info.entrypoint.clone();
        manifest.cmd = image_info.cmd.clone();
        manifest.env = image_info.env.clone();
        manifest.workdir = image_info.workdir.clone();
        // The pack has no image config left to consult at run time, so the
        // user travels in the manifest like the rest: the Smolfile's `user`
        // when given, else the image's USER.
        manifest.user = pack_config.user.clone().or_else(|| image_info.user.clone());

        // Layer Smolfile top-level env on top of image env
        if !pack_config.env.is_empty() {
            for e in &pack_config.env {
                if let Some((key, _)) = e.split_once('=') {
                    // Remove any existing image env with the same key
                    manifest
                        .env
                        .retain(|existing| !existing.starts_with(&format!("{}=", key)));
                }
                manifest.env.push(e.clone());
            }
        }

        // Carry Smolfile [secrets] refs into the manifest. Refs only — the
        // plaintext is resolved on the run host at exec time, never packed.
        manifest.secret_refs = pack_config.secret_refs.clone();

        // Smolfile workdir overrides image workdir
        if pack_config.workdir.is_some() {
            manifest.workdir = pack_config.workdir;
        }

        // Override entrypoint from Smolfile or CLI
        if !pack_config.entrypoint.is_empty() {
            manifest.entrypoint = pack_config.entrypoint;
        }

        // Override cmd from Smolfile
        if !pack_config.cmd.is_empty() {
            manifest.cmd = pack_config.cmd;
        }

        self.finalize_pack(manifest, collector, staging_dir)
    }

    /// Pack from a stopped VM's overlay disk.
    fn pack_from_vm(self, vm_name: String) -> smolvm::Result<()> {
        // 1. Load config and verify VM exists and is stopped
        let config = SmolvmConfig::load()?;
        let vm = config
            .vms
            .get(&vm_name)
            .ok_or_else(|| Error::vm_not_found(&vm_name))?;

        if vm.actual_state() == RecordState::Running {
            return Err(Error::agent(
                "pack from VM",
                format!(
                    "VM '{}' is running. Stop it first with: smolvm machine stop --name {}",
                    vm_name, vm_name
                ),
            ));
        }

        // The pack format has no notion of remote volumes; packing quietly
        // producing an artifact without them would look like data loss at run
        // time, so say it up front.
        if !vm.remote_volumes.is_empty() {
            warn!(
                "VM '{}' has remote volumes ({}); .smolmachine artifacts do not carry them — \
                 re-attach with -v when creating machines from this artifact",
                vm_name,
                vm.remote_volumes
                    .iter()
                    .map(|v| v.target.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        // A plain pack carries no credential bindings either (only a live
        // checkpoint does); a workload that expects its `--credential` env var
        // would otherwise fail with nothing pointing at the cause.
        if vm.credential_policy.as_ref().is_some_and(|p| !p.is_empty()) {
            warn!(
                "VM '{}' has credential bindings; .smolmachine artifacts do not carry them — \
                 pass --credential again when creating machines from this artifact, or use \
                 `machine checkpoint`, which carries the bindings",
                vm_name
            );
        }

        println!("Packing VM '{}' snapshot...", vm_name);

        // 2. Create temporary staging directory
        let staging = create_staging(&self.staging_root()?)?;
        let temp_dir = &staging.dir;
        let staging_dir = temp_dir.path().join("staging");

        let mut collector = AssetCollector::new(staging_dir.clone())
            .map_err(|e| Error::agent("collect assets", e.to_string()))?;

        // 3. Collect the machine's state via the shared export (single source
        // of truth for bare / image / artifact-sourced dispatch and the
        // single-layer flatten).
        self.collect_base_assets(&mut collector)?;
        let export_opts = smolvm::pack_export::FromVmExportOptions {
            proxy: if self.rebase_from_image {
                self.proxy_opts.resolved_proxy()?
            } else {
                None
            },
            no_proxy: self.proxy_opts.no_proxy(),
            rebase_from_image: self.rebase_from_image,
            include_workspace: self.include_workspace,
            dns: smolvm::pack_export::export_dns(self.dns, vm),
        };
        let assets = smolvm::pack_export::collect_from_vm_assets(
            &mut collector,
            &vm_name,
            vm,
            temp_dir.path(),
            &export_opts,
        )?;

        // 4. Resolve Smolfile overrides if provided
        //    Precedence: CLI > [artifact] > Smolfile top-level > VmRecord > default
        let pack_config = crate::cli::smolfile::resolve_pack_config_with_defaults(
            crate::cli::smolfile::PackConfigInputs {
                cli_image: None, // no image for --from-vm
                cli_entrypoint: self.entrypoint.clone(),
                cli_cpus: self.cpus,
                cli_mem: self.mem,
                cli_oci_platform: self.oci_platform.clone(),
                cli_gpu: self.gpu,
                smolfile_path: self.smolfile.clone(),
            },
            (vm.cpus, vm.mem),
        )?;

        // 5. Build manifest: shared VM-derived baseline, then local overrides.
        let platform = format!("linux/{}", Arch::current().oci_arch());
        let host_platform = Platform::current().host_oci_platform().to_string();
        let mut manifest = PackManifest::new(
            format!("vm://{}", vm_name),
            "none".to_string(),
            platform,
            host_platform,
        );
        smolvm::pack_export::seed_manifest_from_vm(&mut manifest, vm, &assets);
        manifest.cpus = pack_config.cpus;
        manifest.mem = pack_config.mem;
        // The volumes the machine mounts, as it stands now that the machine
        // is stopped: by default a copy of each, which the pack names; their
        // data stays in the volume store.
        #[cfg(unix)]
        {
            manifest.volumes = smolvm::mighty_volume::for_pack(
                &smolvm::agent::vm_data_dir(&vm_name),
                self.volumes,
            )?;
        }
        // Smolfile > source VM record > default
        if let Some(net) = pack_config.net {
            manifest.network = net;
            if !net {
                manifest.block_private = None;
                manifest.allowed_cidrs = None;
                manifest.dns_filter_hosts = None;
                manifest.egress_rules.clear();
            }
        }
        let policy = smolvm::pack_export::validated_manifest_egress(&manifest)?.with_cli_overrides(
            pack_config.allowed_cidrs,
            pack_config.dns_filter_hosts,
            pack_config.block_private,
            false,
            pack_config.egress_rules,
        );
        manifest.allowed_cidrs = policy.allowed_cidrs;
        manifest.dns_filter_hosts = policy.dns_filter_hosts;
        manifest.block_private = policy.block_private;
        manifest.egress_rules = policy.egress_rules;
        // CLI --gpu > Smolfile gpu > source VM record gpu > false
        manifest.gpu = pack_config.gpu || manifest.gpu;

        // Layer Smolfile env on top of VmRecord env
        if !pack_config.env.is_empty() {
            for e in &pack_config.env {
                if let Some((key, _)) = e.split_once('=') {
                    manifest
                        .env
                        .retain(|existing| !existing.starts_with(&format!("{}=", key)));
                }
                manifest.env.push(e.clone());
            }
        }

        // Seeded baseline secret refs come from the source VM record; layer the
        // Smolfile [secrets] on top (Smolfile wins on key collisions). Refs
        // only — plaintext is resolved on the run host, never packed.
        manifest.secret_refs.extend(pack_config.secret_refs.clone());

        // Smolfile workdir overrides VmRecord workdir
        if pack_config.workdir.is_some() {
            manifest.workdir = pack_config.workdir;
        }

        // Override entrypoint from Smolfile/[artifact] or CLI
        if !pack_config.entrypoint.is_empty() {
            manifest.entrypoint = pack_config.entrypoint;
        }

        // Override cmd from Smolfile/[artifact]
        if !pack_config.cmd.is_empty() {
            manifest.cmd = pack_config.cmd;
        }

        self.finalize_pack(manifest, collector, staging_dir)
    }

    fn collect_base_assets(&self, collector: &mut AssetCollector) -> smolvm::Result<()> {
        println!("Collecting runtime libraries...");
        let lib_dir = self.find_lib_dir()?;
        collector
            .collect_libraries(&lib_dir)
            .map_err(|e| Error::agent("collect libraries", e.to_string()))?;

        println!("Collecting agent rootfs...");
        let rootfs_dir = self.find_rootfs_dir()?;
        collector
            .collect_agent_rootfs(&rootfs_dir)
            .map_err(|e| Error::agent("collect rootfs", e.to_string()))?;

        println!("Creating storage template...");
        collector
            .create_storage_template()
            .map_err(|e| Error::agent("create storage template", e.to_string()))?;

        Ok(())
    }

    /// Finalize pack: set inventory, assemble binary, print summary, and sign.
    fn finalize_pack(
        &self,
        mut manifest: PackManifest,
        collector: AssetCollector,
        staging_dir: PathBuf,
    ) -> smolvm::Result<()> {
        let stub_path = self.find_smolvm_binary()?;

        manifest.assets = collector.into_inventory();

        let collector = AssetCollector::new(staging_dir.clone())
            .map_err(|e| Error::agent("collect assets", e.to_string()))?;

        let packer = Packer::new(manifest)
            .with_stub(&stub_path)
            .with_asset_collector(collector);

        let label = if self.single_file {
            "Assembling single-file packed binary"
        } else {
            "Assembling packed binary"
        };
        let spinner = Spinner::start(label);
        let info = if self.single_file {
            packer
                .pack_embedded(&self.output)
                .map_err(|e| Error::agent("pack binary", e.to_string()))?
        } else {
            packer
                .pack(&self.output)
                .map_err(|e| Error::agent("pack binary", e.to_string()))?
        };
        spinner.stop();

        println!(
            "Packed: {} (stub: {}KB, total: {}KB)",
            self.output.display(),
            info.stub_size / 1024,
            info.total_size / 1024
        );
        if let Some(ref sidecar) = info.sidecar_path {
            println!(
                "Assets: {} ({}KB compressed)",
                sidecar.display(),
                info.assets_size / 1024
            );
        } else {
            println!("Mode: single-file (no sidecar)");
        }

        // Sign on macOS
        if Os::current().is_macos() && !self.no_sign {
            println!("Signing binary with hypervisor entitlements...");
            if let Err(e) = sign_with_hypervisor_entitlements(&self.output) {
                warn!(error = %e, "signing failed (binary may not run on fresh macOS)");
                eprintln!("Warning: Signing failed: {}", e);
                eprintln!("The binary may require manual signing to use Hypervisor.framework");
            } else {
                println!("Signed successfully");
            }
        }

        // Embed libs in stub AFTER signing — SMOLLIBS footer must be at end of file
        if !self.single_file {
            smolvm_pack::packer::embed_libs_in_binary(&self.output, &staging_dir)
                .map_err(|e| Error::agent("embed libraries", e.to_string()))?;
        }

        println!("\nRun with: {}", self.output.display());
        if info.sidecar_path.is_some() {
            println!("Note: Keep the .smolmachine file alongside the binary");
        }
        println!("Options: --help for usage");

        Ok(())
    }

    /// Find the library directory containing libkrun and libkrunfw.
    fn find_lib_dir(&self) -> smolvm::Result<PathBuf> {
        if let Some(ref dir) = self.lib_dir {
            return Ok(dir.clone());
        }

        // Use the same canonical resolver as the launcher and embedded runtime so
        // `pack create` finds libkrun anywhere the rest of smolvm does: it honors
        // the explicit `$SMOLVM_LIB_DIR` override (e.g. a distro libkrun, or a
        // non-standard install dir) and the installed/exe-relative `lib/` layout.
        // Without this, packing a build whose libs live outside the hardcoded
        // candidates below required `--lib-dir`, even though the env var was set.
        if let Some(dir) = smolvm::agent::find_lib_dir() {
            debug!(lib_dir = %dir.display(), "found library directory via canonical resolver");
            return Ok(dir);
        }

        // Next best: use the exact libkrun that this process has loaded, which
        // guarantees the packed binary gets a library with all required symbols.
        // (Rarely fires for `pack create`: the builder VM boots in a subprocess,
        // so the packer process itself never dlopens libkrun.)
        if let Some(dir) = Self::find_loaded_libkrun_dir() {
            debug!(lib_dir = %dir.display(), "using libkrun from running process");
            return Ok(dir);
        }

        // Fallback: a few well-known locations the canonical resolver does not
        // check (Homebrew, /usr/local/lib, and the current working directory).
        let platform_lib = format!("lib/linux-{}", std::env::consts::ARCH);
        let candidates = [
            // Relative to executable
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("lib"))),
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().and_then(|d| d.parent()).map(|d| d.join("lib"))),
            // Source tree dev builds: <exe_dir>/../../lib/linux-<arch>/
            std::env::current_exe().ok().and_then(|p| {
                p.parent()
                    .and_then(|d| d.parent())
                    .map(|d| d.join(&platform_lib))
            }),
            // Source tree (CWD)
            Some(PathBuf::from("lib")),
            Some(PathBuf::from("./lib")),
            Some(PathBuf::from(&platform_lib)),
            // Homebrew
            Some(PathBuf::from("/opt/homebrew/lib")),
            Some(PathBuf::from("/usr/local/lib")),
        ];

        let lib_name = format!(
            "libkrun.{}",
            smolvm::platform::vm_executor().dylib_extension()
        );

        for candidate in candidates.into_iter().flatten() {
            if candidate.join(&lib_name).exists() {
                debug!(lib_dir = %candidate.display(), "found library directory");
                return Ok(candidate);
            }
        }

        Err(Error::agent(
            "find libkrun",
            "could not find libkrun library. Set SMOLVM_LIB_DIR or pass --lib-dir to specify the location.",
        ))
    }

    /// Find the directory of the libkrun that this process has already loaded.
    ///
    /// Uses `dlopen(RTLD_NOLOAD)` to get a handle to the already-loaded library
    /// (without loading a new one), then `dladdr` to resolve the symbol back to
    /// a filesystem path. This ensures the packer bundles the exact same library
    /// that smolvm itself linked against — no version mismatches possible.
    #[cfg(unix)]
    fn find_loaded_libkrun_dir() -> Option<PathBuf> {
        use std::ffi::{CStr, CString};

        unsafe {
            let name = CString::new(smolvm::util::libkrun_filename()).ok()?;
            let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOLOAD | libc::RTLD_LAZY);
            if handle.is_null() {
                return None;
            }

            let sym_name = CString::new("krun_create_ctx").ok()?;
            let sym = libc::dlsym(handle, sym_name.as_ptr());
            libc::dlclose(handle);

            if sym.is_null() {
                return None;
            }

            let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
            if libc::dladdr(sym, info.as_mut_ptr()) != 0 {
                let info = info.assume_init();
                if !info.dli_fname.is_null() {
                    let lib_path = CStr::from_ptr(info.dli_fname).to_string_lossy();
                    return std::path::Path::new(lib_path.as_ref())
                        .parent()
                        .map(|p| p.to_path_buf());
                }
            }
        }

        None
    }

    /// Windows: the `dlopen(RTLD_NOLOAD)` + `dladdr` self-location trick has no
    /// direct equivalent here; callers fall back to the configured/standard
    /// library search paths.
    #[cfg(not(unix))]
    fn find_loaded_libkrun_dir() -> Option<PathBuf> {
        None
    }

    /// Find the agent rootfs directory.
    ///
    /// Resolution order:
    /// 1. Explicit `--rootfs-dir` flag
    /// 2. `SMOLVM_AGENT_ROOTFS` env var
    /// 3. Installed location (`~/.local/share/smolvm/agent-rootfs` on Linux,
    ///    `~/Library/Application Support/smolvm/agent-rootfs` on macOS)
    ///
    /// `target/agent-rootfs` is NOT checked — it can contain stale builds.
    /// Use `--rootfs-dir` or `SMOLVM_AGENT_ROOTFS` env var to override.
    fn find_rootfs_dir(&self) -> smolvm::Result<PathBuf> {
        // Same resolver a machine boots with, so the pack bundles the agent
        // `machine run` would use, not whichever copy happened to sit in a
        // stale data directory.
        let dir = smolvm::agent::AgentManager::resolve_rootfs_path(
            self.rootfs_dir.clone(),
            "find agent rootfs",
        )?;
        debug!(rootfs_dir = %dir.display(), "found agent rootfs");
        Ok(dir)
    }

    /// Find the smolvm binary to embed as the packed runtime.
    ///
    /// The main smolvm binary auto-detects packed mode at startup, so it
    /// serves as both the normal CLI and the packed binary runtime.
    fn find_smolvm_binary(&self) -> smolvm::Result<PathBuf> {
        if let Some(ref path) = self.stub {
            return Ok(path.clone());
        }

        let candidates = [
            // Build output
            Some(PathBuf::from("target/release/smolvm")),
            Some(PathBuf::from("target/debug/smolvm")),
            // Distribution layout: smolvm-bin next to the wrapper script
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("smolvm-bin"))),
            // The running executable itself
            std::env::current_exe().ok(),
            // User data dir
            smolvm_paths::data_dir().map(|d| d.join("smolvm/smolvm-bin")),
        ];

        for candidate in candidates.into_iter().flatten() {
            if candidate.exists() {
                debug!(stub = %candidate.display(), "found smolvm binary for packing");
                return Ok(candidate);
            }
        }

        Err(Error::agent(
            "find smolvm binary",
            "could not find smolvm binary. Build it with:\n  \
             cargo build --release\n\
             Or use --stub to specify the path.",
        ))
    }

    /// Export a layer from the agent.
    ///
    /// The agent streams the layer as a sequence of `LayerData` chunks.
    /// Export a layer from the agent, streaming chunks directly to a file on disk.
    ///
    /// No memory buffering — each 16MB chunk is written to disk as it arrives.
    /// This supports layers of any size without hitting host memory limits.
    fn export_layer_to_file(
        &self,
        client: &mut AgentClient,
        image_digest: &str,
        layer_index: usize,
        dest: &std::path::Path,
        progress_prefix: &str,
    ) -> smolvm::Result<()> {
        use smolvm_protocol::AgentRequest;
        use std::io::Write;
        use std::time::{Duration, Instant};

        const LAYER_EXPORT_TIMEOUT: Duration = Duration::from_secs(600); // 10 minutes

        let request = AgentRequest::ExportLayer {
            image_digest: image_digest.to_string(),
            layer_index,
        };

        let _timeout_guard = client.set_extended_read_timeout(LAYER_EXPORT_TIMEOUT)?;
        client.send_raw(&request)?;

        let mut file = std::fs::File::create(dest).map_err(|e| {
            Error::agent(
                "export layer",
                format!("failed to create {}: {}", dest.display(), e),
            )
        })?;

        let start = Instant::now();
        let mut total_bytes = 0u64;
        let mut last_progress = Instant::now();
        // Pack export legitimately streams multi-GiB layers (a provisioned
        // VM's rootfs with baked venvs / model caches), so it carries the
        // pack ceiling rather than the general file-transfer cap.
        let cap = smolvm::agent::pack_export_max_total();
        loop {
            if start.elapsed() > LAYER_EXPORT_TIMEOUT {
                return Err(Error::agent(
                    "export layer",
                    format!(
                        "layer export timed out after {}s (received {} bytes so far)",
                        LAYER_EXPORT_TIMEOUT.as_secs(),
                        total_bytes
                    ),
                ));
            }

            let response = client.recv_raw()?;
            match response {
                AgentResponse::DataChunk { data, done } => {
                    if !data.is_empty() {
                        // Cap the cumulative export size the same way the file-read
                        // paths do (client.rs): a compromised or buggy guest must not
                        // be able to exhaust the host disk with an endless chunk stream.
                        let next_total = total_bytes.saturating_add(data.len() as u64);
                        if next_total > cap {
                            let _ = std::fs::remove_file(dest);
                            return Err(Error::agent(
                                "export layer",
                                format!(
                                    "guest streamed {} bytes, exceeding the {} byte cap",
                                    next_total, cap
                                ),
                            ));
                        }
                        file.write_all(&data).map_err(|e| {
                            Error::agent("export layer", format!("write failed: {}", e))
                        })?;
                        total_bytes = next_total;

                        // Update progress every 500ms
                        if last_progress.elapsed() >= Duration::from_millis(500) {
                            print!("\r{}... {}", progress_prefix, fmt_bytes(total_bytes));
                            let _ = std::io::stdout().flush();
                            last_progress = Instant::now();
                        }
                    }
                    if done {
                        file.flush().map_err(|e| {
                            Error::agent("export layer", format!("flush failed: {}", e))
                        })?;
                        println!("\r{}... {} done", progress_prefix, fmt_bytes(total_bytes));
                        return Ok(());
                    }
                }
                AgentResponse::Error { message, .. } => {
                    return Err(Error::agent("export layer", message));
                }
                _ => {
                    return Err(Error::agent("export layer", "unexpected response type"));
                }
            }
        }
    }
}

// ============================================================================
// Pack Prune Command
// ============================================================================

/// Clean up cached pack extractions to free disk space.
///
/// Removes old extracted pack caches from ~/.cache/smolvm-pack/ and
/// ~/.cache/smolvm-libs/. On Linux it also removes unreferenced shared pack
/// extractions and immutable COW disk bases. By default keeps the 5 most
/// recently used entries in addition to every artifact referenced by a machine.
///
/// Examples:
///   smolvm pack prune              # keep 5 most recent
///   smolvm pack prune --keep 2     # keep 2 most recent
///   smolvm pack prune --all        # remove everything
///   smolvm pack prune --dry-run    # show what would be removed
///   smolvm pack prune --artifact deadbeef          # remove one pack's extraction
///   smolvm pack prune --artifact ./app.smolmachine # same, named by its file
#[derive(Args, Debug)]
pub struct PackPruneCmd {
    /// Number of unused cached entries to keep (default: 5)
    #[arg(long, default_value = "5", value_name = "N")]
    pub keep: usize,

    /// Remove all unused cached entries (machine references are always retained)
    #[arg(long)]
    pub all: bool,

    /// Show what would be removed without actually removing
    #[arg(long)]
    pub dry_run: bool,

    /// Remove only this pack's shared extraction and COW bases (Linux), named
    /// by its 8-digit checksum (its directory under _shared/) or its
    /// .smolmachine file. Skipped if a machine still references it.
    #[arg(long, value_name = "SHA8|PATH", conflicts_with_all = ["keep", "all"])]
    pub artifact: Option<String>,
}

/// The cache key of an `--artifact` value: the 8-digit checksum itself, or the
/// footer checksum of the `.smolmachine` file it names.
fn artifact_checksum(artifact: &str) -> smolvm::Result<String> {
    let is_checksum = artifact.len() == 8
        && artifact
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if is_checksum {
        return Ok(artifact.to_string());
    }
    let footer = smolvm_pack::packer::read_footer_from_sidecar(artifact).map_err(|e| {
        Error::config(
            format!("read --artifact '{artifact}' as a .smolmachine file"),
            e.to_string(),
        )
    })?;
    Ok(format!("{:08x}", footer.checksum))
}

impl PackPruneCmd {
    pub fn run(self) -> smolvm::Result<()> {
        #[cfg(not(target_os = "linux"))]
        if self.artifact.is_some() {
            return Err(Error::config(
                "pack prune --artifact",
                "shared pack extractions only exist on Linux",
            ));
        }
        let only = self
            .artifact
            .as_deref()
            .map(artifact_checksum)
            .transpose()?;
        let keep = if self.all { 0 } else { self.keep };

        let mut total_freed: u64 = 0;
        let mut total_removed: usize = 0;

        // Validate every machine artifact lease before pruning any cache. A
        // malformed live pointer therefore fails the whole command closed,
        // without first deleting unrelated generic pack caches.
        #[cfg(target_os = "linux")]
        {
            let report = match &only {
                Some(checksum) => {
                    smolvm::artifact_cache::prune_artifact_cache(checksum, self.dry_run)
                }
                None => smolvm::artifact_cache::prune_artifact_caches(keep, self.dry_run),
            }
            .map_err(|error| {
                smolvm::Error::agent("prune shared artifact caches", error.to_string())
            })?;
            if report.referenced_entries > 0 {
                let noun = if report.referenced_entries == 1 {
                    "entry"
                } else {
                    "entries"
                };
                println!(
                    "  retaining {} artifact cache {} referenced by machines",
                    report.referenced_entries, noun
                );
            }
            for entry in report.entries {
                let paths = entry
                    .paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                if self.dry_run {
                    println!(
                        "  would remove artifact cache {}: {} ({})",
                        entry.artifact,
                        paths,
                        crate::cli::format_bytes(entry.allocated_bytes)
                    );
                } else {
                    println!(
                        "  removed artifact cache {}: {} ({})",
                        entry.artifact,
                        paths,
                        crate::cli::format_bytes(entry.allocated_bytes)
                    );
                }
                total_freed = total_freed.saturating_add(entry.allocated_bytes);
                total_removed += 1;
            }
        }

        // Clean pack sidecar cache. --artifact stops at the shared extraction: a
        // pack's entry here also holds its daemon's disks, and packs share libs.
        if let Some(base) = smolvm_paths::cache_dir().filter(|_| only.is_none()) {
            let pack_cache = base.join("smolvm-pack");
            let (freed, removed) = self.prune_cache_dir(&pack_cache, keep, "pack cache")?;
            total_freed += freed;
            total_removed += removed;

            // Clean libs cache
            let libs_cache = base.join("smolvm-libs");
            let (freed, removed) = self.prune_cache_dir(&libs_cache, keep, "libs cache")?;
            total_freed += freed;
            total_removed += removed;
        }

        if total_removed > 0 {
            if self.dry_run {
                println!(
                    "Would remove {} cached entries ({})",
                    total_removed,
                    crate::cli::format_bytes(total_freed)
                );
            } else {
                println!(
                    "Removed {} cached entries, freed {}",
                    total_removed,
                    crate::cli::format_bytes(total_freed)
                );
            }
        } else {
            println!("No cached entries to remove.");
        }

        Ok(())
    }

    fn prune_cache_dir(
        &self,
        base: &std::path::Path,
        keep: usize,
        label: &str,
    ) -> smolvm::Result<(u64, usize)> {
        if !base.exists() {
            return Ok((0, 0));
        }

        // Collect entries with modification time (skip entries we can't stat)
        let mut entries: Vec<(std::path::PathBuf, std::time::SystemTime)> = vec![];
        let read_dir = match std::fs::read_dir(base) {
            Ok(rd) => rd,
            Err(e) => {
                tracing::warn!(error = %e, path = %base.display(), "cannot read {}", label);
                return Ok((0, 0));
            }
        };
        for entry in read_dir {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let metadata = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(error = %e, path = %path.display(), "skipping unreadable entry in {}", label);
                    continue;
                }
            };
            let modified = metadata
                .modified()
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            entries.push((path, modified));
        }

        // Sort by most recently modified (newest first)
        entries.sort_by_key(|b| std::cmp::Reverse(b.1));

        // Remove entries beyond keep count
        let to_remove = if entries.len() > keep {
            &entries[keep..]
        } else {
            return Ok((0, 0));
        };

        let mut freed: u64 = 0;
        let mut removed: usize = 0;

        for (path, _) in to_remove {
            // Skip caches that have active leases (running VMs or daemons).
            if smolvm_pack::extract::has_active_leases(path) {
                println!("  skipping in-use cache: {} (active lease)", path.display());
                continue;
            }

            let size = dir_size(path);
            if self.dry_run {
                println!(
                    "  would remove: {} ({})",
                    path.display(),
                    crate::cli::format_bytes(size)
                );
            } else {
                // Rechecks the leases under the entry's extraction lock, so a
                // run that started since the check above is not cut off.
                match smolvm_pack::extract::remove_unused_cache_entry(path) {
                    Ok(true) => {}
                    Ok(false) => {
                        println!("  skipping in-use cache: {} (active lease)", path.display());
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, path = %path.display(), "failed to remove {}", label);
                        continue;
                    }
                }
            }
            freed += size;
            removed += 1;
        }

        Ok((freed, removed))
    }
}

// ============================================================================
// Push / Pull — registry operations for .smolmachine artifacts
// ============================================================================

/// Push a .smolmachine artifact to a registry.
///
/// Examples:
///   smolvm pack push myapp:v1 -f ./my-app.smolmachine
///   smolvm pack push registry.example.com/myapp:latest -f ./app.smolmachine
#[derive(Args, Debug)]
pub struct PackPushCmd {
    /// Artifact reference (e.g., myapp:v1, registry.example.com/myapp:latest)
    #[arg(value_name = "REFERENCE")]
    pub reference: String,

    /// Path to the .smolmachine file to push
    #[arg(short = 'f', long, value_name = "PATH")]
    pub file: PathBuf,
}

impl PackPushCmd {
    pub fn run(self) -> smolvm::Result<()> {
        if !self.file.exists() {
            return Err(Error::agent(
                "push",
                format!("file not found: {}", self.file.display()),
            ));
        }

        let parsed = smolvm::registry::Reference::parse(&self.reference)
            .map_err(|e| Error::agent("parse reference", e.to_string()))?;
        let settings = smolvm::SmolSettings::load()?;
        let client = build_registry_client(&parsed.registry, &settings.machines)?;

        let repo = parsed.repository();
        let tag = parsed.tag.as_deref().unwrap_or("latest");

        eprintln!(
            "Pushing {} to {}/{}:{}",
            self.file.display(),
            parsed.registry,
            repo,
            tag
        );

        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| Error::agent("create tokio runtime", e.to_string()))?;

        let result = rt
            .block_on(smolvm_registry::push(&client, &repo, tag, &self.file))
            .map_err(|e| Error::agent("registry push", e.to_string()))?;

        eprintln!(
            "Pushed successfully\n  Layer:    {} ({} bytes)\n  Manifest: {}",
            result.layer_digest, result.layer_size, result.manifest_digest,
        );
        Ok(())
    }
}

/// Pull a .smolmachine artifact from a registry.
///
/// Examples:
///   smolvm pack pull myapp:v1
///   smolvm pack pull myapp:v1 -o ./my-app.smolmachine
///   smolvm pack pull registry.example.com/myapp@sha256:abc123...
#[derive(Args, Debug)]
pub struct PackPullCmd {
    /// Artifact reference (e.g., myapp:v1, registry.example.com/myapp:latest)
    #[arg(value_name = "REFERENCE")]
    pub reference: String,

    /// Output path for the downloaded .smolmachine file
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

impl PackPullCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let parsed = smolvm::registry::Reference::parse(&self.reference)
            .map_err(|e| Error::agent("parse reference", e.to_string()))?;
        let settings = smolvm::SmolSettings::load()?;
        let client = build_registry_client(&parsed.registry, &settings.machines)?;

        let repo = parsed.repository();
        let tag_or_digest = parsed
            .digest
            .as_deref()
            .or(parsed.tag.as_deref())
            .unwrap_or("latest");

        let separator = if parsed.digest.is_some() { '@' } else { ':' };
        let qualified = format!("{}/{}{}{}", parsed.registry, repo, separator, tag_or_digest);
        eprintln!("Pulling {qualified}");

        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| Error::agent("create tokio runtime", e.to_string()))?;

        let cache = smolvm_registry::BlobCache::open_default()
            .map_err(|e| Error::agent("open blob cache", e.to_string()))?;

        // Optional brokered P2P peers for this one-shot CLI pull. Process-global
        // env is fine here (single-shot command). Comma-separated node base URLs;
        // empty/unset ⇒ registry-only.
        let blob_peers: Vec<String> = std::env::var("SMOLVM_BLOB_PEERS")
            .ok()
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        // A multi-gigabyte layer takes minutes, and without a bar the command
        // looks hung for all of it. Terminal only: the throttled redraws rely on
        // `\r`, which does nothing in a log file, so a CI run would collect
        // hundreds of stacked lines instead of one.
        let show_progress = std::io::IsTerminal::is_terminal(&std::io::stderr());
        // The layer size is only known once the manifest is fetched, so the bar
        // cannot be built until the first callback carries the total.
        let mut bar: Option<crate::cli::ProgressBar> = None;
        let result = rt
            .block_on(smolvm_registry::pull_with_progress(
                &client,
                &repo,
                tag_or_digest,
                self.output.as_deref(),
                &cache,
                &blob_peers,
                &mut |done, total| {
                    if !show_progress {
                        return;
                    }
                    bar.get_or_insert_with(|| {
                        crate::cli::ProgressBar::new("Downloading", (total > 0).then_some(total))
                    })
                    .update(done);
                },
            ))
            .map_err(|e| Error::agent("registry pull", e.to_string()))?;
        if let Some(bar) = bar.take() {
            bar.finish(result.size);
        }

        if result.cached {
            eprintln!("Using cached blob ({})", result.digest);
        }

        let into_cache = self.output.is_none();
        let dest = self.output.unwrap_or(result.path);
        eprintln!(
            "Pulled successfully -> {} ({})",
            dest.display(),
            crate::cli::format_bytes(result.size),
        );
        if into_cache {
            // The blob path is not meant to be typed: name the artifact by the
            // reference it was pulled as, which reuses this cached copy. The
            // registry host stays in: `--image` sends a bare name to Docker Hub.
            eprintln!(
                "\nCreate a machine from it:\n  smolvm machine create --name <name> --image {qualified}\nList pulled artifacts: smolvm pack list",
            );
        }

        // Warn if the artifact targets a different host platform.
        // This is not an error — the user may be inspecting or transferring
        // the artifact — but it will not run on this host as-is.
        if let Ok(manifest) = smolvm_pack::read_manifest_from_sidecar(&dest) {
            let current = Platform::current().host_oci_platform();
            if manifest.host_platform != current {
                eprintln!(
                    "Warning: this artifact was built for {} and will not run on {} (current platform).\
                     \nTo run on {}, create a new pack:\
                     \n\n  smolvm pack create --image {} -o <output>",
                    manifest.host_platform, current, current, manifest.image,
                );
            }
        }

        Ok(())
    }
}

/// List the .smolmachine artifacts in the local registry cache.
///
/// Shows each pulled reference, the blob it resolved to, and the blob's path,
/// which works anywhere a `.smolmachine` file does. A blob with no reference
/// came from a portable checkpoint or a pull by an older smolvm.
///
/// Examples:
///   smolvm pack list
///   smolvm pack list --json
#[derive(Args, Debug)]
pub struct PackListCmd {
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

impl PackListCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let cache = smolvm_registry::BlobCache::open_default()
            .map_err(|e| Error::agent("open blob cache", e.to_string()))?;
        let artifacts = cache
            .list_artifacts()
            .map_err(|e| Error::agent("list blob cache", e.to_string()))?;

        if self.json {
            let out = serde_json::to_string_pretty(&artifacts)
                .map_err(|e| Error::agent("serialize artifacts", e.to_string()))?;
            println!("{out}");
            return Ok(());
        }
        if artifacts.is_empty() {
            println!("No pulled artifacts. Pull one with: smolvm pack pull <reference>");
            return Ok(());
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut rows: Vec<[String; 5]> = Vec::new();
        for artifact in &artifacts {
            let digest = short_digest(&artifact.digest);
            let size = crate::cli::format_bytes(artifact.size);
            let path = artifact.path.display().to_string();
            if artifact.refs.is_empty() {
                rows.push(["<none>".into(), digest, size, "-".into(), path]);
                continue;
            }
            for pulled in &artifact.refs {
                rows.push([
                    display_reference(pulled),
                    digest.clone(),
                    size.clone(),
                    format_age(now.saturating_sub(pulled.pulled_at)),
                    path.clone(),
                ]);
            }
        }
        let header = ["REFERENCE", "DIGEST", "SIZE", "PULLED", "PATH"];
        let widths: Vec<usize> = (0..4)
            .map(|i| {
                rows.iter()
                    .map(|r| r[i].len())
                    .chain([header[i].len()])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let print = |r: [&str; 5]| {
            println!(
                "{:w0$}  {:w1$}  {:w2$}  {:w3$}  {}",
                r[0],
                r[1],
                r[2],
                r[3],
                r[4],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
            );
        };
        print(header);
        for r in &rows {
            print([&r[0], &r[1], &r[2], &r[3], &r[4]]);
        }
        Ok(())
    }
}

/// `registry/repo:tag`, or `registry/repo@sha256:…` for a digest pull.
fn display_reference(pulled: &smolvm_registry::PulledRef) -> String {
    let separator = if pulled.reference.starts_with("sha256:") {
        '@'
    } else {
        ':'
    };
    format!(
        "{}/{}{}{}",
        pulled.registry, pulled.repository, separator, pulled.reference
    )
}

/// The first 12 hex characters of a `sha256:` digest, as `docker images` shows.
fn short_digest(digest: &str) -> String {
    digest
        .strip_prefix("sha256:")
        .unwrap_or(digest)
        .chars()
        .take(12)
        .collect()
}

/// How long ago, coarsely: `45 seconds ago`, `3 hours ago`, `2 days ago`.
fn format_age(secs: u64) -> String {
    let (n, unit) = match secs {
        0..=59 => (secs, "second"),
        60..=3599 => (secs / 60, "minute"),
        3600..=86_399 => (secs / 3600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

/// Inspect a .smolmachine artifact in a registry without downloading the full artifact.
///
/// Fetches only the OCI manifest and config blob (~1KB total) to display
/// metadata about the packed machine.
///
/// Examples:
///   smolvm pack inspect myapp:v1
///   smolvm pack inspect myapp:v1 --json
#[derive(Args, Debug)]
pub struct PackInspectCmd {
    /// Artifact reference (e.g., myapp:v1, registry.example.com/myapp:latest)
    #[arg(value_name = "REFERENCE")]
    pub reference: String,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

impl PackInspectCmd {
    pub fn run(self) -> smolvm::Result<()> {
        let parsed = smolvm::registry::Reference::parse(&self.reference)
            .map_err(|e| Error::agent("parse reference", e.to_string()))?;
        let settings = smolvm::SmolSettings::load()?;
        let client = build_registry_client(&parsed.registry, &settings.machines)?;

        let repo = parsed.repository();
        let tag_or_digest = parsed
            .digest
            .as_deref()
            .or(parsed.tag.as_deref())
            .unwrap_or("latest");

        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| Error::agent("create tokio runtime", e.to_string()))?;

        rt.block_on(run_inspect(
            &client,
            &parsed,
            &repo,
            tag_or_digest,
            self.json,
        ))
    }
}

async fn run_inspect(
    client: &smolvm_registry::RegistryClient,
    parsed: &smolvm::registry::Reference,
    repo: &str,
    tag_or_digest: &str,
    json_output: bool,
) -> smolvm::Result<()> {
    // Fetch the OCI manifest (~200 bytes), resolving a multi-platform index to
    // this machine's host-platform entry — same as `pull`, so inspect agrees with
    // what pull would actually download instead of rejecting multi-arch tags.
    let manifest_bytes = client
        .get_manifest_resolved(repo, tag_or_digest)
        .await
        .map_err(|e| Error::agent("fetch manifest", e.to_string()))?;

    let oci_manifest: smolvm_registry::OciManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::agent("parse manifest", e.to_string()))?;

    // Extract layer size from OCI manifest.
    let layer_size = oci_manifest.layers.first().map(|l| l.size).unwrap_or(0);
    let layer_digest = oci_manifest
        .layers
        .first()
        .map(|l| l.digest.as_str())
        .unwrap_or("unknown");

    // Fetch config blob (~500 bytes) — contains the PackManifest.
    let config_bytes = client
        .pull_blob(repo, &oci_manifest.config.digest)
        .await
        .map_err(|e| Error::agent("fetch config", e.to_string()))?;

    let pack_manifest: smolvm_pack::PackManifest = serde_json::from_slice(&config_bytes)
        .map_err(|e| Error::agent("parse config", e.to_string()))?;

    if json_output {
        // Include layer size/digest in JSON output.
        let mut json_val: serde_json::Value = serde_json::to_value(&pack_manifest)
            .map_err(|e| Error::agent("serialize", e.to_string()))?;
        if let Some(obj) = json_val.as_object_mut() {
            obj.insert(
                "layer_size".to_string(),
                serde_json::Value::Number(layer_size.into()),
            );
            obj.insert(
                "layer_digest".to_string(),
                serde_json::Value::String(layer_digest.to_string()),
            );
        }
        let json_str = serde_json::to_string_pretty(&json_val)
            .map_err(|e| Error::agent("serialize inspect output", e.to_string()))?;
        println!("{}", json_str);
    } else {
        let full_ref = format!("{}/{}:{}", parsed.registry, repo, tag_or_digest);
        println!("Reference:  {}", full_ref);
        println!("Image:      {}", pack_manifest.image);
        println!("Platform:   {}", pack_manifest.platform);
        {
            let current = Platform::current().host_oci_platform();
            if pack_manifest.host_platform == current {
                println!("Host:       {}", pack_manifest.host_platform);
            } else {
                println!(
                    "Host:       {}  [incompatible — current platform: {}]",
                    pack_manifest.host_platform, current
                );
            }
        }
        println!("CPUs:       {}", pack_manifest.cpus);
        println!("Memory:     {} MiB", pack_manifest.mem);
        if !pack_manifest.entrypoint.is_empty() {
            println!("Entrypoint: {}", pack_manifest.entrypoint.join(" "));
        }
        if !pack_manifest.cmd.is_empty() {
            println!("Cmd:        {}", pack_manifest.cmd.join(" "));
        }
        if let Some(ref wd) = pack_manifest.workdir {
            println!("Workdir:    {}", wd);
        }
        println!("Created:    {}", pack_manifest.created);
        println!("Version:    {}", pack_manifest.smolvm_version);
        println!("Size:       {}", crate::cli::format_bytes(layer_size));
        println!("Digest:     {}", layer_digest);
    }

    Ok(())
}

/// Build a `RegistryClient` from a registry hostname, applying auth from config.
///
/// Delegates to the shared [`smolvm::registry::registry_client`] gate with the
/// `FromConfig` credential source so pack push/pull and the OCI image cache
/// authorize through one identical code path (docker-config → identity token /
/// direct bearer / Basic, plus the docker.io API-host rewrite and mirrors).
fn build_registry_client(
    registry: &str,
    config: &smolvm::registry::RegistryConfig,
) -> smolvm::Result<smolvm_registry::RegistryClient> {
    Ok(smolvm::registry::registry_client(
        registry,
        config,
        &smolvm::registry::PullAuth::FromConfig,
    ))
}

/// Format a byte count as a human-readable string (KB for < 1 MB, MB otherwise).
fn fmt_bytes(bytes: u64) -> String {
    if bytes < 1024 * 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{} MB", bytes / (1024 * 1024))
    }
}

/// A simple terminal spinner that prints a rotating character every 200ms.
/// Stops automatically on drop (error paths) or via explicit `stop()`.
struct Spinner {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Spinner {
    fn start(label: &str) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let label = label.to_string();

        let handle = std::thread::spawn(move || {
            let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
            let mut i = 0;
            while !stop_clone.load(Ordering::Relaxed) {
                print!("\r{} {}\x1b[K", frames[i % frames.len()], label);
                let _ = std::io::Write::flush(&mut std::io::stdout());
                i += 1;
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            print!("\r\x1b[K");
            println!("{} done", label);
        });

        Spinner {
            stop,
            handle: Some(handle),
        }
    }

    fn stop(self) {
        // Drop impl handles the actual shutdown
        drop(self);
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Calculate the total size of a directory (recursive).
fn dir_size(path: &std::path::Path) -> u64 {
    std::fs::read_dir(path)
        .ok()
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| match e.file_type() {
                    // A link is counted as itself, never followed: one in a
                    // pack's tree may point at its own parent, or anywhere.
                    Ok(kind) if kind.is_dir() => dir_size(&e.path()),
                    _ => e.metadata().map(|m| m.len()).unwrap_or(0),
                })
                .sum()
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn dir_size_counts_a_link_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/file"), vec![0u8; 100]).unwrap();
        // a loop back to the top, and a link to a large tree elsewhere
        std::os::unix::fs::symlink("..", dir.path().join("sub/up")).unwrap();
        std::os::unix::fs::symlink("/usr", dir.path().join("usr")).unwrap();
        let size = dir_size(dir.path());
        assert!((100..1000).contains(&size), "{size}");
    }

    #[test]
    fn a_windows_stub_is_written_under_a_name_windows_will_run() {
        // Without `.exe` neither cmd nor PowerShell runs the stub `pack create` prints.
        let cases = [
            (Os::Windows, "p1", "p1.exe"),
            (Os::Windows, "out/my-app-1.2", "out/my-app-1.2.exe"),
            (Os::Windows, "p1.exe", "p1.exe"),
            (Os::Windows, "P1.EXE", "P1.EXE"),
            (Os::Linux, "p1", "p1"),
        ];
        for (os, given, written) in cases {
            assert_eq!(
                stub_output_path(PathBuf::from(given), os),
                PathBuf::from(written),
                "{os}: --output {given}"
            );
        }
    }

    #[test]
    fn an_output_that_names_no_file_to_write_is_refused_before_packing() {
        // Without the check the pack VM boots, pulls and packs, and only the
        // final write fails, as an agent error that names no path.
        fn check(output: &std::path::Path) -> smolvm::Result<()> {
            check_output_dir(output, output)
        }
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        std::fs::write(&file, b"").unwrap();

        let missing = temp.path().join("nodir");
        let err = check(&missing.join("x")).unwrap_err().to_string();
        assert!(
            err.contains(&format!("directory {} does not exist", missing.display())),
            "{err}"
        );
        let err = check(&file.join("x")).unwrap_err().to_string();
        assert!(
            err.contains(&format!("{} is not a directory", file.display())),
            "{err}"
        );

        // Under a file, the parent's metadata fails with NotADirectory.
        let err = check(&file.join("sub").join("x")).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "directory {} does not exist",
                file.join("sub").display()
            )),
            "{err}"
        );

        // A trailing separator or an existing directory names no file to write.
        let err = check(&temp.path().join("nodir/")).unwrap_err().to_string();
        assert!(err.contains("ends in a path separator"), "{err}");
        let err = check(temp.path()).unwrap_err().to_string();
        assert!(
            err.contains(&format!(
                "--output {} is a directory",
                temp.path().display()
            )),
            "{err}"
        );

        // On Windows `dist/` becomes `dist/.exe`; the separator is still seen.
        let requested = temp.path().join("dist/");
        let written = stub_output_path(requested.clone(), Os::Windows);
        let err = check_output_dir(&requested, &written)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ends in a path separator"), "{err}");
        // An existing directory without a separator writes `<dir>.exe` there.
        let dir = temp.path().join("dist");
        std::fs::create_dir(&dir).unwrap();
        check_output_dir(&dir, &stub_output_path(dir.clone(), Os::Windows)).unwrap();

        check(&temp.path().join("x")).unwrap();
        check(std::path::Path::new("x")).unwrap();
    }

    #[test]
    fn pack_list_formats_references_digests_and_ages() {
        let pulled = |reference: &str| smolvm_registry::PulledRef {
            registry: "registry.smolmachines.com".into(),
            repository: "library/pi".into(),
            reference: reference.into(),
            digest: String::new(),
            pulled_at: 0,
        };
        assert_eq!(
            display_reference(&pulled("latest")),
            "registry.smolmachines.com/library/pi:latest"
        );
        assert_eq!(
            display_reference(&pulled("sha256:abc")),
            "registry.smolmachines.com/library/pi@sha256:abc"
        );
        assert_eq!(short_digest("sha256:7197c078314f9a5a9490"), "7197c078314f");
        assert_eq!(format_age(1), "1 second ago");
        assert_eq!(format_age(150), "2 minutes ago");
        assert_eq!(format_age(3600), "1 hour ago");
        assert_eq!(format_age(3 * 86_400), "3 days ago");
    }

    #[test]
    fn prune_artifact_takes_a_checksum_or_a_smolmachine_file() {
        let temp = tempfile::tempdir().unwrap();
        let sidecar = temp.path().join("app.smolmachine");
        let footer = smolvm_pack::format::PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 0,
            manifest_offset: 0,
            manifest_size: 0,
            checksum: 0x0ead_beef,
        };
        std::fs::write(&sidecar, footer.to_bytes()).unwrap();

        assert_eq!(artifact_checksum("cafebabe").unwrap(), "cafebabe");
        assert_eq!(
            artifact_checksum(sidecar.to_str().unwrap()).unwrap(),
            "0eadbeef"
        );
        for rejected in ["cafe", "cafebabe0", "CAFEBABE", "../cafebabe"] {
            assert!(artifact_checksum(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn prune_artifact_excludes_keep_and_all() {
        use clap::Args as _;
        let parse = |args: &[&str]| {
            PackPruneCmd::augment_args(clap::Command::new("prune")).try_get_matches_from(args)
        };
        assert!(parse(&["prune", "--artifact", "cafebabe", "--dry-run"]).is_ok());
        assert!(parse(&["prune", "--artifact", "cafebabe", "--all"]).is_err());
        assert!(parse(&["prune", "--artifact", "cafebabe", "--keep", "1"]).is_err());
    }

    /// Verify that dladdr-based libkrun discovery finds the loaded library.
    ///
    /// This test works because the test binary links against libkrun the same
    /// way the smolvm binary does (via build.rs). If the library is loaded,
    /// find_loaded_libkrun_dir() must return its directory.
    #[test]
    fn find_loaded_libkrun_dir_returns_valid_path() {
        let dir = PackCreateCmd::find_loaded_libkrun_dir();

        // On CI without libkrun, the function returns None — that's fine,
        // the fallback search handles it. But when libkrun IS loaded
        // (which it is for any machine that can run smolvm), it must return
        // a valid directory containing the library.
        if let Some(ref dir) = dir {
            assert!(dir.exists(), "dladdr returned non-existent dir: {:?}", dir);

            let lib_name = smolvm::util::libkrun_filename();
            let lib_path = dir.join(lib_name);
            assert!(
                lib_path.exists(),
                "dladdr dir {:?} does not contain {}",
                dir,
                lib_name
            );
        }
        // If None, libkrun wasn't loaded (e.g., weak link + library not found).
        // This is expected in some CI environments and is not a failure.
    }

    // ── build_registry_client auth path selection ────────────────────────────

    #[test]
    fn build_registry_client_uses_identity_token_when_set() {
        let mut config = smolvm::registry::RegistryConfig::default();
        config.registries.insert(
            "registry.smolmachines.com".to_string(),
            smolvm::registry::RegistryEntry {
                identity_token: Some("eyJ_upstream_jwt".to_string()),
                ..Default::default()
            },
        );

        let client = build_registry_client("registry.smolmachines.com", &config).unwrap();
        assert_eq!(
            client.identity_token(),
            Some("eyJ_upstream_jwt"),
            "identity_token must be passed to with_identity_token()"
        );
    }

    #[test]
    fn build_registry_client_standard_credentials_use_basic_auth() {
        // A real username (not "token") triggers the Docker/OCI Basic challenge path.
        let mut config = smolvm::registry::RegistryConfig::default();
        config.registries.insert(
            "ghcr.io".to_string(),
            smolvm::registry::RegistryEntry {
                username: Some("github_user".to_string()),
                password: Some("ghp_secret".to_string()),
                ..Default::default()
            },
        );

        let client = build_registry_client("ghcr.io", &config).unwrap();
        assert_eq!(client.identity_token(), None);
        assert_eq!(
            client.basic_credentials(),
            Some(("github_user", "ghp_secret")),
            "standard username must route to with_basic_credentials()"
        );
    }

    #[test]
    fn build_registry_client_token_username_sends_direct_bearer() {
        // username="token" is the legacy direct-bearer convention.
        let mut config = smolvm::registry::RegistryConfig::default();
        config.registries.insert(
            "custom.registry.io".to_string(),
            smolvm::registry::RegistryEntry {
                username: Some("token".to_string()),
                password: Some("bearer_value".to_string()),
                ..Default::default()
            },
        );

        let client = build_registry_client("custom.registry.io", &config).unwrap();
        assert_eq!(client.identity_token(), None);
        assert_eq!(client.basic_credentials(), None);
    }

    #[test]
    fn build_registry_client_docker_hub_uses_api_endpoint() {
        // docker.io must map to registry-1.docker.io for Distribution API calls.
        let config = smolvm::registry::RegistryConfig::default();
        let client = build_registry_client("docker.io", &config).unwrap();
        assert_eq!(
            client.base_url(),
            "https://registry-1.docker.io",
            "docker.io must map to registry-1.docker.io"
        );
    }

    #[test]
    fn build_registry_client_identity_token_wins_over_password() {
        // When both are set (shouldn't happen in practice after set_credentials clears
        // identity_token, but we verify the precedence rule is enforced).
        let mut config = smolvm::registry::RegistryConfig::default();
        config.registries.insert(
            "registry.smolmachines.com".to_string(),
            smolvm::registry::RegistryEntry {
                username: Some("user".to_string()),
                password: Some("stale_password".to_string()),
                identity_token: Some("eyJ_identity".to_string()),
                ..Default::default()
            },
        );

        let client = build_registry_client("registry.smolmachines.com", &config).unwrap();
        assert_eq!(
            client.identity_token(),
            Some("eyJ_identity"),
            "identity_token must take precedence over password"
        );
    }

    fn pack_create(image: &str) -> PackCreateCmd {
        PackCreateCmd {
            image: Some(image.to_string()),
            from_vm: None,
            rebase_from_image: false,
            include_workspace: false,
            volumes: Default::default(),
            output: PathBuf::from("test-output"),
            cpus: Some(2),
            mem: Some(1024),
            storage: None,
            oci_platform: None,
            entrypoint: None,
            no_sign: false,
            single_file: false,
            stub: None,
            lib_dir: None,
            rootfs_dir: None,
            smolfile: None,
            dns: None,
            gpu: false,
            staging_dir: None,
            proxy_opts: crate::cli::proxy_opts::ProxyOpts::default(),
        }
    }

    /// A local image carries one platform, so `--oci-platform` has nothing to
    /// select. Refused before anything is staged: the archive here does not
    /// even exist.
    #[test]
    fn a_local_image_with_an_oci_platform_is_refused_before_staging() {
        let rootfs = tempfile::tempdir().unwrap();
        for image in ["./missing.tar", rootfs.path().to_str().unwrap()] {
            let mut cmd = pack_create(image);
            cmd.oci_platform = Some("linux/amd64".to_string());
            let message = cmd.run().expect_err("must be refused").to_string();
            assert!(
                message.contains("--oci-platform") && message.contains(image),
                "{message}"
            );
        }
    }

    /// The pack VM unpacks a local archive onto its own disk, so the disk grows
    /// with the source the way it grows with a registry image's layers.
    #[test]
    fn the_pack_vm_disk_is_sized_from_a_local_source() {
        let source = tempfile::tempdir().unwrap();
        let cmd = pack_create("unused");
        let reference = format!("local-dir:{}", source.path().display());
        assert_eq!(
            cmd.pack_vm_storage_gib(&reference, None),
            PACK_VM_MIN_STORAGE_GIB
        );
        std::fs::File::create(source.path().join("archive.tar"))
            .unwrap()
            .set_len(100 * smolvm::data::consts::BYTES_PER_GIB)
            .unwrap();
        assert_eq!(
            cmd.pack_vm_storage_gib(&reference, None),
            100 * PACK_VM_STORAGE_FACTOR
        );
    }
}

#[cfg(test)]
mod staging_tests {
    use super::*;
    use std::time::Duration;

    // A pack killed mid-run leaves its staging directory behind; the next pack
    // removes it, but never one a running pack still holds, nor anything else.
    #[test]
    fn only_abandoned_staging_directories_are_swept() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let held = create_staging(root.path()).unwrap();
        let abandoned = root.path().join("pack-staging-abandoned");
        std::fs::create_dir(&abandoned).unwrap();
        std::fs::File::create(abandoned.join(STAGING_LOCK)).unwrap();
        let legacy = root.path().join("pack-staging-legacy");
        std::fs::create_dir(&legacy).unwrap();
        let unrelated = root.path().join("vms");
        std::fs::create_dir(&unrelated).unwrap();

        sweep_abandoned_staging(root.path(), Duration::ZERO, Duration::from_secs(3600));

        assert!(
            held.dir.path().exists(),
            "a running pack keeps its directory"
        );
        assert!(!abandoned.exists(), "an unheld directory is removed");
        assert!(
            legacy.exists(),
            "a recent directory without a lock is left alone"
        );
        assert!(unrelated.exists(), "only staging directories are touched");

        sweep_abandoned_staging(root.path(), Duration::ZERO, Duration::ZERO);
        assert!(
            !legacy.exists(),
            "an old directory without a lock is removed"
        );
        assert!(held.dir.path().exists());
    }
}
