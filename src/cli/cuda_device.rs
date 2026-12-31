//! Trusted local development only. The test VMM and broker share guest memory.
use super::machine::RunCmd;
use smol_nvidia::Broker;
use smolvm::{Error, Result};
use std::path::{Path, PathBuf};

fn invalid(reason: &str) -> Error {
    Error::config("--cuda", reason)
}

pub(super) struct Device {
    bundle: PathBuf,
    pub gib: u32,
}

impl Device {
    pub fn attach(
        &self,
        manager: &mut smolvm::agent::AgentManager,
        detached: bool,
    ) -> Result<Option<Broker>> {
        if detached {
            manager.set_detached_gpu(self.bundle.clone(), self.gib);
            return Ok(None);
        }
        let broker = Broker::start_with_device_limit(&self.bundle, self.gib)
            .map_err(|e| invalid(&e.to_string()))?;
        manager.set_test_gpu(&broker);
        Ok(Some(broker))
    }
}

/// Host libraries come only from the installed distribution or an explicit
/// operator override. Never execute a path supplied by a saved machine.
fn installed_bundle(dir: &Path) -> Result<PathBuf> {
    let script = dir.join("prepare-installed.sh");
    if !script.is_file() {
        return Err(invalid(
            "this source build requires a virtual GPU bundle in SMOLVM_CUDA_DEVICE_DIR",
        ));
    }
    let cache = smolvm_paths::data_local_dir()
        .ok_or_else(|| invalid("cannot locate the GPU data directory"))?
        .join("smolvm/nvidia");
    let output = std::process::Command::new("/bin/bash")
        .arg(script)
        .arg(&cache)
        .output()
        .map_err(|e| invalid(&format!("prepare NVIDIA driver: {e}")))?;
    if !output.status.success() {
        return Err(invalid(&format!(
            "prepare NVIDIA driver: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let key = std::str::from_utf8(&output.stdout)
        .unwrap_or_default()
        .trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b'-')
        || key == "."
        || key == ".."
    {
        return Err(invalid("invalid NVIDIA driver cache key"));
    }
    Ok(cache.join(key))
}
fn configured_bundle() -> Result<PathBuf> {
    if std::env::var_os("SMOLVM_BOOT_BINARY").is_some()
        || std::env::var_os("SMOLNV_TEST_BRIDGE").is_some()
        || std::env::var_os("SMOLNV_TEST_DISCOVERY").is_some()
    {
        return Err(invalid("conflicting virtual GPU boot configuration"));
    }
    let dir = smolvm::agent::find_nvidia_lib_dir()
        .ok_or_else(|| invalid("cannot locate the NVIDIA runtime in this smolvm installation"))?;
    let bundle = match std::env::var_os("SMOLVM_CUDA_DEVICE_DIR") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => installed_bundle(&dir)?,
    };
    let bundle = bundle.canonicalize().map_err(|e| invalid(&e.to_string()))?;
    if !bundle.to_str().is_some_and(|s| !s.contains(':'))
        || !bundle.join("broker").is_file()
        || !bundle.join("guest/init").is_file()
    {
        return Err(invalid("invalid virtual GPU bundle"));
    }
    // SAFETY: use the same operator-selected host libraries as the VM launcher.
    let runtime = unsafe { smolvm::agent::KrunFunctions::load(&dir) }.map_err(|e| invalid(&e))?;
    runtime.ensure_nvidia_bridge().map_err(|e| invalid(&e))?;
    Ok(bundle)
}

fn budget_gib(mib: u64) -> Result<u32> {
    if !mib.is_multiple_of(1024) {
        return Err(invalid("--cuda-vram-limit-mib must be a multiple of 1024"));
    }
    if !(1024..=u64::from(Broker::MAX_DEVICE_GIB) * 1024).contains(&mib) {
        return Err(invalid("GPU allocation budget must be 1 to 256 GiB"));
    }
    Ok((mib / 1024) as u32)
}

// A managed driver update may change the cache key. Explicit bundles
// remain pinned. The caller always mounts the freshly resolved guest tree.
fn compatible_mount(saved: &Path, current: &Path) -> bool {
    if saved == current.join("guest") {
        return true;
    }
    if std::env::var_os("SMOLVM_CUDA_DEVICE_DIR").is_some() {
        return false;
    }
    saved.file_name().is_some_and(|s| s == "guest")
        && saved.parent().and_then(Path::parent) == current.parent()
}

/// Host executable selection always comes from the local operator. A
/// persisted mount can constrain that selection, never supply it.
pub(super) fn restart(record: &smolvm::config::VmRecord) -> Result<(PathBuf, u32)> {
    let bundle = configured_bundle()?;
    let mut mounts = record
        .mounts
        .iter()
        .filter(|(_, target, _)| target == "/opt/smolvm-nvidia");
    let Some((host, _, true)) = mounts.next() else {
        return Err(invalid("missing read-only NVIDIA driver mount"));
    };
    if mounts.next().is_some() || !compatible_mount(Path::new(host), &bundle) {
        return Err(invalid(
            "SMOLVM_CUDA_DEVICE_DIR must match the original driver bundle",
        ));
    }
    if record.cuda
        || record.image.is_none()
        || !record.entrypoint.is_empty()
        || record.cmd.first().map(String::as_str) != Some("/opt/smolvm-nvidia/init")
        || record.cmd.len() < 2
    {
        return Err(invalid("incompatible saved virtual GPU workload"));
    }
    let mib = record
        .cuda_vram_limit_mib
        .ok_or_else(|| invalid("missing saved GPU memory budget"))?;
    Ok((bundle, budget_gib(mib)?))
}

/// Have the guest move its CUDA processes' memory off the GPU (`save`) or back
/// (`restore`). A running machine only gives up the device once nothing in it
/// holds GPU memory.
pub(super) fn move_state(
    runtime: &smolvm::embedded::EmbeddedRuntime,
    name: &str,
    action: &str,
) -> Result<()> {
    let command = ["init", "gpu-state", action]
        .iter()
        .enumerate()
        .map(|(i, part)| match i {
            0 | 1 => format!("/opt/smolvm-nvidia/{part}"),
            _ => (*part).to_owned(),
        })
        .collect();
    let options = smolvm::embedded::ExecOptions {
        user: Some("0:0".into()),
        workdir: Some("/".into()),
        timeout: Some(std::time::Duration::from_secs(600)),
        ..Default::default()
    };
    runtime.connect_machine(name)?;
    let (code, _, stderr) = runtime.exec_with_options(name, command, options)?;
    match code {
        0 => Ok(()),
        // An image without glibc cannot load the driver either, and a machine
        // started by an older release has no helper: the pause itself then
        // refuses a GPU that is still in use.
        127 => Ok(()),
        _ => Err(Error::agent(
            &format!("{action} GPU memory"),
            String::from_utf8_lossy(&stderr).trim().to_owned(),
        )),
    }
}

pub(super) fn prepare(
    cmd: &RunCmd,
    params: &mut super::vm_common::CreateVmParams,
) -> Result<Option<Device>> {
    if !cmd.cuda {
        if params.cuda {
            return Err(invalid(
                "pass --cuda explicitly to grant this trusted workload GPU access",
            ));
        }
        return Ok(None);
    }
    if params.image.as_deref().is_none_or(|s| s.trim().is_empty())
        || (cmd.detach
            && !cmd
                .name
                .as_deref()
                .is_some_and(|name| !name.is_empty() && name != "default"))
        || cmd.from.is_some()
        || cmd.auto_graph
        || params.gpu
        || params.forkable
        || params.cuda_fork_pool_size.is_some()
        || params.cuda_vram_limit_mib.is_some()
        || cmd.unprivileged
        || !params.init.is_empty()
        || (!cmd.detach && cmd.name.is_some())
        || cmd
            .mount_socket
            .iter()
            .chain(&params.volume)
            .any(|s| s.contains(":/opt/smolvm-nvidia"))
    {
        return Err(invalid("virtual GPUs require a trusted image without init, branching or conflicting GPU options, and a new non-default --name for --detach"));
    }
    let gib = budget_gib(u64::from(cmd.cuda_vram_limit_mib.unwrap_or(6144)))?;
    let bundle = configured_bundle()?;
    let guest = bundle.join("guest");
    params
        .volume
        .push(format!("{}:/opt/smolvm-nvidia:ro", guest.display()));
    params.cuda = false; // The device owns CUDA setup. Keep the legacy record flag clear.
    super::vm_common::build_vm_record(params)?;
    Ok(Some(Device { bundle, gib }))
}
