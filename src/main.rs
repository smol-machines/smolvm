//! smolvm CLI entry point.

use clap::{CommandFactory, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use smolvm::cli;

/// smolvm - build and run portable, self-contained virtual machines
#[derive(Parser, Debug)]
#[command(name = "smolvm", bin_name = "smolvm")]
#[command(
    about = "Build and run portable, self-contained virtual machines",
    after_help = "Agents: run `smolvm --help` for full documentation including CLI reference and Smolfile schema"
)]
#[command(
    long_about = include_str!("../AGENTS.md")
)]
#[command(version)]
struct Cli {
    /// How a failure is reported on stderr: `text`, or `json` for
    /// `{"error":{"code":"NOT_FOUND","message":"…"}}` with a stable code
    #[arg(long, global = true, value_enum, default_value_t = ErrorFormat::Text)]
    error_format: ErrorFormat,

    /// Keep all smolvm state (machines, images, caches, the database) under
    /// PATH instead of the user's default directories, for example to run a
    /// second engine version beside an installed one.
    #[arg(long, global = true, value_name = "PATH")]
    state_dir: Option<std::path::PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ErrorFormat {
    Text,
    Json,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Manage machines (create, start, stop, exec)
    // Boxed: the machine arg structs dwarf every other variant.
    #[command(subcommand, visible_alias = "vm")]
    Machine(Box<cli::machine::MachineCmd>),

    /// Start the HTTP API server for programmatic control
    #[command(subcommand)]
    Serve(cli::serve::ServeCmd),

    /// Package and run self-contained VM executables
    #[command(subcommand)]
    Pack(Box<cli::pack::PackCmd>),

    /// Manage smolvm configuration (registries, defaults)
    #[command(subcommand)]
    Config(cli::config::ConfigCmd),

    /// Serve the Docker Engine API: docker, Compose and Testcontainers run
    /// every container as a machine
    #[cfg(unix)]
    Engine(cli::engine::EngineCmd),

    /// Manage named volumes (`-v NAME:/path`): what the store keeps, and
    /// deleting one
    #[cfg(unix)]
    #[command(subcommand)]
    Volume(cli::volume::VolumeCmd),

    /// Print a shell completion script to stdout
    #[command(after_help = cli::completion::AFTER_HELP)]
    Completion {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },

    /// Internal: boot a VM subprocess (not for direct use)
    #[command(name = "_boot-vm", hide = true)]
    BootVm {
        /// Path to boot config JSON file
        config: std::path::PathBuf,
    },

    /// Internal: boot with durable startup ownership (not for direct use)
    #[command(name = "_boot-vm-owned", hide = true)]
    BootVmOwned {
        config: std::path::PathBuf,
        token: String,
    },

    /// Internal: run the shared CUDA daemon (not for direct use)
    #[command(name = "_cuda-daemon", hide = true)]
    CudaDaemon {
        /// Control-socket path to bind
        socket: std::path::PathBuf,
    },

    /// Internal: serve one isolating fork-clone connection in its own process
    /// (Path 3 per-clone worker; not for direct use)
    #[command(name = "_cuda-clone-worker", hide = true)]
    CudaCloneWorker {
        /// Accepted connection fd handed over by the daemon
        fd: i32,
    },

    /// Internal: own an NVIDIA MPS controller until the CUDA daemon exits
    #[command(name = "_cuda-mps-supervisor", hide = true)]
    CudaMpsSupervisor {
        /// Bidirectional lifecycle fd handed over by the CUDA daemon
        fd: i32,
    },

    /// Internal: broker a host video encoder for one VM
    #[command(name = "_video-encoder", hide = true)]
    VideoEncoder {
        /// Mode-0600 Unix socket used by the owning VMM
        #[arg(long)]
        socket: std::path::PathBuf,
        /// VMM process whose lifetime owns this helper
        #[arg(long)]
        owner_pid: u32,
        /// Per-VM uid to drop to before accepting encoder sessions
        #[arg(long, requires = "run_as_gid")]
        run_as_uid: Option<u32>,
        /// Primary gid paired with `run_as_uid`
        #[arg(long, requires = "run_as_uid")]
        run_as_gid: Option<u32>,
    },

    /// Internal: relay a host serial device to one VM (`--serial`)
    #[command(name = "_serial-bridge", hide = true)]
    SerialBridge {
        /// Host serial device
        #[arg(long)]
        device: std::path::PathBuf,
        /// Line speed
        #[arg(long)]
        baud: u32,
        /// Mode-0600 Unix socket the owning VMM dials
        #[arg(long)]
        socket: std::path::PathBuf,
        /// VMM process whose lifetime owns this helper
        #[arg(long)]
        owner_pid: u32,
        /// Per-VM uid to drop to once the device is open
        #[arg(long, requires = "run_as_gid")]
        run_as_uid: Option<u32>,
        /// Primary gid paired with `run_as_uid`
        #[arg(long, requires = "run_as_uid")]
        run_as_gid: Option<u32>,
    },

    /// Internal: hold a machine's private tmpfs until the VMM at the other
    /// end of stdin is gone (not for direct use)
    #[command(name = "_tmpfs-holder", hide = true)]
    TmpfsHolder,

    /// Internal: clean up an ephemeral VM after its command exits (not for direct use)
    #[command(name = "_cleanup-ephemeral", hide = true)]
    CleanupEphemeral {
        /// Ephemeral VM name (its data dir + DB record are both keyed by this)
        vm_name: String,
        /// VM process PID
        pid: i32,
        /// Process start time for PID-reuse verification (0 = unknown, skips strict check)
        start_time: u64,
    },
}

/// Executable file stems that are a normal smolvm install, not a packed stub
/// that lost its sidecar.
///
/// `smolvm-bin` is the real binary the installer lays down; the `smolvm` on the
/// user's PATH is a launcher script that sets the library path and `exec`s it.
/// So on every ordinary invocation `current_exe()` is `smolvm-bin`, and treating
/// that as suspicious means warning every user on every command.
const PLAIN_CLI_NAMES: [&str; 2] = ["smolvm", "smolvm-bin"];

/// The "you appear to be a packed stub without its assets" note, or `None` when
/// this executable name is a normal install.
///
/// Split out from `main` so the name rule is testable — the regression this
/// guards against (warning on the shipped `smolvm-bin`) is invisible in a unit
/// test of anything coarser.
fn stray_stub_note(exe: &std::path::Path) -> Option<String> {
    let exe_stem = exe.file_stem()?.to_string_lossy();
    if PLAIN_CLI_NAMES.contains(&exe_stem.as_ref()) {
        return None;
    }
    let sidecar = smolvm_pack::sidecar_path_for(exe);
    let sidecar = sidecar.file_name()?.to_string_lossy();
    Some(format!(
        "note: no packed assets found for '{exe_stem}' (looked for a \
         '{sidecar}' sidecar next to the executable); \
         running as the plain smolvm CLI. If this is a packed \
         binary, keep its .smolmachine file alongside it."
    ))
}

/// `--state-dir` must take effect before anything computes a path, which is
/// before clap runs, so it is read from argv here and handed to the
/// `SMOLVM_DATA_DIR` root that child processes inherit. Arguments after `--`
/// belong to the workload and are never read. A relative path is made
/// absolute so children started in another directory agree on it.
fn state_dir_from_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = match arg.to_str() {
            Some("--") => return None,
            Some("--state-dir") => args.next()?,
            Some(other) => match other.strip_prefix("--state-dir=") {
                Some(value) => value.into(),
                None => continue,
            },
            None => continue,
        };
        let path = std::path::PathBuf::from(value);
        return Some(if path.is_absolute() {
            path
        } else {
            std::env::current_dir().ok()?.join(path)
        });
    }
    None
}

fn main() {
    cli::broken_pipe::install();
    cli::broken_pipe::run(run_cli);
}

fn run_cli() {
    if let Err(error) =
        smolvm::ssh::apply_proxy_context(&std::env::args_os().skip(1).collect::<Vec<_>>())
    {
        eprintln!("SSH startup failed: {error:#}");
        std::process::exit(2);
    }
    // Lets pack extraction pick host-side layers when this host's virtiofs
    // server can present their recorded ownership.
    smolvm_pack::extract::set_host_layers_probe(smolvm::agent::host_layers_supported);
    // Honor an explicit SMOLVM_DATA_DIR for EVERY command (so the CLI and serve
    // agree on where smolvm state lives) before anything computes a path. The
    // auto /var/lib/smolvm default is serve-only (applied in its run()). Done
    // first, single-threaded, so the set_var is safe.
    if let Some(dir) = state_dir_from_args(std::env::args_os().skip(1)) {
        std::env::set_var("SMOLVM_DATA_DIR", dir);
    }
    smolvm::process::apply_system_data_root(/* allow_auto */ false);

    // Auto-detect packed binary mode BEFORE parsing the normal CLI.
    // If this executable has a `.smolmachine` sidecar, appended assets,
    // or a Mach-O section with packed data, run as a packed binary instead.
    //
    // EXCEPTION: skip auto-detection when re-invoked as `_boot-vm`. On Windows
    // (and any non-fork path) pack rehydrate boots the VM by re-spawning this
    // same packed executable as `current_exe _boot-vm <config.json>`. That child
    // still carries the packed footer/sidecar, so without this guard it would
    // re-trigger packed-mode detection and rehydrate again instead of booting
    // the VM from the config it was handed.
    // Internal re-invocations (`_boot-vm`, `_cuda-daemon`) run the same packed
    // executable but must do their job, not re-trigger packed rehydration.
    let internal = matches!(
        std::env::args_os()
            .nth(1)
            .as_deref()
            .and_then(|s| s.to_str()),
        Some("_boot-vm")
            | Some("_boot-vm-owned")
            | Some("_cuda-daemon")
            | Some("_cuda-clone-worker")
            | Some("_cuda-mps-supervisor")
            | Some("_video-encoder")
            | Some("_tmpfs-holder")
    );
    if !internal {
        if let Some(mode) = smolvm_pack::detect_packed_mode() {
            cli::pack_run::run_as_packed_binary(mode);
        }
        // A packed stub separated from its `.smolmachine` sidecar is
        // byte-identical to the plain CLI, so detection can't hard-fail —
        // but silently becoming a different program strands users (QA
        // BUG-167). An unexpected executable name is the tell: say what
        // happened before falling through to the normal CLI.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(note) = stray_stub_note(&exe) {
                eprintln!("{note}");
            }
        }
    }

    let cli = Cli::parse();
    let error_format = cli.error_format;
    // Initialize logging based on RUST_LOG or default to warn
    init_logging();

    tracing::debug!(version = smolvm::VERSION, "starting smolvm");

    // Execute command
    // Note: orphan cleanup is handled per-command (skipped for ephemeral `machnie run`).
    let result = match cli.command {
        Commands::Machine(cmd) => (*cmd).run(),
        Commands::Serve(cmd) => cmd.run(),
        Commands::Pack(cmd) => (*cmd).run(),
        Commands::Config(cmd) => cmd.run(),
        #[cfg(unix)]
        Commands::Engine(cmd) => cmd.run(),
        #[cfg(unix)]
        Commands::Volume(cmd) => cmd.run(),
        Commands::Completion { shell } => {
            let mut cmd = cli::completion::without_hidden(&Cli::command());
            cli::completion::print(shell, &mut cmd).map_err(smolvm::Error::Io)
        }
        Commands::BootVm { config } => smolvm::internal_boot::run(config),
        Commands::BootVmOwned { config, token } => smolvm::internal_boot::run_owned(config, token),
        #[cfg(unix)]
        Commands::CudaDaemon { socket } => {
            smolvm::cuda_daemon::run(&socket).map_err(smolvm::Error::Io)
        }
        #[cfg(not(unix))]
        Commands::CudaDaemon { .. } => Err(smolvm::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the shared CUDA daemon is unix-only",
        ))),
        #[cfg(unix)]
        Commands::CudaCloneWorker { fd } => {
            smolvm::cuda_daemon::run_clone_worker(fd).map_err(smolvm::Error::Io)
        }
        #[cfg(not(unix))]
        Commands::CudaCloneWorker { .. } => Err(smolvm::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the CUDA clone worker is unix-only",
        ))),
        #[cfg(target_os = "linux")]
        Commands::CudaMpsSupervisor { fd } => {
            smolvm::cuda_daemon::run_mps_supervisor(fd).map_err(smolvm::Error::Io)
        }
        #[cfg(not(target_os = "linux"))]
        Commands::CudaMpsSupervisor { .. } => Err(smolvm::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "NVIDIA MPS supervision is Linux-only",
        ))),
        Commands::VideoEncoder {
            socket,
            owner_pid,
            run_as_uid,
            run_as_gid,
        } => smolvm::agent::video::run_helper(&socket, owner_pid, run_as_uid.zip(run_as_gid))
            .map_err(smolvm::Error::Io),
        Commands::SerialBridge {
            device,
            baud,
            socket,
            owner_pid,
            run_as_uid,
            run_as_gid,
        } => smolvm::agent::serial_bridge::run_helper(
            &device,
            baud,
            &socket,
            owner_pid,
            run_as_uid.zip(run_as_gid),
        )
        .map_err(smolvm::Error::Io),
        Commands::TmpfsHolder => {
            smolvm::process::hold_until_stdin_closes();
            Ok(())
        }
        Commands::CleanupEphemeral {
            vm_name,
            pid,
            start_time,
        } => {
            cli::cleanup_ephemeral::run(&vm_name, pid, start_time);
            Ok(())
        }
    };

    // Handle errors
    if let Err(e) = result {
        tracing::debug!(error = %e, "command failed");
        match error_format {
            ErrorFormat::Text => eprintln!("Error: {}", e),
            ErrorFormat::Json => eprintln!(
                "{}",
                serde_json::json!({ "error": { "code": e.code(), "message": e.to_string() } })
            ),
        }
        std::process::exit(1);
    }
}

/// Initialize the tracing subscriber.
///
/// JSON mode is enabled via `SMOLVM_LOG_FORMAT=json` env var or when
/// running as `smolvm serve --json-logs`. Default is human-readable.
fn init_logging() {
    let json = std::env::var("SMOLVM_LOG_FORMAT")
        .map(|v| v == "json")
        .unwrap_or(false);

    // Skip EnvFilter::try_from_default_env() when RUST_LOG is not set —
    // avoids parsing an env var that doesn't exist.
    let filter = match std::env::var_os("RUST_LOG") {
        Some(_) => {
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("smolvm=warn"))
        }
        None => EnvFilter::new("smolvm=warn"),
    };

    if json {
        tracing_subscriber::fmt()
            .json()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_current_span(true)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn state_dir_is_read_before_the_workload_arguments_only() {
        let args = |list: &[&str]| {
            list.iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
        };
        let absolute = std::env::temp_dir().join("smol state");
        let path = absolute.to_str().unwrap();
        assert_eq!(
            state_dir_from_args(args(&["--state-dir", path, "machine", "ls"])),
            Some(absolute.clone())
        );
        assert_eq!(
            state_dir_from_args(args(&["machine", "ls", &format!("--state-dir={path}")])),
            Some(absolute)
        );
        assert_eq!(
            state_dir_from_args(args(&["machine", "run", "--", "app", "--state-dir", "/x"])),
            None
        );
        assert_eq!(
            state_dir_from_args(args(&["machine", "ls", "--state-dir"])),
            None
        );
        let relative = state_dir_from_args(args(&["--state-dir", "state", "machine", "ls"]))
            .expect("a relative state dir is accepted");
        assert!(relative.is_absolute() && relative.ends_with("state"));
    }

    #[test]
    fn state_dir_is_a_global_flag() {
        assert!(
            Cli::try_parse_from(["smolvm", "--state-dir", "/srv/smol", "machine", "ls"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["smolvm", "machine", "ls", "--state-dir", "/srv/smol"]).is_ok()
        );
    }

    #[test]
    fn the_shipped_binary_name_is_not_flagged() {
        // The regression this file exists to prevent: install.sh ships
        // `smolvm-bin` behind a `smolvm` launcher, so flagging it printed a
        // note on EVERY command of a correct install (shipped in 1.7.0).
        assert_eq!(stray_stub_note(Path::new("smolvm-bin")), None);
    }

    #[test]
    fn the_launcher_name_is_not_flagged() {
        assert_eq!(stray_stub_note(Path::new("smolvm")), None);
    }

    #[test]
    fn completion_parses_a_known_shell_and_rejects_an_unknown_one() {
        assert!(Cli::try_parse_from(["smolvm", "completion", "bash"]).is_ok());
        let err = Cli::try_parse_from(["smolvm", "completion", "nushell"]).unwrap_err();
        let rendered = err.to_string();
        assert!(
            rendered.contains("nushell") || rendered.contains("possible value"),
            "{rendered}"
        );
    }

    #[test]
    fn completion_scripts_offer_public_commands_only() {
        use clap_complete::Shell;

        for shell in [
            Shell::Bash,
            Shell::Elvish,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Zsh,
        ] {
            let mut buf = Vec::new();
            let mut cmd = cli::completion::without_hidden(&Cli::command());
            cli::completion::write(shell, &mut cmd, &mut buf).unwrap();
            let script = String::from_utf8(buf).expect("completion script is utf-8");
            assert!(
                !script.contains('\u{1b}'),
                "{shell:?} script contains ANSI styling"
            );
            assert!(
                script.contains("machine") && script.contains("completion"),
                "{shell:?} script is missing public commands"
            );
            assert!(
                script.contains("--net") || script.contains("-l net"),
                "{shell:?} script is missing flags"
            );
            assert!(
                script_offers_vm_alias(shell, &script),
                "{shell:?} script dropped the vm alias:\n{script}"
            );
            for hidden in [
                "_boot-vm",
                "_cuda-daemon",
                "_cuda-clone-worker",
                "_cuda-mps-supervisor",
                "_video-encoder",
                "_tmpfs-holder",
                "_cleanup-ephemeral",
            ] {
                assert!(
                    !script.contains(hidden),
                    "{shell:?} script offers hidden command {hidden}"
                );
            }
        }
    }

    fn script_offers_vm_alias(shell: clap_complete::Shell, script: &str) -> bool {
        match shell {
            clap_complete::Shell::Bash => script.contains("smolvm,vm)"),
            clap_complete::Shell::Fish => script.contains("-a \"vm\""),
            clap_complete::Shell::Zsh => script.contains("'vm:"),
            clap_complete::Shell::PowerShell => script.contains("'vm', 'vm'"),
            clap_complete::Shell::Elvish => script.contains("vm '"),
            _ => false,
        }
    }

    #[test]
    fn a_renamed_stub_is_still_flagged() {
        let note = stray_stub_note(Path::new("myapp")).expect("a foreign name should warn");
        assert!(
            note.contains("myapp.smolmachine"),
            "names the sidecar to add"
        );
        // The lookup appends to the whole file name, extension included.
        let note = stray_stub_note(Path::new("myapp.exe")).expect("a foreign name should warn");
        assert!(
            note.contains("'myapp.exe.smolmachine'"),
            "names the sidecar the stub looks for"
        );
        assert!(
            note.contains("plain smolvm CLI"),
            "says what it fell back to"
        );
    }
}
