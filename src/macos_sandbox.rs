//! Confine a macOS VMM with a per-machine Seatbelt profile.
//!
//! On Linux a VMM is confined by seccomp, Landlock and a uid of its own. On
//! macOS it runs as the invoking user, so a bug the guest can reach in a device
//! (virtio-fs, net, blk, vsock) would otherwise yield that user's whole
//! account: their files, their keychain, and other machines' environments,
//! where credential values live. `_boot-vm` therefore installs a profile that
//! denies everything except what this one machine needs, before libkrun loads.
//!
//! Hypervisor.framework needs no rule: the entitlement is the process's own.

use std::ffi::{CStr, CString};
use std::io;
use std::os::raw::{c_char, c_int};
use std::path::{Path, PathBuf};

/// What one machine's VMM may reach.
#[derive(Debug, Default, Clone)]
pub struct Grants {
    /// Files and trees it may read: its root filesystem, libraries, the disk
    /// templates its disks are backed by, read-only mounts.
    pub read: Vec<PathBuf>,
    /// Files and trees it may read, write and create in: its own directory,
    /// writable mounts and disks, its logs.
    pub write: Vec<PathBuf>,
    /// Unix sockets outside those trees it may connect to (the SSH agent, a
    /// host socket mounted into the guest).
    pub connect: Vec<PathBuf>,
    /// Where libkrun keeps guest-RAM files (`$TMPDIR`, else `/tmp`), named
    /// `smolvm-guest-ram-<pid>[-…]` after the VMM that made them.
    pub ram_dir: Option<PathBuf>,
    /// The VMM whose guest-RAM files a branch maps copy-on-write: its source.
    pub ram_source_pid: Option<u32>,
    /// The machine has a GPU: virglrenderer drives the Apple GPU through Metal.
    pub gpu: bool,
    /// The user's keychain directory, granted with the keychain services only
    /// to a machine with a credential that names a keychain item.
    pub keychain: Option<PathBuf>,
}

extern "C" {
    // libsystem_sandbox, part of libSystem. Deprecated in the SDK headers but
    // stable and in use (sandbox-exec is a wrapper around it); flags 0 means
    // `profile` is the profile text itself.
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

/// Install the profile for `grants` on this process and every thread it has
/// or will have. Irreversible.
pub fn confine(grants: &Grants) -> io::Result<()> {
    let profile = CString::new(profile(grants))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "profile holds a NUL byte"))?;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: `profile` is a valid C string for the call; `error` is written
    // only on failure, then read once and freed with the matching function.
    let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    if rc == 0 {
        return Ok(());
    }
    let message = if error.is_null() {
        "sandbox_init failed".to_string()
    } else {
        // SAFETY: a non-null error is a NUL-terminated string owned by libsandbox.
        let message = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(error) };
        message
    };
    Err(io::Error::other(message))
}

/// The Seatbelt profile for `grants`. Later rules win, so the denials that
/// must hold whatever was granted come last.
pub fn profile(grants: &Grants) -> String {
    let mut p = String::from(
        "(version 1)\n\
         (deny default)\n\
         (import \"system.sb\")\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         ; Resolving a granted path stats the directories above it.\n\
         (allow file-read-metadata)\n\
         (allow file-read* file-write-data file-ioctl\n\
         \x20   (literal \"/dev/null\") (literal \"/dev/zero\")\n\
         \x20   (literal \"/dev/random\") (literal \"/dev/urandom\"))\n\
         ; TSI and virtio-net: the guest's sockets are made on the host.\n\
         (allow system-socket)\n\
         (allow network-outbound (remote ip \"*:*\"))\n\
         (allow network-inbound (local ip \"*:*\"))\n\
         (allow network-bind (local ip \"*:*\"))\n\
         ; Name resolution for TSI and the guest's DNS: the forwarder follows\n\
         ; the host's resolvers in /etc/resolv.conf, a link into /var/run.\n\
         (allow file-read* (literal \"/private/etc/resolv.conf\")\n\
         \x20   (literal \"/private/var/run/resolv.conf\") (literal \"/private/etc/hosts\"))\n\
         (allow mach-lookup (global-name \"com.apple.dnssd.service\"))\n\
         (allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n\
         ; A socket path too long for sun_path is reached through a private\n\
         ; directory of links in /tmp (krun_socket::SocketPath). File access\n\
         ; only: Seatbelt checks the file a link leads to, so a link there\n\
         ; opens nothing else.\n\
         (allow file-read* file-write* (regex #\"^/private/tmp/ks-[^/]+(/[^/]+)?$\"))\n\
         ; Watching mounted folders for changes.\n\
         (allow mach-lookup (global-name \"com.apple.FSEvents\"))\n",
    );
    let read = expand(&grants.read);
    let write = expand(&grants.write);
    let connect = expand(&grants.connect);
    if !read.is_empty() || !write.is_empty() {
        // Guest RAM restored from a checkpoint file is mapped executable.
        p.push_str("(allow file-read* file-map-executable");
        for path in read.iter().chain(&write) {
            push_filter(&mut p, path);
        }
        p.push_str(")\n");
    }
    if !write.is_empty() {
        p.push_str("(allow file-write*");
        for path in &write {
            push_filter(&mut p, path);
        }
        p.push_str(")\n");
        // Sockets the VMM listens on or reaches in its own trees: the agent's
        // vsock bridge, an exposed guest socket, the Docker socket.
        p.push_str("(allow network-bind network-outbound network-inbound");
        for path in &write {
            push_filter(&mut p, path);
        }
        p.push_str(")\n");
    }
    if !connect.is_empty() {
        p.push_str("(allow network-outbound");
        for path in &connect {
            push_filter(&mut p, path);
        }
        p.push_str(")\n");
    }
    if let Some(dir) = &grants.ram_dir {
        for dir in expand(std::slice::from_ref(dir)) {
            let prefix = format!(
                "^{}/smolvm-guest-ram-",
                regex_escape(&dir.to_string_lossy())
            );
            // Its own RAM: made, mapped, punched and cloned for checkpoints.
            p.push_str(&format!(
                "(allow file-read* file-write* file-map-executable (regex #\"{prefix}{}(-[^/]*)?$\"))\n",
                std::process::id()
            ));
            // A branch maps its source's RAM copy-on-write, and reads nothing else.
            if let Some(pid) = grants.ram_source_pid {
                p.push_str(&format!(
                    "(allow file-read* file-map-executable (regex #\"{prefix}{pid}(-[^/]*)?$\"))\n"
                ));
            }
            // Removing the RAM files of VMMs that died without doing so lists
            // the directory and unlinks them, never reads them.
            p.push_str(&format!(
                "(allow file-read-data (literal {}))\n\
                 (allow file-write-unlink (regex #\"{prefix}[0-9]+(-[^/]*)?$\"))\n",
                quote(&dir)
            ));
        }
    }
    if grants.gpu {
        // Metal reaches the GPU through these user clients only.
        p.push_str(
            "(allow iokit-open (iokit-user-client-class \"AGXDeviceUserClient\" \"IOSurfaceRootUserClient\"))\n\
             (allow iokit-get-properties)\n",
        );
    }
    if let Some(keychains) = &grants.keychain {
        p.push_str(
            "(allow mach-lookup\n\
             \x20   (global-name \"com.apple.SecurityServer\")\n\
             \x20   (global-name \"com.apple.securityd.xpc\")\n\
             \x20   (global-name \"com.apple.security.keychaind\")\n\
             \x20   (global-name \"com.apple.trustd\"))\n",
        );
        p.push_str("(allow file-read* file-write*");
        for path in expand(std::slice::from_ref(keychains)) {
            p.push_str(&format!(" (subpath {})", quote(&path)));
        }
        p.push_str(")\n");
    }
    // Other processes of this user, other VMMs among them, keep their
    // information, and on older macOS their environment where credential
    // values live, to themselves. Neither `(deny default)` nor a denial
    // targeting `others` covers them: deny every process, then allow itself.
    p.push_str("(deny process-info*)\n(allow process-info* (target self))\n");
    p
}

/// Each path as written and as the kernel resolves it (`/tmp` is
/// `/private/tmp`); Seatbelt matches the resolved one. A path not made yet
/// resolves through its nearest existing ancestor.
fn expand(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        if !path.is_absolute() {
            continue;
        }
        for candidate in [path.clone(), resolve(path)] {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
    }
    out
}

fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let mut missing = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        if let Some(name) = current.file_name() {
            missing.push(name.to_os_string());
        }
        if let Ok(real) = parent.canonicalize() {
            let mut out = real;
            for name in missing.iter().rev() {
                out.push(name);
            }
            return out;
        }
        current = parent;
    }
    path.to_path_buf()
}

/// A directory grants everything under it; a file only itself.
fn push_filter(profile: &mut String, path: &Path) {
    let kind = if path.is_dir() { "subpath" } else { "literal" };
    profile.push_str(&format!(" ({kind} {})", quote(path)));
}

/// Text matched literally inside a profile regex.
fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.^$|?*+()[]{}\"".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A path as a profile string literal.
fn quote(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    const CHILD: &str = "SMOLVM_SANDBOX_TEST_CHILD";

    /// Run `name` in a fresh process of this test binary, where it confines
    /// itself; the test process stays unconfined.
    fn in_child(name: &str, env: &[(&str, &Path)]) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1");
        for (key, value) in env {
            command.env(key, value);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{name} in a confined process:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn denied(result: io::Result<impl Sized>) -> bool {
        matches!(result, Err(e) if e.raw_os_error() == Some(libc::EPERM)
            || e.raw_os_error() == Some(libc::EACCES))
    }

    /// Whether this process can read `pid`'s process information.
    fn sees(pid: libc::pid_t) -> bool {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
        // SAFETY: `info` is valid for `size` bytes.
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        read == size
    }

    #[test]
    fn a_confined_process_reaches_only_its_grants() {
        let mine = tempfile::tempdir().unwrap();
        let theirs = tempfile::tempdir().unwrap();
        std::fs::write(mine.path().join("disk"), b"mine").unwrap();
        std::fs::write(theirs.path().join("secret"), b"theirs").unwrap();
        let _listener = UnixListener::bind(theirs.path().join("s")).unwrap();
        in_child(
            "macos_sandbox::tests::confined_grants",
            &[("MINE", mine.path()), ("THEIRS", theirs.path())],
        );
    }

    #[test]
    fn confined_grants() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let mine = PathBuf::from(std::env::var_os("MINE").unwrap());
        let theirs = PathBuf::from(std::env::var_os("THEIRS").unwrap());
        let parent = std::os::unix::process::parent_id() as libc::pid_t;
        // Unconfined, this process reads its parent's process information.
        assert!(sees(parent));
        confine(&Grants {
            write: vec![mine.clone()],
            ..Default::default()
        })
        .unwrap();

        assert_eq!(std::fs::read(mine.join("disk")).unwrap(), b"mine");
        std::fs::write(mine.join("new"), b"x").unwrap();
        let _own = UnixListener::bind(mine.join("own.sock")).unwrap();
        UnixStream::connect(mine.join("own.sock")).unwrap();

        assert!(denied(std::fs::read(theirs.join("secret"))));
        assert!(denied(std::fs::write(theirs.join("new"), b"x")));
        assert!(denied(std::fs::read_dir(&theirs)));
        assert!(denied(UnixStream::connect(theirs.join("s"))));
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        assert!(denied(std::fs::read_dir(home.join("Library/Keychains"))));
        // Other processes of the same user keep their information to themselves.
        assert!(!sees(parent));
        assert!(sees(std::process::id() as libc::pid_t));
    }

    #[test]
    fn a_read_grant_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rootfs"), b"r").unwrap();
        in_child(
            "macos_sandbox::tests::confined_read_only",
            &[("READ", dir.path())],
        );
    }

    #[test]
    fn confined_read_only() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let dir = PathBuf::from(std::env::var_os("READ").unwrap());
        confine(&Grants {
            read: vec![dir.clone()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(std::fs::read(dir.join("rootfs")).unwrap(), b"r");
        assert!(denied(std::fs::write(dir.join("rootfs"), b"w")));
        assert!(denied(std::fs::write(dir.join("new"), b"w")));
    }

    #[test]
    fn a_branch_reads_only_its_sources_ram() {
        let ram = tempfile::tempdir().unwrap();
        for pid in [11, 22] {
            std::fs::write(ram.path().join(format!("smolvm-guest-ram-{pid}")), b"ram").unwrap();
        }
        std::fs::write(ram.path().join("other"), b"x").unwrap();
        in_child("macos_sandbox::tests::confined_ram", &[("RAM", ram.path())]);
    }

    #[test]
    fn confined_ram() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let ram = PathBuf::from(std::env::var_os("RAM").unwrap());
        confine(&Grants {
            ram_dir: Some(ram.clone()),
            ram_source_pid: Some(11),
            ..Default::default()
        })
        .unwrap();
        let own = ram.join(format!("smolvm-guest-ram-{}-restore-0", std::process::id()));
        std::fs::write(&own, b"mine").unwrap();
        assert_eq!(std::fs::read(&own).unwrap(), b"mine");
        assert_eq!(
            std::fs::read(ram.join("smolvm-guest-ram-11")).unwrap(),
            b"ram"
        );
        assert!(denied(std::fs::write(
            ram.join("smolvm-guest-ram-11"),
            b"w"
        )));
        assert!(denied(std::fs::read(ram.join("smolvm-guest-ram-22"))));
        assert!(denied(std::fs::read(ram.join("other"))));
        // A dead VMM's leftover is removed without being read.
        std::fs::remove_file(ram.join("smolvm-guest-ram-22")).unwrap();
        assert!(denied(std::fs::remove_file(ram.join("other"))));
    }

    #[test]
    fn paths_are_quoted_and_resolved() {
        assert_eq!(quote(Path::new(r#"/a "b"\c"#)), r#""/a \"b\"\\c""#);
        assert_eq!(regex_escape("/a.b+(c)"), r"/a\.b\+\(c\)");
        let expanded = expand(&[PathBuf::from("/tmp/not-made-yet/x")]);
        assert!(expanded.contains(&PathBuf::from("/private/tmp/not-made-yet/x")));
        assert!(expand(&[PathBuf::from("relative")]).is_empty());
    }
}
