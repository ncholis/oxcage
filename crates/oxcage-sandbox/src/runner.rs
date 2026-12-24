//! Cross-platform sandbox executor.
//!
//! Every run gets a scrubbed environment, a working directory (ephemeral by
//! default), an egress proxy or a dead proxy, a wall-clock timeout and a
//! process-tree kill. On top of that each OS adds what it can do without
//! root, Docker or a hypervisor; `RunOutput::isolation` lists what applied.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use oxcage_core::AuditLogger;
use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::egress_proxy::{EgressProxy, Subnet};
use crate::policy::{Backend, SandboxSpec, scrubbed_env};

/// Fixed address of the egress-proxy bridge inside the Linux sandbox's private netns.
#[cfg(target_os = "linux")]
const BRIDGE_PORT: u16 = 3128;

/// Per-stream capture limit; the rest is drained and dropped.
pub(crate) const OUTPUT_CAP: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    /// Child shares the caller's stdout/stderr (CLI use).
    Inherit,
    /// Output is captured into `RunOutput` (MCP tool use).
    Capture,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    /// Isolation layers that were actually applied, e.g. `linux:netns`.
    pub isolation: Vec<String>,
}

pub async fn run(
    spec: &SandboxSpec,
    argv: &[String],
    mode: StdioMode,
    audit: &AuditLogger,
) -> Result<RunOutput> {
    let Some((program, args)) = argv.split_first() else {
        bail!("empty command");
    };
    let started = Instant::now();
    let temp = match spec.work_dir {
        Some(_) => None,
        None => Some(tempfile::Builder::new().prefix("oxcage-").tempdir()?),
    };
    let work_dir: PathBuf = match (&spec.work_dir, &temp) {
        (Some(d), _) => {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
            std::path::absolute(d)?
        }
        (None, Some(t)) => t.path().to_path_buf(),
        (None, None) => unreachable!("temp dir exists when work_dir is unset"),
    };
    // Seatbelt matches resolved paths (/var -> /private/var on macOS).
    #[cfg(unix)]
    let work_dir = work_dir.canonicalize()?;
    std::fs::create_dir_all(work_dir.join(".tmp"))?;

    let container_name = format!(
        "oxcage-{}-{}",
        std::process::id(),
        oxcage_core::audit::now_ms()
    );
    let network = if spec.backend == Backend::Container && !spec.allow_net_hosts.is_empty() {
        Some(ContainerNetwork::create(&spec.container_runtime, &container_name).await?)
    } else {
        None
    };
    let proxy = if spec.allow_net_hosts.is_empty() {
        None
    } else {
        Some(
            EgressProxy::start(
                spec.allow_net_hosts.clone(),
                &spec.credentials,
                audit.clone(),
                network.as_ref().map_or(Subnet::LOOPBACK, |n| n.subnet),
            )
            .await
            .context(if network.is_some() {
                "cannot enforce allow_net_hosts: the egress proxy cannot listen on the container \
                 network, which needs a Docker engine running directly on this Linux host"
            } else {
                "starting the egress proxy"
            })?,
        )
    };
    let proxy_addr = proxy.as_ref().map(EgressProxy::addr);
    // The Linux native sandbox cannot see the host proxy, only its in-namespace bridge.
    #[cfg(target_os = "linux")]
    let env_proxy = match spec.backend {
        Backend::Auto | Backend::Native => {
            proxy_addr.map(|_| SocketAddr::from(([127, 0, 0, 1], BRIDGE_PORT)))
        }
        _ => proxy_addr,
    };
    #[cfg(not(target_os = "linux"))]
    let env_proxy = proxy_addr;
    let env = scrubbed_env(spec, &work_dir, env_proxy);
    let mut isolation = vec![
        "env:scrubbed".to_string(),
        if temp.is_some() {
            "fs:ephemeral-workdir"
        } else {
            "fs:workdir"
        }
        .to_string(),
        if proxy.is_some() {
            "net:egress-proxy-allowlist"
        } else {
            "net:no-proxy-route"
        }
        .to_string(),
        format!("timeout:{}s", spec.timeout_secs.max(1)),
    ];

    // No network needed: an AppContainer gives filesystem and network isolation on Windows.
    #[cfg(windows)]
    if matches!(spec.backend, Backend::Auto | Backend::Native) && spec.allow_net_hosts.is_empty() {
        let contained = crate::appcontainer::run(
            crate::appcontainer::Limits {
                max_memory_mb: spec.max_memory_mb,
                max_processes: spec.max_processes,
            },
            program,
            args,
            &work_dir,
            &spec.ro_mounts,
            &env,
            mode,
            Duration::from_secs(spec.timeout_secs.max(1)),
        )
        .await;
        match contained {
            Ok(o) => {
                isolation.push("windows:appcontainer(fs+net)".into());
                if spec.max_memory_mb > 0 {
                    isolation.push(format!("windows:job-memory={}MiB", spec.max_memory_mb));
                }
                if spec.max_processes > 0 {
                    isolation.push(format!("windows:job-processes={}", spec.max_processes));
                }
                drop(proxy);
                return Ok(record(
                    audit,
                    program,
                    args.len(),
                    started,
                    RunOutput {
                        exit_code: o.exit_code,
                        timed_out: o.timed_out,
                        duration_ms: 0,
                        stdout: o.stdout,
                        stderr: o.stderr,
                        isolation,
                    },
                ));
            }
            Err(e) if spec.backend == Backend::Auto => {
                isolation.push(format!("windows:appcontainer-unavailable({e:#})"));
            }
            Err(e) => return Err(e).context("AppContainer failed and backend = \"native\""),
        }
    }

    let (mut child, killer) = match spec.backend {
        Backend::Container => {
            let mut cmd = container_command(
                spec,
                argv,
                &work_dir,
                &env,
                &container_name,
                network.is_some(),
                &mut isolation,
            );
            configure(&mut cmd, None, &work_dir, mode);
            let child = cmd
                .spawn()
                .with_context(|| format!("starting {}", spec.container_runtime))?;
            (
                child,
                Killer::Container(spec.container_runtime.clone(), container_name),
            )
        }
        Backend::Unconfined => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            configure(&mut cmd, Some(&env), &work_dir, mode);
            let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
            let killer = Killer::for_child(&child);
            (child, killer)
        }
        Backend::Auto | Backend::Native => native::spawn(
            spec,
            program,
            args,
            &work_dir,
            &env,
            mode,
            proxy_addr,
            &mut isolation,
        )?,
    };

    let stdout = child.stdout.take().map(|s| tokio::spawn(read_capped(s)));
    let stderr = child.stderr.take().map(|s| tokio::spawn(read_capped(s)));
    let limit = Duration::from_secs(spec.timeout_secs.max(1));
    let interrupted = async {
        if mode == StdioMode::Inherit {
            let _ = tokio::signal::ctrl_c().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let (exit_code, timed_out) = tokio::select! {
        status = child.wait() => (status?.code(), false),
        _ = tokio::time::sleep(limit) => {
            killer.kill();
            let _ = child.kill().await;
            (None, true)
        }
        _ = interrupted => {
            killer.kill();
            let _ = child.kill().await;
            (None, false)
        }
    };
    // The run owns its whole process tree: stragglers die with the leader.
    killer.kill();
    let stdout = collect(stdout).await;
    let stderr = collect(stderr).await;
    drop(proxy);
    drop(network);

    Ok(record(
        audit,
        program,
        args.len(),
        started,
        RunOutput {
            exit_code,
            timed_out,
            duration_ms: 0,
            stdout,
            stderr,
            isolation,
        },
    ))
}

fn record(
    audit: &AuditLogger,
    program: &str,
    args: usize,
    started: Instant,
    mut out: RunOutput,
) -> RunOutput {
    out.duration_ms = started.elapsed().as_millis() as u64;
    audit.log(
        "sandbox_run",
        json!({
            "program": program, "args": args, "exit_code": out.exit_code,
            "timed_out": out.timed_out, "duration_ms": out.duration_ms,
            "isolation": out.isolation,
        }),
    );
    out
}

fn configure(
    cmd: &mut Command,
    env: Option<&BTreeMap<String, String>>,
    dir: &Path,
    mode: StdioMode,
) {
    if let Some(env) = env {
        cmd.env_clear().envs(env);
    }
    cmd.current_dir(dir).kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    match mode {
        StdioMode::Inherit => {
            // A sandboxed child in its own process group must not read the TTY.
            let stdin = if std::io::stdin().is_terminal() {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            cmd.stdin(stdin)
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
        }
        StdioMode::Capture => {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut r: R) -> String {
    let mut buf = Vec::new();
    let _ = (&mut r).take(OUTPUT_CAP).read_to_end(&mut buf).await;
    let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn collect(task: Option<JoinHandle<String>>) -> String {
    let Some(task) = task else {
        return String::new();
    };
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

enum Killer {
    #[cfg(unix)]
    Group(i32),
    /// Process group plus the task bridging the sandbox's netns to the egress proxy.
    #[cfg(target_os = "linux")]
    Bridged(i32, tokio::task::AbortHandle),
    #[cfg(windows)]
    Job(win::Job),
    Container(String, String),
    None,
}

impl Killer {
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn for_child(child: &Child) -> Self {
        #[cfg(unix)]
        if let Some(pid) = child.id() {
            return Killer::Group(pid as i32);
        }
        Killer::None
    }

    fn kill(&self) {
        match self {
            #[cfg(unix)]
            // SAFETY: plain syscall; a negative pid addresses the process group we created.
            Killer::Group(pgid) => unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            },
            #[cfg(target_os = "linux")]
            Killer::Bridged(pgid, task) => {
                task.abort();
                // SAFETY: as for `Group`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            #[cfg(windows)]
            Killer::Job(job) => job.terminate(),
            Killer::Container(runtime, name) => {
                let _ = std::process::Command::new(runtime)
                    .args(["kill", name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            Killer::None => {}
        }
    }
}

/// Internal container network: no route out except to the host's own address on it, where
/// the egress proxy listens. Removed on drop, with any container still attached.
struct ContainerNetwork {
    runtime: String,
    name: String,
    subnet: Subnet,
}

impl ContainerNetwork {
    async fn create(runtime: &str, name: &str) -> Result<Self> {
        let call = async |args: &[&str]| -> Result<String> {
            let out = Command::new(runtime)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .await
                .with_context(|| format!("starting {runtime}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!("{runtime} {}: {}", args.join(" "), err.trim());
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        };
        call(&["network", "create", "--internal", name]).await?;
        // Owns the network from here on, so an error below still removes it.
        let mut net = Self {
            runtime: runtime.into(),
            name: name.into(),
            subnet: Subnet::LOOPBACK,
        };
        let format = "{{range .IPAM.Config}}{{.Gateway}} {{.Subnet}}{{println}}{{end}}";
        let text = call(&["network", "inspect", "-f", format, name]).await?;
        net.subnet = text
            .lines()
            .find_map(|l| {
                let (gateway, subnet) = l.trim().split_once(' ')?;
                Some(Subnet {
                    host: gateway.parse::<Ipv4Addr>().ok()?,
                    prefix: subnet.rsplit_once('/')?.1.parse().ok()?,
                })
            })
            .with_context(|| format!("{runtime} reported no IPv4 gateway for its network"))?;
        Ok(net)
    }
}

impl Drop for ContainerNetwork {
    fn drop(&mut self) {
        let call = |args: &[&str]| {
            std::process::Command::new(&self.runtime)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        call(&["rm", "-f", &self.name]);
        // A container that is still being removed keeps the network busy for a moment.
        for _ in 0..10 {
            if call(&["network", "rm", &self.name]) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        eprintln!("oxcage: could not remove container network {}", self.name);
    }
}

fn container_command(
    spec: &SandboxSpec,
    argv: &[String],
    work_dir: &Path,
    env: &BTreeMap<String, String>,
    name: &str,
    networked: bool,
    isolation: &mut Vec<String>,
) -> Command {
    let mut cmd = Command::new(&spec.container_runtime);
    cmd.args(["run", "--rm", "-i", "--init", "--name", name])
        .args(["--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL"])
        .args(["--security-opt", "no-new-privileges", "-w", "/work"])
        .arg("-v")
        .arg(format!("{}:/work", work_dir.display()));
    // The internal network has the container's name.
    cmd.args(["--network", if networked { name } else { "none" }]);
    if spec.max_memory_mb > 0 {
        cmd.arg(format!("--memory={}m", spec.max_memory_mb));
    }
    if spec.max_processes > 0 {
        cmd.arg(format!("--pids-limit={}", spec.max_processes));
    }
    for (i, ro) in spec.ro_mounts.iter().enumerate() {
        let host = std::path::absolute(ro).unwrap_or_else(|_| ro.clone());
        let inside = if ro.has_root() && cfg!(unix) {
            host.display().to_string()
        } else {
            format!("/ro/{i}")
        };
        cmd.arg("-v").arg(format!("{}:{inside}:ro", host.display()));
    }
    let host_specific = ["PATH", "HOME", "TMPDIR", "TMP", "TEMP", "USERPROFILE"];
    for (k, v) in env {
        if !host_specific.contains(&k.as_str())
            && (networked || !k.to_ascii_lowercase().ends_with("proxy"))
        {
            cmd.arg("-e").arg(format!("{k}={v}"));
        }
    }
    cmd.args(["-e", "HOME=/work", "-e", "TMPDIR=/tmp"]);
    cmd.arg(&spec.container_image).args(argv);
    isolation.extend([
        format!("container:{}", spec.container_runtime),
        if networked {
            "container:network=internal(proxy-only)"
        } else {
            "container:network=none"
        }
        .into(),
        "container:read-only-rootfs".into(),
        "container:cap-drop-all".into(),
    ]);
    cmd
}

/// Seatbelt profile: reads allowed except credential directories, writes only
/// inside the workdir, network only to the egress proxy.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn seatbelt_profile(work_dir: &Path, home: Option<&Path>, proxy_port: Option<u16>) -> String {
    let q = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let mut s = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
    s += &format!(
        "(allow file-write* (subpath \"{}\") (literal \"/dev/null\") (literal \"/dev/zero\") \
         (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/\"))\n",
        q(work_dir)
    );
    if let Some(home) = home {
        for d in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".config/gh",
            ".docker",
            ".kube",
            ".netrc",
        ] {
            s += &format!("(deny file-read* (subpath \"{}\"))\n", q(&home.join(d)));
        }
    }
    s += "(deny network*)\n";
    if let Some(port) = proxy_port {
        s += &format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n");
    }
    s
}

#[cfg(target_os = "linux")]
mod native {
    use std::os::fd::AsRawFd;

    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let build = |plan: linux::Plan| {
            let mut cmd = Command::new(program);
            cmd.args(args);
            configure(&mut cmd, Some(env), work_dir, mode);
            // SAFETY: Plan::enter only issues raw syscalls on buffers built before fork.
            unsafe {
                cmd.pre_exec(move || plan.enter());
            }
            cmd
        };
        // Mount points for the new root; the child mounts over this dir in its own
        // mount namespace, so the host copy stays empty and can go once the child has exec'd.
        let root = tempfile::Builder::new().prefix("oxcage-root-").tempdir()?;
        // The sandbox always gets its own, empty network namespace. When egress is
        // allowed, the child opens a listener inside it and hands the fd back over
        // this socket pair; the parent then bridges that listener to the host proxy.
        let (parent_end, child_end) = std::os::unix::net::UnixStream::pair()?;
        let bridge_fd = proxy.map(|_| child_end.as_raw_fd());
        let plan = linux::Plan::new(spec, bridge_fd, work_dir, root.path())?;
        let labels = plan.labels();
        // Fail closed: running unconfined needs an explicit backend = "none".
        let child = build(plan).spawn().context(
            "linux sandbox unavailable (user namespaces disabled?); \
             use backend = \"container\" or, to run unisolated, backend = \"none\"",
        )?;
        drop(child_end);
        isolation.extend(labels);
        let Some(proxy) = proxy else {
            let k = Killer::for_child(&child);
            return Ok((child, k));
        };
        // The child sent the fd before exec, so this does not block.
        let listener = std::net::TcpListener::from(linux::recv_fd(parent_end.as_raw_fd())?);
        listener.set_nonblocking(true)?;
        let task = tokio::spawn(bridge(tokio::net::TcpListener::from_std(listener)?, proxy));
        // No pid means the child already exited; never build a group id from a sentinel.
        let Some(pid) = child.id() else {
            task.abort();
            return Ok((child, Killer::None));
        };
        Ok((child, Killer::Bridged(pid as i32, task.abort_handle())))
    }

    /// Forwards connections from the in-namespace listener to the host egress proxy.
    async fn bridge(listener: tokio::net::TcpListener, proxy: SocketAddr) {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut upstream) = tokio::net::TcpStream::connect(proxy).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;

    use anyhow::{Context, Result, bail};

    use crate::policy::SandboxSpec;

    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    /// Host paths every program needs to start. Everything else on the host,
    /// `$HOME` and `~/.ssh` included, is absent from the sandbox's root.
    const SYSTEM_RO: &[&str] = &[
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/alternatives",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/hosts",
        "/etc/resolv.conf",
    ];
    const DEVICES: &[&str] = &[
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
    ];

    /// One mount-time action, prepared before fork so `enter` only issues syscalls.
    enum Step {
        Mkdir(CString),
        Touch(CString),
        Symlink {
            target: CString,
            link: CString,
        },
        Tmpfs(CString),
        Bind {
            src: CString,
            dst: CString,
            remount: Option<libc::c_ulong>,
        },
    }

    #[derive(Default)]
    struct RootBuilder {
        root: std::path::PathBuf,
        made: std::collections::BTreeSet<std::path::PathBuf>,
        steps: Vec<Step>,
    }

    impl RootBuilder {
        fn dst(&self, abs: &std::path::Path) -> Result<CString> {
            let rel = abs.strip_prefix("/").unwrap_or(abs);
            Ok(CString::new(self.root.join(rel).as_os_str().as_bytes())?)
        }

        /// `mkdir -p` of `abs` inside the new root.
        fn mkdirs(&mut self, abs: &std::path::Path) -> Result<()> {
            let mut chain: Vec<_> = abs.ancestors().filter(|p| p.parent().is_some()).collect();
            chain.reverse();
            for p in chain {
                if self.made.insert(p.to_path_buf()) {
                    self.steps.push(Step::Mkdir(self.dst(p)?));
                }
            }
            Ok(())
        }

        fn bind(&mut self, abs: &std::path::Path, ro: bool) -> Result<()> {
            let dir = abs.is_dir();
            if dir {
                self.mkdirs(abs)?;
            } else {
                self.mkdirs(abs.parent().unwrap_or(std::path::Path::new("/")))?;
                self.steps.push(Step::Touch(self.dst(abs)?));
            }
            let src = CString::new(abs.as_os_str().as_bytes())?;
            let remount = if ro {
                Some(mount_flags(&src, abs)?)
            } else {
                None
            };
            self.steps.push(Step::Bind {
                src,
                dst: self.dst(abs)?,
                remount,
            });
            Ok(())
        }

        /// Binds `p`, or recreates it when it is a symlink (`/bin -> usr/bin`).
        fn system(&mut self, p: &str) -> Result<()> {
            let path = std::path::Path::new(p);
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return Ok(());
            };
            if meta.is_symlink() {
                self.mkdirs(path.parent().unwrap_or(std::path::Path::new("/")))?;
                let target = CString::new(std::fs::read_link(path)?.as_os_str().as_bytes())?;
                self.steps.push(Step::Symlink {
                    target,
                    link: self.dst(path)?,
                });
                Ok(())
            } else {
                self.bind(path, true)
            }
        }
    }

    /// A bind remount inside a user namespace must keep the locked flags.
    fn mount_flags(c: &CStr, abs: &std::path::Path) -> Result<libc::c_ulong> {
        // SAFETY: zeroed statvfs is a valid out-parameter.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: c is NUL-terminated, st is a valid pointer.
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            bail!("statvfs {}: {}", abs.display(), io::Error::last_os_error());
        }
        let mut flags = 0;
        for (st_flag, ms_flag) in [
            (libc::ST_NOSUID, libc::MS_NOSUID),
            (libc::ST_NODEV, libc::MS_NODEV),
            (libc::ST_NOEXEC, libc::MS_NOEXEC),
            (libc::ST_NOATIME, libc::MS_NOATIME),
            (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
            (libc::ST_RELATIME, libc::MS_RELATIME),
        ] {
            if st.f_flag & st_flag != 0 {
                flags |= ms_flag;
            }
        }
        Ok(flags)
    }

    pub struct Plan {
        /// Socket the child sends its in-namespace proxy listener over; `None` = no egress.
        bridge: Option<libc::c_int>,
        uid_map: Vec<u8>,
        gid_map: Vec<u8>,
        root: CString,
        work: CString,
        steps: Vec<Step>,
        ro_mounts: usize,
        mem_bytes: u64,
        filter: Vec<libc::sock_filter>,
    }

    impl Plan {
        /// `root` is an empty host directory that becomes the sandbox's `/`.
        pub fn new(
            spec: &SandboxSpec,
            bridge: Option<libc::c_int>,
            work_dir: &std::path::Path,
            root: &std::path::Path,
        ) -> Result<Self> {
            // SAFETY: getuid/getgid cannot fail.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let mut b = RootBuilder {
                root: root.to_path_buf(),
                ..Default::default()
            };
            for p in SYSTEM_RO {
                b.system(p)?;
            }
            for p in DEVICES {
                if std::path::Path::new(p).exists() {
                    b.bind(std::path::Path::new(p), false)?;
                }
            }
            b.mkdirs(std::path::Path::new("/tmp"))?;
            b.steps
                .push(Step::Tmpfs(b.dst(std::path::Path::new("/tmp"))?));
            for p in &spec.ro_mounts {
                let abs = std::fs::canonicalize(p)
                    .with_context(|| format!("ro_mount {} does not exist", p.display()))?;
                b.bind(&abs, true)?;
            }
            // Last, so it stays writable even under a read-only mount or /tmp.
            b.bind(work_dir, false)?;
            Ok(Self {
                bridge,
                uid_map: format!("{uid} {uid} 1").into_bytes(),
                gid_map: format!("{gid} {gid} 1").into_bytes(),
                root: CString::new(root.as_os_str().as_bytes())?,
                work: CString::new(work_dir.as_os_str().as_bytes())?,
                steps: b.steps,
                ro_mounts: spec.ro_mounts.len(),
                mem_bytes: spec.max_memory_mb * 1024 * 1024,
                filter: seccomp_filter(),
            })
        }

        pub fn labels(&self) -> Vec<String> {
            let mut l = [
                "linux:userns",
                "linux:mountns",
                "linux:ipcns",
                "linux:utsns",
                "linux:pivot-root(minimal-root)",
            ]
            .map(String::from)
            .to_vec();
            l.push(
                if self.bridge.is_some() {
                    "linux:netns(proxy-bridge)"
                } else {
                    "linux:netns(no-network)"
                }
                .into(),
            );
            if self.ro_mounts > 0 {
                l.push(format!("linux:ro-binds({})", self.ro_mounts));
            }
            l.push("linux:no-new-privs".into());
            if !self.filter.is_empty() {
                l.push("linux:seccomp-denylist".into());
            }
            if self.mem_bytes > 0 {
                l.push(format!("linux:rlimit-data={}MiB", self.mem_bytes >> 20));
            }
            l
        }

        /// Runs in the forked child, before exec.
        pub fn enter(&self) -> io::Result<()> {
            let null = std::ptr::null::<libc::c_char>();
            let flags = libc::CLONE_NEWUSER
                | libc::CLONE_NEWNS
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWNET;
            let nodata = std::ptr::null();
            // SAFETY: single-threaded child after fork.
            check(unsafe { libc::unshare(flags) })?;
            write_file(c"/proc/self/setgroups", b"deny")?;
            write_file(c"/proc/self/uid_map", &self.uid_map)?;
            write_file(c"/proc/self/gid_map", &self.gid_map)?;
            if let Some(sock) = self.bridge {
                listen_in_netns(sock)?;
            }
            // SAFETY: valid NUL-terminated paths or null where the kernel allows it.
            check(unsafe {
                libc::mount(
                    null,
                    c"/".as_ptr(),
                    null,
                    libc::MS_REC | libc::MS_PRIVATE,
                    nodata,
                )
            })?;
            let tmpfs = |dst: &CStr| unsafe {
                // SAFETY: as above.
                libc::mount(
                    c"tmpfs".as_ptr(),
                    dst.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    nodata,
                )
            };
            check(tmpfs(&self.root))?;
            for step in &self.steps {
                match step {
                    Step::Mkdir(p) => {
                        // SAFETY: valid NUL-terminated path.
                        let r = unsafe { libc::mkdir(p.as_ptr(), 0o755) };
                        if r != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Step::Touch(p) => {
                        // SAFETY: valid NUL-terminated path.
                        let fd = unsafe {
                            libc::open(
                                p.as_ptr(),
                                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                                0o644,
                            )
                        };
                        check(fd)?;
                        // SAFETY: fd was just opened.
                        unsafe { libc::close(fd) };
                    }
                    Step::Symlink { target, link } => {
                        // SAFETY: valid NUL-terminated paths.
                        check(unsafe { libc::symlink(target.as_ptr(), link.as_ptr()) })?;
                    }
                    Step::Tmpfs(dst) => check(tmpfs(dst))?,
                    Step::Bind { src, dst, remount } => {
                        // SAFETY: as above.
                        check(unsafe {
                            libc::mount(
                                src.as_ptr(),
                                dst.as_ptr(),
                                null,
                                libc::MS_BIND | libc::MS_REC,
                                nodata,
                            )
                        })?;
                        if let Some(keep) = remount {
                            let flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | keep;
                            // SAFETY: as above.
                            check(unsafe { libc::mount(null, dst.as_ptr(), null, flags, nodata) })?;
                        }
                    }
                }
            }
            // pivot_root(".", ".") stacks the old root on the new one; detaching it
            // leaves only the mounts built above.
            // SAFETY: valid NUL-terminated paths.
            check(unsafe { libc::chdir(self.root.as_ptr()) })?;
            check(
                unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) }
                    as libc::c_int,
            )?;
            check(unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) })?;
            check(unsafe { libc::chdir(self.work.as_ptr()) })?;
            if self.mem_bytes > 0 {
                let lim = libc::rlimit {
                    rlim_cur: self.mem_bytes,
                    rlim_max: self.mem_bytes,
                };
                // SAFETY: valid rlimit pointer.
                check(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &lim) })?;
            }
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: valid rlimit pointer.
            check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) })?;
            let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
            // SAFETY: prctl with integer arguments.
            check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) })?;
            if !self.filter.is_empty() {
                let prog = libc::sock_fprog {
                    len: self.filter.len() as libc::c_ushort,
                    filter: self.filter.as_ptr().cast_mut(),
                };
                // SAFETY: prog points at a filter that outlives the call; the kernel copies it.
                check(unsafe {
                    libc::prctl(
                        libc::PR_SET_SECCOMP,
                        SECCOMP_MODE_FILTER,
                        &prog as *const libc::sock_fprog,
                    )
                })?;
            }
            Ok(())
        }
    }

    /// Brings `lo` up, listens on the fixed proxy port and sends the listener fd to
    /// the parent over `sock`. Runs in the forked child: raw syscalls only, no allocation.
    fn listen_in_netns(sock: libc::c_int) -> io::Result<()> {
        // SAFETY: plain syscalls on locals; `ifr` and `addr` are valid, zeroed-then-filled structs.
        unsafe {
            let ctl = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            check(ctl)?;
            let mut ifr: libc::ifreq = std::mem::zeroed();
            for (d, s) in ifr.ifr_name.iter_mut().zip(b"lo") {
                *d = *s as libc::c_char;
            }
            check(libc::ioctl(ctl, libc::SIOCGIFFLAGS as _, &mut ifr))?;
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            check(libc::ioctl(ctl, libc::SIOCSIFFLAGS as _, &mut ifr))?;
            libc::close(ctl);

            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            check(fd)?;
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = super::BRIDGE_PORT.to_be();
            addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            check(libc::bind(
                fd,
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ))?;
            check(libc::listen(fd, 128))?;
            let sent = send_fd(sock, fd);
            libc::close(fd);
            sent
        }
    }

    /// Room for one `SCM_RIGHTS` fd, 8-byte aligned.
    type CmsgBuf = [u64; 4];

    /// # Safety
    /// `sock` and `fd` must be open descriptors.
    unsafe fn send_fd(sock: libc::c_int, fd: libc::c_int) -> io::Result<()> {
        // SAFETY: the message, iovec and control buffer outlive the sendmsg call.
        unsafe {
            let mut byte = 0u8;
            let mut iov = libc::iovec {
                iov_base: (&raw mut byte).cast(),
                iov_len: 1,
            };
            let mut buf: CmsgBuf = [0; 4];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = buf.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
            std::ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(c).cast::<libc::c_int>(), 1);
            if libc::sendmsg(sock, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// Receives the listener fd the child sent with `send_fd`.
    pub fn recv_fd(sock: libc::c_int) -> io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        // SAFETY: as in `send_fd`; the received fd is ours alone, so wrapping it is sound.
        unsafe {
            let mut byte = 0u8;
            let mut iov = libc::iovec {
                iov_base: (&raw mut byte).cast(),
                iov_len: 1,
            };
            let mut buf: CmsgBuf = [0; 4];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = buf.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as _;
            if libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null()
                || (*c).cmsg_level != libc::SOL_SOCKET
                || (*c).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(io::Error::other("sandbox did not send its proxy listener"));
            }
            let mut fd: libc::c_int = -1;
            std::ptr::copy_nonoverlapping(libc::CMSG_DATA(c).cast::<libc::c_int>(), &mut fd, 1);
            Ok(std::os::fd::OwnedFd::from_raw_fd(fd))
        }
    }

    fn check(ret: libc::c_int) -> io::Result<()> {
        if ret == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn write_file(path: &CStr, data: &[u8]) -> io::Result<()> {
        // SAFETY: path is NUL-terminated; data is a valid slice.
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let n = libc::write(fd, data.as_ptr().cast(), data.len());
            let err = io::Error::last_os_error();
            libc::close(fd);
            if n != data.len() as isize {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Syscalls that let a process escape or reconfigure the sandbox return EPERM.
    // shortcut: denylist, not allowlist; x32 syscall numbers on x86_64 are not filtered.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        #[cfg(target_arch = "x86_64")]
        const AUDIT_ARCH: u32 = 0xC000_003E;
        #[cfg(target_arch = "aarch64")]
        const AUDIT_ARCH: u32 = 0xC000_00B7;
        const LD_W_ABS: u16 = 0x20;
        const JEQ_K: u16 = 0x15;
        #[cfg(target_arch = "x86_64")]
        const JSET_K: u16 = 0x45;
        const RET_K: u16 = 0x06;
        const ALLOW: u32 = 0x7fff_0000;
        const ERRNO_EPERM: u32 = 0x0005_0000 | 1;
        let denied = [
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_kexec_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_open_by_handle_at,
        ];
        let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut f = vec![
            ins(LD_W_ABS, 0, 0, 4), // seccomp_data.arch
            ins(JEQ_K, 1, 0, AUDIT_ARCH),
            ins(RET_K, 0, 0, ALLOW),
            ins(LD_W_ABS, 0, 0, 0), // seccomp_data.nr
        ];
        // x32 syscalls share AUDIT_ARCH_X86_64 but carry bit 30 in the number, so the
        // denylist below would miss them.
        #[cfg(target_arch = "x86_64")]
        {
            f.push(ins(JSET_K, 0, 1, 0x4000_0000));
            f.push(ins(RET_K, 0, 0, ERRNO_EPERM));
        }
        for nr in denied {
            f.push(ins(JEQ_K, 0, 1, nr as u32));
            f.push(ins(RET_K, 0, 0, ERRNO_EPERM));
        }
        f.push(ins(RET_K, 0, 0, ALLOW));
        f
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn seccomp_filter() -> Vec<libc::sock_filter> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let mut cmd = if Path::new(SANDBOX_EXEC).exists() {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let profile = seatbelt_profile(work_dir, home.as_deref(), proxy.map(|a| a.port()));
            let mut c = Command::new(SANDBOX_EXEC);
            c.arg("-p").arg(profile).arg("--").arg(program).args(args);
            isolation.extend([
                "macos:seatbelt-writes-workdir-only".to_string(),
                "macos:seatbelt-credential-dirs-hidden".to_string(),
                if proxy.is_some() {
                    "macos:seatbelt-net-proxy-only"
                } else {
                    "macos:seatbelt-net-deny"
                }
                .to_string(),
            ]);
            c
        } else if spec.backend == Backend::Native {
            bail!("{SANDBOX_EXEC} not found and backend = \"native\"");
        } else {
            isolation.push("macos:seatbelt-unavailable".into());
            let mut c = Command::new(program);
            c.args(args);
            c
        };
        configure(&mut cmd, Some(env), work_dir, mode);
        // A memory or process cap is not possible without root here: Darwin does not enforce
        // RLIMIT_DATA/AS reliably and RLIMIT_NPROC counts the whole user, so only core dumps
        // (which could hold secrets) are switched off.
        // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                let no_core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        isolation.push("macos:core-dumps-off".into());
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        let k = Killer::for_child(&child);
        Ok((child, k))
    }
}

#[cfg(windows)]
mod native {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        spec: &SandboxSpec,
        program: &str,
        args: &[String],
        work_dir: &Path,
        env: &BTreeMap<String, String>,
        mode: StdioMode,
        _proxy: Option<SocketAddr>,
        isolation: &mut Vec<String>,
    ) -> Result<(Child, Killer)> {
        let job = win::Job::new(spec.max_memory_mb, spec.max_processes);
        let mut cmd = Command::new(program);
        cmd.args(args);
        configure(&mut cmd, Some(env), work_dir, mode);
        // Created suspended and resumed only once it is in the job, so nothing it
        // starts can escape the memory/process limits or kill-on-close.
        cmd.creation_flags(win::CREATE_SUSPENDED);
        let child = cmd.spawn().with_context(|| format!("starting {program}"))?;
        let handle = child
            .raw_handle()
            .ok_or_else(|| anyhow::anyhow!("no process handle"))?;
        let assigned = job.and_then(|j| {
            j.assign(handle)?;
            Ok(j)
        });
        // On failure the child is dropped (kill_on_drop) while still suspended.
        win::resume(handle).context("resuming sandboxed process")?;
        if !spec.ro_mounts.is_empty() {
            isolation.push("windows:ro-mounts-unenforced".into());
        }
        match assigned {
            Ok(job) => {
                isolation.push("windows:job-object(kill-on-close)".into());
                if spec.max_memory_mb > 0 {
                    isolation.push(format!("windows:job-memory={}MiB", spec.max_memory_mb));
                }
                if spec.max_processes > 0 {
                    isolation.push(format!("windows:job-processes={}", spec.max_processes));
                }
                Ok((child, Killer::Job(job)))
            }
            Err(e) if spec.backend == Backend::Auto => {
                isolation.push(format!("windows:job-object-unavailable({e})"));
                Ok((child, Killer::None))
            }
            Err(e) => Err(e).context("job object failed and backend = \"native\""),
        }
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use std::ffi::c_void;
    use std::io;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };

    pub const CREATE_SUSPENDED: u32 = 0x0000_0004;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    pub fn resume(process: std::os::windows::io::RawHandle) -> io::Result<()> {
        // SAFETY: the handle comes from a live child with full access rights.
        let status = unsafe { NtResumeProcess(process as HANDLE) };
        if status < 0 {
            return Err(io::Error::other(format!("NtResumeProcess: {status:#x}")));
        }
        Ok(())
    }

    pub struct Job(HANDLE);

    // SAFETY: a job handle is a kernel object reference usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        pub fn new(max_memory_mb: u64, max_processes: u32) -> io::Result<Self> {
            // SAFETY: null attributes and name are allowed.
            let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Job(h);
            // SAFETY: plain-data struct; all-zero is a valid "no limits" value.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            let mut flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            if max_memory_mb > 0 {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = (max_memory_mb * 1024 * 1024) as usize;
            }
            if max_processes > 0 {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = max_processes;
            }
            info.BasicLimitInformation.LimitFlags = flags;
            // SAFETY: info is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION of the stated size.
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub fn assign(&self, process: std::os::windows::io::RawHandle) -> io::Result<()> {
            // SAFETY: both handles are valid for the duration of the call.
            if unsafe { AssignProcessToJobObject(self.0, process as HANDLE) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn terminate(&self) {
            // SAFETY: valid job handle.
            unsafe { TerminateJobObject(self.0, 1) };
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: handle owned by this struct; closing it kills remaining processes.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(text: &str) -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), format!("echo {text}")]
        } else {
            vec!["sh".into(), "-c".into(), format!("echo {text}")]
        }
    }

    /// Hosts that forbid unprivileged user namespaces (AppArmor) cannot run the
    /// native Linux sandbox; those tests fall back to an explicit unconfined run.
    fn spec() -> SandboxSpec {
        let userns = !cfg!(target_os = "linux")
            || std::process::Command::new("unshare")
                .args(["-U", "true"])
                .status()
                .is_ok_and(|s| s.success());
        SandboxSpec {
            backend: if userns {
                Backend::Auto
            } else {
                Backend::Unconfined
            },
            ..Default::default()
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn host_files_outside_the_workdir_are_invisible() {
        if spec().backend == Backend::Unconfined {
            // CI sets this so a blocked userns cannot silently skip the test.
            assert!(
                std::env::var_os("OXCAGE_REQUIRE_USERNS").is_none_or(|v| v.is_empty()),
                "OXCAGE_REQUIRE_USERNS is set but unprivileged user namespaces are unavailable"
            );
            return;
        }
        let secret_dir = tempfile::tempdir().unwrap();
        let secret = secret_dir.path().join("secret");
        std::fs::write(&secret, "hunter2").unwrap();
        let script = format!(
            "cat {s} 2>/dev/null && exit 1; echo ok > w.txt; ls /home 2>/dev/null && exit 2; exit 0",
            s = secret.display()
        );
        let argv = vec!["sh".to_string(), "-c".to_string(), script];
        let out = run(&spec(), &argv, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(!out.stdout.contains("hunter2"), "{out:?}");
        assert!(
            out.isolation
                .iter()
                .any(|l| l.starts_with("linux:pivot-root"))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blocks_direct_connections_but_bridges_the_proxy() {
        use tokio::io::AsyncWriteExt;
        if spec().backend == Backend::Unconfined {
            assert!(
                std::env::var_os("OXCAGE_REQUIRE_USERNS").is_none_or(|v| v.is_empty()),
                "OXCAGE_REQUIRE_USERNS is set but unprivileged user namespaces are unavailable"
            );
            return;
        }
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\nbridge-ok").await;
                });
            }
        });
        // The host listener is unreachable directly (own netns) but reachable through the proxy.
        let script = format!(
            "if (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; then echo DIRECT-OK; fi; \
             exec 3<>/dev/tcp/127.0.0.1/{BRIDGE_PORT}; \
             printf 'GET http://127.0.0.1:{port}/ HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n' >&3; \
             cat <&3"
        );
        let spec = SandboxSpec {
            allow_net_hosts: vec!["127.0.0.1".into()],
            ..spec()
        };
        let argv = vec!["bash".to_string(), "-c".to_string(), script];
        let out = run(&spec, &argv, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert!(out.stdout.contains("bridge-ok"), "{out:?}");
        assert!(!out.stdout.contains("DIRECT-OK"), "{out:?}");
        assert!(
            out.isolation
                .iter()
                .any(|l| l == "linux:netns(proxy-bridge)")
        );
    }

    #[tokio::test]
    async fn captures_output_and_exit_code() {
        let out = run(
            &spec(),
            &echo("caged"),
            StdioMode::Capture,
            &AuditLogger::disabled(),
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(out.stdout.contains("caged"), "{out:?}");
        assert!(out.isolation.iter().any(|l| l == "env:scrubbed"));
    }

    #[tokio::test]
    async fn fixed_workdir_is_used_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let spec = SandboxSpec {
            work_dir: Some(dir.path().join("w")),
            ..spec()
        };
        let cmd = if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo hi> out.txt".into()]
        } else {
            vec!["sh".into(), "-c".into(), "echo hi > out.txt".into()]
        };
        let out = run(&spec, &cmd, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0), "{out:?}");
        assert!(dir.path().join("w/out.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_profile_limits_writes_and_network() {
        let p = seatbelt_profile(
            Path::new("/tmp/w\"x"),
            Some(Path::new("/Users/a")),
            Some(4100),
        );
        assert!(p.contains("(deny file-write*)"));
        assert!(p.contains("(subpath \"/tmp/w\\\"x\")"));
        assert!(p.contains("/Users/a/.ssh"));
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:4100\"))"));
    }
}

#[cfg(all(test, windows))]
mod appcontainer_tests {
    use super::*;

    fn argv(script: &str) -> Vec<String> {
        vec!["cmd".into(), "/C".into(), script.into()]
    }

    async fn go(backend: Backend, script: &str) -> RunOutput {
        let spec = SandboxSpec {
            backend,
            ..Default::default()
        };
        run(
            &spec,
            &argv(script),
            StdioMode::Capture,
            &AuditLogger::disabled(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn appcontainer_hides_host_files_and_keeps_the_workdir_writable() {
        let secret_dir = tempfile::tempdir().unwrap();
        let secret = secret_dir.path().join("secret.txt");
        std::fs::write(&secret, "hunter2").unwrap();

        let open = go(Backend::Unconfined, &format!("type {}", secret.display())).await;
        assert!(open.stdout.contains("hunter2"), "control run: {open:?}");

        let script = format!(
            "type {} 2>nul && exit 1 & echo ok> w.txt & type w.txt",
            secret.display()
        );
        let out = go(Backend::Auto, &script).await;
        assert!(
            out.isolation
                .iter()
                .any(|l| l == "windows:appcontainer(fs+net)"),
            "{out:?}"
        );
        assert!(!out.stdout.contains("hunter2"), "{out:?}");
        assert!(out.stdout.contains("ok"), "workdir is writable: {out:?}");
        assert_eq!(out.exit_code, Some(0), "{out:?}");
    }

    #[tokio::test]
    async fn appcontainer_blocks_loopback_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi",
                )
                .await;
            }
        });
        let curl = format!("curl.exe --noproxy * -s -m 5 http://127.0.0.1:{port}/");
        go(Backend::Unconfined, &curl).await;
        let before = hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            before, 1,
            "control: the unconfined run reaches the listener"
        );
        let out = go(Backend::Auto, &curl).await;
        assert!(
            out.isolation
                .iter()
                .any(|l| l == "windows:appcontainer(fs+net)"),
            "{out:?}"
        );
        assert_ne!(out.exit_code, Some(0), "{out:?}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before);
    }

    #[tokio::test]
    async fn runs_with_allowed_hosts_keep_the_job_object_path() {
        let spec = SandboxSpec {
            backend: Backend::Auto,
            allow_net_hosts: vec!["example.com".into()],
            ..Default::default()
        };
        let out = run(
            &spec,
            &argv("echo hi"),
            StdioMode::Capture,
            &AuditLogger::disabled(),
        )
        .await
        .unwrap();
        assert!(
            out.isolation.iter().all(|l| !l.contains("appcontainer")),
            "{out:?}"
        );
        assert!(out.stdout.contains("hi"));
    }
}

#[cfg(all(test, windows))]
mod appcontainer_lifecycle_tests {
    use super::*;

    #[tokio::test]
    async fn exit_code_and_timeout_are_reported() {
        let mut spec = SandboxSpec::default();
        let exit3 = vec!["cmd".into(), "/C".into(), "exit 3".into()];
        let out = run(&spec, &exit3, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(3), "{out:?}");
        assert!(out.isolation.iter().any(|l| l.contains("appcontainer")));

        spec.timeout_secs = 1;
        let spin = vec![
            "cmd".into(),
            "/C".into(),
            "for /L %i in (1,1,2000000000) do @echo>nul".into(),
        ];
        let out = run(&spec, &spin, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert!(out.timed_out, "{out:?}");
        assert_eq!(out.exit_code, None);
        assert!(out.duration_ms < 8_000, "{out:?}");
    }
}

#[cfg(all(test, windows))]
mod container_tests {
    use super::*;

    /// Runs a container backend whose runtime is a script that logs its arguments and
    /// reports `gateway` as the address of the network it "created".
    async fn go(gateway: &str) -> (Result<RunOutput>, String) {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("fake-docker.cmd");
        std::fs::write(dir.path().join("net.txt"), gateway).unwrap();
        std::fs::write(
            &runtime,
            "@echo off\r\necho %*>>\"%~dp0calls.log\"\r\n\
             if \"%1 %2\"==\"network inspect\" type \"%~dp0net.txt\"\r\nexit /b 0\r\n",
        )
        .unwrap();
        let spec = SandboxSpec {
            backend: Backend::Container,
            container_runtime: runtime.to_string_lossy().into_owned(),
            allow_net_hosts: vec!["example.com".into()],
            ..Default::default()
        };
        let argv = vec!["true".to_string()];
        let out = run(&spec, &argv, StdioMode::Capture, &AuditLogger::disabled()).await;
        let calls = std::fs::read_to_string(dir.path().join("calls.log")).unwrap_or_default();
        (out, calls)
    }

    #[tokio::test]
    async fn allowed_hosts_go_through_the_proxy_on_an_internal_network() {
        let (out, calls) = go("127.0.0.1 127.0.0.0/8").await;
        let out = out.unwrap();
        assert!(!calls.contains("bridge"), "{calls}");
        assert!(calls.contains("network create --internal"), "{calls}");
        assert!(calls.contains("HTTPS_PROXY=http://127.0.0.1:"), "{calls}");
        assert!(calls.contains("network rm"), "{calls}");
        assert!(
            out.isolation
                .iter()
                .any(|l| l == "container:network=internal(proxy-only)"),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn refuses_to_run_when_the_proxy_cannot_be_enforced() {
        // TEST-NET-3: never an address of this host, as with Docker Desktop's VM.
        let (out, calls) = go("203.0.113.1 203.0.113.0/24").await;
        assert!(out.is_err(), "{out:?}");
        assert!(!calls.contains("run --rm"), "{calls}");
        assert!(calls.contains("network rm"), "{calls}");
    }
}

/// Needs a real Docker engine; CI sets `OXCAGE_REQUIRE_DOCKER` so it cannot be skipped there.
#[cfg(all(test, target_os = "linux"))]
mod docker_tests {
    use super::*;

    #[tokio::test]
    async fn docker_egress_is_limited_to_the_allowlist() {
        let docker = std::process::Command::new("docker")
            .arg("info")
            .output()
            .is_ok_and(|o| o.status.success());
        if !docker {
            assert!(
                std::env::var("OXCAGE_REQUIRE_DOCKER").map_or(true, |v| v.is_empty()),
                "docker is required here"
            );
            eprintln!("skipped: no docker engine");
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\nproxy-ok",
                )
                .await;
            }
        });
        let spec = SandboxSpec {
            backend: Backend::Container,
            container_image: "docker.io/library/busybox:stable".into(),
            allow_net_hosts: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let script = format!(
            "wget -T 5 -q -O- http://127.0.0.1:{port}/; \
             wget -T 5 -q -O- http://example.com/ && echo DENIED-HOST-REACHED; \
             unset http_proxy HTTP_PROXY; \
             wget -T 5 -q -O- http://1.1.1.1/ && echo DIRECT-REACHED; echo end"
        );
        let argv = vec!["sh".to_string(), "-c".to_string(), script];
        let out = run(&spec, &argv, StdioMode::Capture, &AuditLogger::disabled())
            .await
            .unwrap();
        assert!(out.stdout.contains("proxy-ok"), "{out:?}");
        assert!(out.stdout.contains("end"), "{out:?}");
        assert!(!out.stdout.contains("REACHED"), "{out:?}");
        let left = std::process::Command::new("docker")
            .args(["network", "ls", "-q", "--filter", "name=oxcage-"])
            .output()
            .unwrap();
        assert!(left.stdout.is_empty(), "network left behind: {left:?}");
    }
}
