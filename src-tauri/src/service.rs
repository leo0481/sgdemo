//! Find the desktop backend and shut down only the process started by this shell.
use std::{
    env,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub const ORIGIN: &str = "http://127.0.0.1:8790";
const WAIT: Duration = Duration::from_secs(30);
const PROBE: Duration = Duration::from_millis(300);
const SIDECAR: &str = "sgdemo-backend";
const STOP_ON_EOF: &str = "SGDEMO_STOP_ON_STDIN_EOF";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;
const WEB_ARGS: [&str; 6] = ["web", "--no-open", "--host", "127.0.0.1", "--port", "8790"];
const HEALTH_REQUEST: &[u8] =
    b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8790\r\nConnection: close\r\n\r\n";

fn status_ok(line: &[u8]) -> bool {
    let mut parts = line.split(|&b| b == b' ');
    matches!(parts.next(), Some(b"HTTP/1.1" | b"HTTP/1.0")) && parts.next() == Some(b"200")
}

fn healthy(deadline: Instant) -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 8790));
    let limit = deadline.min(Instant::now() + PROBE);
    let remaining = || limit.saturating_duration_since(Instant::now());
    let Ok(mut stream) = TcpStream::connect_timeout(&address, remaining()) else {
        return false;
    };
    if stream.set_write_timeout(Some(remaining())).is_err()
        || stream.write_all(HEALTH_REQUEST).is_err()
    {
        return false;
    }
    // Read only the status line, which may span multiple TCP packets.
    let mut buf = [0; 512];
    let mut filled = 0;
    while filled < buf.len() && stream.set_read_timeout(Some(remaining())).is_ok() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => filled += n,
        }
        if let Some(end) = buf[..filled].iter().position(|&b| b == b'\n') {
            return status_ok(buf[..end].strip_suffix(b"\r").unwrap_or(&buf[..end]));
        }
    }
    false
}

fn sidecar_names() -> [String; 2] {
    let suffix = env::consts::EXE_SUFFIX;
    let target = env!("SGDEMO_TARGET");
    [format!("{SIDECAR}{suffix}"), format!("{SIDECAR}-{target}{suffix}")]
}

struct Candidate {
    path: PathBuf,
    stop_on_eof: bool,
}

fn candidates(bin: Option<PathBuf>, app: Option<&Path>, resources: Option<&Path>) -> Vec<Candidate> {
    let mut paths = Vec::new();
    if let Some(path) = bin {
        // The explicit override may be a renamed sidecar. The legacy CLI is named sgdemo[.exe].
        let legacy = path.file_stem().is_some_and(|stem| stem.eq_ignore_ascii_case("sgdemo"));
        paths.push(Candidate { path, stop_on_eof: !legacy });
    }
    let names = sidecar_names();
    let mut add_sidecars = |dir: &Path| {
        for name in &names {
            let path = dir.join(name);
            if !paths.iter().any(|candidate| candidate.path == path) {
                paths.push(Candidate { path, stop_on_eof: true });
            }
        }
    };
    if let Some(dir) = app.and_then(Path::parent) {
        add_sidecars(dir);
        #[cfg(target_os = "macos")]
        if let Some(contents) = dir.parent() {
            add_sidecars(&contents.join("Resources"));
        }
    }
    if let Some(dir) = resources {
        add_sidecars(dir);
    }
    let legacy = |path| Candidate { path, stop_on_eof: false };
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        paths.push(legacy(home.join(".local/bin/sgdemo")));
        paths.push(legacy(home.join(".local/share/uv/tools/sgdemo/bin/sgdemo")));
    }
    paths.push(legacy("/opt/homebrew/bin/sgdemo".into()));
    paths.push(legacy("/usr/local/bin/sgdemo".into()));
    if let Some(path) = env::var_os("PATH") {
        let bin = format!("sgdemo{}", env::consts::EXE_SUFFIX);
        paths.extend(env::split_paths(&path).map(|dir| legacy(dir.join(&bin))));
    }
    paths
}

fn executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

fn service_command(candidate: &Candidate) -> Command {
    let mut command = Command::new(&candidate.path);
    command
        .args(WEB_ARGS)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if candidate.stop_on_eof {
        // A one-file bootloader starts a second process. EOF lets that process exit and
        // the bootloader clean up its temporary files, including on Windows.
        command.stdin(Stdio::piped()).env(STOP_ON_EOF, "1");
    } else {
        command.stdin(Stdio::null()).env_remove(STOP_ON_EOF);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

fn launch(resources: Option<&Path>) -> Result<Child, &'static str> {
    // The desktop binary is also named sgdemo. It can show up on PATH or in SGDEMO_BIN.
    let app = env::current_exe().ok();
    let this_app = app.as_ref().and_then(|p| p.canonicalize().ok());
    let bin = env::var_os("SGDEMO_BIN").map(PathBuf::from);
    let mut error = "没有找到可运行的保护服务。请检查应用安装。";
    for candidate in candidates(bin, app.as_deref(), resources) {
        if !executable(&candidate.path)
            || (this_app.is_some() && candidate.path.canonicalize().ok() == this_app)
        {
            continue;
        }
        if let Ok(child) = service_command(&candidate).spawn() {
            return Ok(child);
        }
        error = "保护服务无法运行。请检查应用安装和执行权限。";
    }
    Err(error)
}

fn terminate(mut child: Child) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    if let Some(stdin) = child.stdin.take() {
        drop(stdin);
        if wait_for_exit(&mut child, Duration::from_secs(10)) {
            return;
        }
    }
    #[cfg(unix)]
    {
        // Give uvicorn time to finish pending writes. Never signal a PID from
        // a file, a port lookup, or a health response.
        let sent = Command::new("/bin/kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .is_ok_and(|status| status.success());
        if sent && wait_for_exit(&mut child, Duration::from_millis(1500)) {
            return;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        let system_root = env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let taskkill = PathBuf::from(system_root).join("System32/taskkill.exe");
        let stopped = Command::new(taskkill)
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if stopped {
            let _ = child.wait();
            return;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

#[derive(Default)]
struct Process {
    child: Option<Child>,
    exiting: bool,
}

#[derive(Default)]
pub struct Service {
    process: Mutex<Process>,
    startup: Mutex<()>,
}

impl Service {
    pub fn ensure_ready(&self, resources: Option<&Path>) -> Result<(), &'static str> {
        self.start_with(healthy, || launch(resources))
    }

    fn start_with(
        &self,
        mut probe: impl FnMut(Instant) -> bool,
        spawn: impl FnOnce() -> Result<Child, &'static str>,
    ) -> Result<(), &'static str> {
        let _startup = self.startup.lock().unwrap();
        let deadline = Instant::now() + WAIT;
        if probe(deadline) {
            return Ok(());
        }
        {
            // Exit and spawn must not cross, including when the boot page is closed.
            let mut process = self.process.lock().unwrap();
            if process.exiting {
                return Err("应用正在退出。");
            }
            if let Some(child) = &mut process.child {
                if let Ok(Some(_)) = child.try_wait() {
                    process.child = None;
                }
            }
            if process.child.is_none() {
                process.child = Some(spawn()?);
            }
        }

        while Instant::now() < deadline {
            if probe(deadline) {
                return Ok(());
            }
            {
                let mut process = self.process.lock().unwrap();
                let Some(child) = &mut process.child else {
                    return Err("应用正在退出。");
                };
                if let Ok(Some(_)) = child.try_wait() {
                    process.child = None;
                    return Err("保护服务启动后立即退出。请检查安装和端口。");
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(Duration::from_millis(120).min(remaining));
        }
        let mut process = self.process.lock().unwrap();
        if let Some(child) = process.child.take() {
            terminate(child);
        }
        Err("等待了 30 秒，保护服务仍未就绪。")
    }

    pub fn shutdown(&self) {
        let mut process = self.process.lock().unwrap();
        process.exiting = true;
        if let Some(child) = process.child.take() {
            terminate(child);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_override_then_bundled_sidecars() {
        let root = Path::new("Install With Spaces").join("Contents");
        let parent = root.join("MacOS");
        let app = parent.join(format!("sgdemo{}", env::consts::EXE_SUFFIX));
        let resources = root.join("Resources");
        let explicit = root.join("custom backend");
        let names = sidecar_names();

        let paths = candidates(Some(explicit.clone()), Some(&app), Some(&resources));
        assert_eq!(
            paths[..5].iter().map(|candidate| &candidate.path).collect::<Vec<_>>(),
            [
                &explicit,
                &parent.join(&names[0]),
                &parent.join(&names[1]),
                &resources.join(&names[0]),
                &resources.join(&names[1])
            ],
        );
        assert!(paths[..5].iter().all(|candidate| candidate.stop_on_eof));
        assert!(paths[5..].iter().all(|candidate| !candidate.stop_on_eof));
        assert_eq!(paths.iter().filter(|p| p.path == resources.join(&names[0])).count(), 1);
        assert_eq!(candidates(None, Some(&app), Some(&parent))[0].path, parent.join(&names[0]));
        #[cfg(target_os = "macos")]
        assert_eq!(candidates(None, Some(&app), None)[2].path, resources.join(&names[0]));
    }

    #[test]
    fn command_starts_loopback_daemon_with_sidecar_lifetime_pipe() {
        let path = Path::new("Install With Spaces").join(format!("renamed{}", env::consts::EXE_SUFFIX));
        let command = service_command(&candidates(Some(path.clone()), None, None)[0]);
        assert_eq!(command.get_program(), path.as_os_str());
        assert_eq!(command.get_args().collect::<Vec<_>>(), WEB_ARGS);
        assert_eq!(
            command.get_envs().find(|(name, _)| *name == STOP_ON_EOF).unwrap().1,
            Some(std::ffi::OsStr::new("1"))
        );
        let legacy = PathBuf::from(format!("sgdemo{}", env::consts::EXE_SUFFIX));
        let legacy = service_command(&candidates(Some(legacy), None, None)[0]);
        assert!(legacy.get_envs().any(|(name, value)| name == STOP_ON_EOF && value.is_none()));
    }

    #[test]
    fn only_accept_http_200() {
        assert!(status_ok(b"HTTP/1.1 200 OK"));
        assert!(status_ok(b"HTTP/1.0 200"));
        assert!(!status_ok(b"HTTP/1.1 503 Service Unavailable"));
        assert!(!status_ok(b"HTTP/1.1 2000"));
        assert!(!status_ok(b"not-http 200"));
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_leaves_unowned_processes_alone() {
        let service = Service::default();
        let mut external = Command::new("/bin/sleep").arg("10").spawn().unwrap();
        service.start_with(|_| true, || panic!("already running")).unwrap();
        assert!(service.process.lock().unwrap().child.is_none());
        service.shutdown();
        assert!(external.try_wait().unwrap().is_none());
        terminate(external);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_once_and_reap_owned_child_on_exit() {
        let service = Service::default();
        let mut readings = [false, false, true].into_iter();
        service
            .start_with(
                |_| readings.next().unwrap(),
                || Ok(Command::new("/bin/sleep").arg("10").spawn().unwrap()),
            )
            .unwrap();
        assert!(service.process.lock().unwrap().child.is_some());
        service.start_with(|_| true, || panic!("duplicate")).unwrap();
        service.shutdown();
        service.shutdown();
        assert!(service.process.lock().unwrap().child.is_none());
        assert!(service.start_with(|_| false, || panic!("too late")).is_err());
    }

    #[test]
    fn retry_after_missing_executable() {
        let service = Service::default();
        assert_eq!(service.start_with(|_| false, || Err("missing")), Err("missing"));
        assert!(service.start_with(|_| true, || panic!("already running")).is_ok());
    }
}
