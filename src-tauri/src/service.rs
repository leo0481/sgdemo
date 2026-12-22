//! The daemon is a separate installation. We own only a Child returned by spawn().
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
const WAIT: Duration = Duration::from_secs(12);
const PROBE: Duration = Duration::from_millis(300);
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

fn candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(bin) = env::var_os("SGDEMO_BIN") {
        paths.push(PathBuf::from(bin));
    }
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        paths.push(home.join(".local/bin/sgdemo"));
        paths.push(home.join(".local/share/uv/tools/sgdemo/bin/sgdemo"));
    }
    paths.push("/opt/homebrew/bin/sgdemo".into());
    paths.push("/usr/local/bin/sgdemo".into());
    if let Some(path) = env::var_os("PATH") {
        let bin = format!("sgdemo{}", env::consts::EXE_SUFFIX);
        paths.extend(env::split_paths(&path).map(|dir| dir.join(&bin)));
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

fn launch() -> Result<Child, &'static str> {
    // The desktop binary is also named sgdemo. Never launch it recursively.
    let this_app = env::current_exe().and_then(|p| p.canonicalize()).ok();
    let mut error = "没有找到可运行的 sgdemo。";
    for path in candidates().into_iter().filter(|p| executable(p)) {
        if path.canonicalize().ok() == this_app {
            continue;
        }
        let mut command = Command::new(path);
        command
            .args(["web", "--no-open", "--host", "127.0.0.1", "--port", "8790"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        if let Ok(child) = command.spawn() {
            return Ok(child);
        }
        error = "找到了 sgdemo，但无法运行。请检查安装和执行权限。";
    }
    Err(error)
}

fn terminate(mut child: Child) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    #[cfg(unix)]
    {
        // Give uvicorn time to finish pending writes. Never signal a PID from
        // a file, a port lookup, or a health response.
        let sent = Command::new("/bin/kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .is_ok_and(|status| status.success());
        if sent {
            let deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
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
    pub fn ensure_ready(&self) -> Result<(), &'static str> {
        self.start_with(healthy, launch)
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
        Err("等待了 12 秒，保护服务仍未就绪。")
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
