//! Local-only RustMP development control panel.
//! This tool manages ONLY a child rustmp-server process on IPv4 loopback.
//! It does not authenticate game players or expose a public administration API.
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_REQUEST_BYTES: usize = 8192;
const MAX_LOG_LINES: usize = 180;
const DEFAULT_HTTP_PORT: u16 = 8787;
const INDEX: &str = include_str!("../web/index.html");
const STYLE: &str = include_str!("../web/style.css");
const SCRIPT: &str = include_str!("../web/app.js");

struct State {
    child: Option<Child>,
    started: Option<Instant>,
    logs: Arc<Mutex<VecDeque<String>>>,
    root: PathBuf,
    udp_port: u16,
    hostname: String,
    last_error: Option<String>,
}

fn log_into(queue: &Arc<Mutex<VecDeque<String>>>, line: String) {
    if let Ok(mut logs) = queue.lock() {
        let compact: String = line.chars().take(700).collect();
        logs.push_back(compact);
        while logs.len() > MAX_LOG_LINES { logs.pop_front(); }
    }
}

fn capture_stream<R: Read + Send + 'static>(
    stream: R, label: &'static str, queue: Arc<Mutex<VecDeque<String>>>,
) {
    thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            match line {
                Ok(line) => log_into(&queue, format!("[{label}] {line}")),
                Err(_) => break,
            }
        }
    });
}

impl State {
    fn new(root: PathBuf) -> Self {
        let config = fs::read_to_string(root.join("config.json"))
            .ok().and_then(|v| serde_json::from_str::<Value>(&v).ok());
        let udp_port = config.as_ref()
            .and_then(|v| v.pointer("/network/port"))
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&n| n > 0).unwrap_or(7777);
        let hostname = config.as_ref()
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("RUSTMP Development Server").to_owned();
        Self { child: None, started: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            root, udp_port, hostname, last_error: None }
    }

    fn server_exe(&self) -> PathBuf {
        let suffix = if cfg!(windows) { ".exe" } else { "" };
        // Release bundles place both executables next to config.json.
        let bundled = self.root.join(format!("rustmp-server{suffix}"));
        if bundled.is_file() { return bundled; }
        let debug = self.root.join("target").join("debug")
            .join(format!("rustmp-server{suffix}"));
        if debug.is_file() { return debug; }
        self.root.join("target").join("release")
            .join(format!("rustmp-server{suffix}"))
    }

    fn refresh(&mut self) {
        let result = match self.child.as_mut() {
            Some(child) => child.try_wait(),
            None => return,
        };
        match result {
            Ok(Some(exit)) => {
                log_into(&self.logs, format!("[control] Сервер завершился: {exit}"));
                self.child = None;
                self.started = None;
            }
            Ok(None) => {}
            Err(error) => {
                self.last_error = Some(format!("Ошибка проверки процесса: {error}"));
                self.child = None;
                self.started = None;
            }
        }
    }

    fn start(&mut self) -> Result<(), String> {
        self.refresh();
        if self.child.is_some() { return Err("Сервер уже запущен".into()); }
        let bin = self.server_exe();
        if !bin.is_file() {
            return Err("Не найден rustmp-server. Выполните: cargo build --locked -p rustmp-server -p rustmp-control".into());
        }
        let mut command = Command::new(&bin);
        command.current_dir(&self.root).args([
            "--config", "config.json", "--bind", "127.0.0.1",
        ]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()
            .map_err(|e| format!("Не удалось запустить rustmp-server: {e}"))?;
        if let Some(stdout) = child.stdout.take() {
            capture_stream(stdout, "server", Arc::clone(&self.logs));
        }
        if let Some(stderr) = child.stderr.take() {
            capture_stream(stderr, "stderr", Arc::clone(&self.logs));
        }
        log_into(&self.logs, format!("[control] Запущен {} (PID {})", bin.display(), child.id()));
        self.child = Some(child);
        self.started = Some(Instant::now());
        self.last_error = None;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), String> {
        self.refresh();
        let Some(mut child) = self.child.take() else {
            return Err("Сервер не запущен".into());
        };
        let result = child.kill()
            .and_then(|_| child.wait())
            .map_err(|e| format!("Не удалось остановить процесс: {e}"));
        self.started = None;
        match result {
            Ok(_) => {
                log_into(&self.logs, "[control] Сервер остановлен оператором".into());
                Ok(())
            }
            Err(error) => {
                // Keep the child handle so a failed kill does not orphan management.
                self.child = Some(child);
                Err(error)
            }
        }
    }

    fn udp_responds(&self) -> bool {
        if self.child.is_none() { return false; }
        let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else { return false; };
        if socket.set_read_timeout(Some(Duration::from_millis(90))).is_err() {
            return false;
        }
        let target = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, self.udp_port);
        let ping = [3, 82, 77, 80, 33];
        if socket.send_to(&ping, target).is_err() { return false; }
        let mut received = [0u8; 64];
        matches!(socket.recv_from(&mut received),
            Ok((5, origin)) if origin == std::net::SocketAddr::V4(target)
                && received[..5] == [37, 82, 77, 80, 33])
    }

    fn status(&mut self) -> Value {
        self.refresh();
        let running = self.child.is_some();
        let responding = self.udp_responds();
        let logs = self.logs.lock()
            .map(|v| v.iter().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "running": running,
            "responding": responding,
            "pid": self.child.as_ref().map(Child::id),
            "uptime_seconds": self.started.map(|v| v.elapsed().as_secs()),
            "server_name": self.hostname,
            "udp_host": "127.0.0.1",
            "udp_port": self.udp_port,
            "server_binary_available": self.server_exe().is_file(),
            "players_supported": false,
            "logs": logs,
            "last_error": self.last_error,
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Request {
    method: String,
    path: String,
    host: String,
    origin: Option<String>,
    control: bool,
    content_length: usize,
}

fn parse_request(source: &[u8]) -> Result<Request, &'static str> {
    let raw = std::str::from_utf8(source).map_err(|_| "invalid request encoding")?;
    let mut lines = raw.split("\r\n");
    let first = lines.next().ok_or("missing request line")?;
    let parts: Vec<_> = first.split_whitespace().collect();
    if parts.len() != 3 || parts[2] != "HTTP/1.1" {
        return Err("unsupported request");
    }
    let mut req = Request {
        method: parts[0].into(), path: parts[1].into(),
        host: String::new(), origin: None, control: false, content_length: 0,
    };
    for line in lines {
        if line.is_empty() { break; }
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed header");
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => {
                if !req.host.is_empty() { return Err("duplicate Host"); }
                req.host = value.to_owned();
            }
            "origin" => { req.origin = Some(value.to_owned()); }
            "x-rustmp-control" => { req.control = value == "1"; }
            "content-length" => {
                req.content_length = value.parse().map_err(|_| "invalid content length")?;
            }
            "transfer-encoding" => return Err("chunked bodies are not supported"),
            _ => {}
        }
    }
    Ok(req)
}

fn allowed_host(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn allowed_origin(origin: &str, port: u16) -> bool {
    origin == format!("http://127.0.0.1:{port}")
        || origin == format!("http://localhost:{port}")
}

fn respond(stream: &mut TcpStream, status: &str, mime: &str, data: &[u8]) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n\r\n",
        data.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(data)
}

fn json_reply(stream: &mut TcpStream, status: &str, value: Value) -> io::Result<()> {
    respond(stream, status, "application/json; charset=utf-8", value.to_string().as_bytes())
}

fn handle(stream: &mut TcpStream, state: &mut State, port: u16) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut source = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while source.len() < MAX_REQUEST_BYTES && !source.ends_with(b"\r\n\r\n") {
        let len = stream.read(&mut chunk)?;
        if len == 0 { break; }
        source.extend_from_slice(&chunk[..len]);
        if let Some(end) = source.windows(4).position(|w| w == b"\r\n\r\n") {
            source.truncate(end + 4);
            break;
        }
    }
    if source.len() > MAX_REQUEST_BYTES || !source.ends_with(b"\r\n\r\n") {
        return json_reply(stream, "400 Bad Request", json!({"error":"Слишком большие или неполные заголовки"}));
    }
    let Ok(request) = parse_request(&source) else {
        return json_reply(stream, "400 Bad Request", json!({"error":"Некорректный HTTP-запрос"}));
    };
    if !allowed_host(&request.host, port) {
        return json_reply(stream, "403 Forbidden", json!({"error":"Недопустимый Host"}));
    }
    if request.content_length > 0 {
        return json_reply(stream, "413 Content Too Large", json!({"error":"Тело запроса не поддерживается"}));
    }
    if request.method == "POST" {
        if !request.control || request.origin.as_ref().is_some_and(|origin|
            !allowed_origin(origin, port))
        {
            return json_reply(stream, "403 Forbidden", json!({"error":"Недопустимый запрос управления"}));
        }
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") => respond(stream, "200 OK", "text/html; charset=utf-8", INDEX.as_bytes()),
        ("GET", "/assets/style.css") => respond(stream, "200 OK", "text/css; charset=utf-8", STYLE.as_bytes()),
        ("GET", "/assets/app.js") => respond(stream, "200 OK", "text/javascript; charset=utf-8", SCRIPT.as_bytes()),
        ("GET", "/api/status") => json_reply(stream, "200 OK", state.status()),
        ("POST", "/api/server/start") => {
            match state.start() {
                Ok(()) => json_reply(stream, "200 OK", state.status()),
                Err(error) => json_reply(stream, "409 Conflict", json!({"error":error})),
            }
        }
        ("POST", "/api/server/stop") => {
            match state.stop() {
                Ok(()) => json_reply(stream, "200 OK", state.status()),
                Err(error) => json_reply(stream, "409 Conflict", json!({"error":error})),
            }
        }
        ("POST", "/api/logs/clear") => {
            if let Ok(mut lines) = state.logs.lock() { lines.clear(); }
            json_reply(stream, "200 OK", json!({"ok":true}))
        }
        _ => json_reply(stream, "404 Not Found", json!({"error":"Маршрут не найден"})),
    }
}

fn project_root() -> io::Result<PathBuf> {
    let cwd = env::current_dir()?;
    // Works both in a source checkout and a self-contained release bundle.
    if cwd.join("config.json").is_file() { return Ok(cwd); }
    if let Ok(executable) = env::current_exe() {
        if let Some(folder) = executable.parent() {
            if folder.join("config.json").is_file() { return Ok(folder.to_owned()); }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(root) = manifest.parent().and_then(Path::parent) else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "project root"));
    };
    Ok(root.to_owned())
}

fn usage() {
    println!("RUSTMP Control — local dashboard for a NETWORKING PROTOTYPE");
    println!("Usage: rustmp-control [--port PORT] [--no-browser]");
    println!("The HTTP listener is always restricted to 127.0.0.1.");
    println!("Build first: cargo build --locked -p rustmp-server -p rustmp-control");
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut port = DEFAULT_HTTP_PORT;
    let mut browser = true;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => { usage(); return Ok(()); }
            "--no-browser" => browser = false,
            "--port" => {
                port = args.next().ok_or("--port requires a value")?.parse()?;
                if port == 0 { return Err("port must be 1..65535".into()); }
            }
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let mut state = State::new(project_root()?);
    let url = format!("http://127.0.0.1:{port}");
    println!("[RUSTMP Control] {url}");
    println!("[RUSTMP Control] Only local diagnostic server control. No game login.");
    if browser {
        #[cfg(target_os = "windows")]
        { let _ = Command::new("cmd").args(["/C", "start", "", &url]).spawn(); }
        #[cfg(target_os = "linux")]
        { let _ = Command::new("xdg-open").arg(&url).spawn(); }
        #[cfg(target_os = "macos")]
        { let _ = Command::new("open").arg(&url).spawn(); }
    }
    for connection in listener.incoming() {
        match connection {
            Ok(mut stream) => {
                if stream.peer_addr().is_ok_and(|addr| addr.ip().is_loopback()) {
                    if let Err(error) = handle(&mut stream, &mut state, port) {
                        eprintln!("[RUSTMP Control] HTTP: {error}");
                    }
                }
            }
            Err(error) => eprintln!("[RUSTMP Control] Listener: {error}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_parse_and_custom_header_are_explicit() {
        let req = parse_request(b"POST /api/server/start HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nOrigin: http://127.0.0.1:8787\r\nX-RustMP-Control: 1\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(req.method, "POST");
        assert!(req.control);
        assert!(allowed_host(&req.host, 8787));
        assert!(allowed_origin(req.origin.as_deref().unwrap(), 8787));
        assert!(!allowed_host("evil.example:8787", 8787));
        assert!(!allowed_origin("https://evil.example", 8787));
    }
    #[test]
    fn rejects_chunked_and_malformed_requests() {
        assert!(parse_request(b"POST /api/server/stop HTTP/1.1\r\nHost: localhost:8787\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(parse_request(b"nonsense\r\n\r\n").is_err());
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: localhost:8787\r\nHost: localhost:8787\r\n\r\n").is_err());
    }
    #[test]
    fn html_contains_real_rustmp_elements_not_fake_players() {
        assert!(INDEX.contains("RUSTMP"));
        assert!(INDEX.contains("Запустить сервер"));
        assert!(SCRIPT.contains('"/api/" + action'));
        assert!(SCRIPT.contains('performAction("server/start")'));
        assert!(STYLE.contains("backdrop-filter"));
    }
    fn http_round_trip(request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let request = request.replace("{PORT}", &addr.port().to_string());
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let (mut inbound, _) = listener.accept().unwrap();
        let mut state = State::new(project_root().unwrap());
        handle(&mut inbound, &mut state, addr.port()).unwrap();
        drop(inbound);
        let mut output = String::new();
        client.read_to_string(&mut output).unwrap();
        output
    }

    #[test]
    fn actual_http_status_is_local_and_has_no_fake_players() {
        let response = http_round_trip(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"players_supported\":false"));
        assert!(response.contains("\"running\":false"));
        assert!(response.contains("Content-Security-Policy:"));
        assert!(!response.contains("Access-Control-Allow-Origin:"));
        let homepage = http_round_trip(
            "GET / HTTP/1.1\r\nHost: localhost:{PORT}\r\n\r\n");
        assert!(homepage.contains("RUSTMP Control"));
        assert!(homepage.contains("<!doctype html>"));
    }

    #[test]
    fn actual_http_rejects_cross_site_server_control() {
        let hostile = http_round_trip(
            "POST /api/server/start HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: https://attacker.example\r\nX-RustMP-Control: 1\r\nContent-Length: 0\r\n\r\n");
        assert!(hostile.starts_with("HTTP/1.1 403 Forbidden"), "{hostile}");
        let no_header = http_round_trip(
            "POST /api/server/stop HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nContent-Length: 0\r\n\r\n");
        assert!(no_header.starts_with("HTTP/1.1 403 Forbidden"), "{no_header}");
        let rebinding = http_round_trip(
            "GET /api/status HTTP/1.1\r\nHost: attacker.example:{PORT}\r\n\r\n");
        assert!(rebinding.starts_with("HTTP/1.1 403 Forbidden"), "{rebinding}");
    }

    #[test]
    fn log_buffer_is_bounded() {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        for number in 0..300 { log_into(&queue, format!("line {number}")); }
        let logs = queue.lock().unwrap();
        assert_eq!(logs.len(), MAX_LOG_LINES);
        assert_eq!(logs.front().unwrap(), "line 120");
    }
}
