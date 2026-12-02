//! A native HTTP/1.1 bridge: Telegram files over `127.0.0.1`, with no Python in the data path.
//!
//! N_m3u8DL-RE (and any other HTTP downloader) cannot speak MTProto. This module listens on loopback,
//! answers `Range` requests by running the transfer engine straight into the socket, and also serves an
//! HLS playlist whose segments are byte ranges of the file, so a downloader that only knows streams can
//! fetch a plain file in parallel. Python registers a link once (it alone knows the auth key, the DC
//! address and the pacing numbers) and from then on every request is Rust only: engine thread ->
//! bounded in-memory chunks -> socket.
//!
//! Safety: it binds to a loopback address only (CBCRYPTO_BRIDGE_ALLOW_REMOTE=1 lifts that), a link is a
//! random token chosen by the caller, and a request never fetches more than the bytes it asked for.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use pyo3::exceptions::{PyKeyError, PyValueError};
use pyo3::prelude::*;

use crate::engine::{start_native, ConnCfg, EngineError, NativeParams};

const MIB: u64 = 1 << 20;
const MAX_HEAD: usize = 16 * 1024;
const MAX_CONNS: usize = 128;
const STALL: Duration = Duration::from_secs(90);

struct Link {
    params: Mutex<NativeParams>,
    size: u64,
    chunk: u64,
    name: String,
    mime: String,
    window: u64,
    requests: AtomicU64,
    bytes: AtomicU64,
    last_error: Mutex<Option<String>>,
}

struct Server {
    port: u16,
    stop: AtomicBool,
    conns: AtomicUsize,
}

fn links() -> &'static Mutex<HashMap<String, Arc<Link>>> {
    static L: OnceLock<Mutex<HashMap<String, Arc<Link>>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

fn server_slot() -> &'static Mutex<Option<Arc<Server>>> {
    static S: OnceLock<Mutex<Option<Arc<Server>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(None))
}

// ------------------------------------------------------------------ HTTP

struct Req {
    method: String,
    path: String,
    query: String,
    http11: bool,
    range: Option<String>,
    host: Option<String>,
    close: bool,
}

fn read_request(rd: &mut BufReader<TcpStream>) -> Option<Req> {
    let mut line = String::new();
    let mut total = 0usize;
    // tolerate stray blank lines between pipelined requests
    loop {
        line.clear();
        let n = rd.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        total += n;
        if !line.trim().is_empty() {
            break;
        }
        if total > MAX_HEAD {
            return None;
        }
    }
    let mut parts = line.trim_end().splitn(3, ' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.0").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut req = Req { method, path, query, http11: version.eq_ignore_ascii_case("HTTP/1.1"), range: None, host: None, close: false };
    loop {
        line.clear();
        let n = rd.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        total += n;
        if total > MAX_HEAD {
            return None;
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match k.as_str() {
                "range" => req.range = Some(v.to_ascii_lowercase()),
                "host" => req.host = Some(v.to_string()),
                "connection" => req.close = v.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
    }
    Some(req)
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        502 => "Bad Gateway",
        _ => "OK",
    }
}

fn head(code: u16, headers: &[(&str, String)]) -> Vec<u8> {
    let mut h = format!("HTTP/1.1 {} {}\r\n", code, reason(code));
    for (k, v) in headers {
        h.push_str(k);
        h.push_str(": ");
        h.push_str(v);
        h.push_str("\r\n");
    }
    h.push_str("\r\n");
    h.into_bytes()
}

fn simple(s: &mut TcpStream, code: u16, text: &str, keep: bool, extra: &[(&str, String)]) -> std::io::Result<()> {
    let mut hs = vec![
        ("Content-Type", "text/plain".to_string()),
        ("Content-Length", text.len().to_string()),
        ("Connection", if keep { "keep-alive" } else { "close" }.to_string()),
    ];
    hs.extend(extra.iter().map(|(k, v)| (*k, v.clone())));
    let mut out = head(code, &hs);
    out.extend_from_slice(text.as_bytes());
    s.write_all(&out)
}

/// `bytes=a-b`, `bytes=a-`, `bytes=-n` -> (start, end); None = no usable Range (send everything)
fn parse_range(h: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = h.trim().strip_prefix("bytes=") else { return Ok(None) };
    if spec.contains(',') {
        return Ok(None); // multi-range: ignore it and send the whole file, as the RFC allows
    }
    let Some((a, b)) = spec.split_once('-') else { return Ok(None) };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() && b.is_empty() {
        return Ok(None);
    }
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        (size.saturating_sub(n), size - 1)
    } else {
        let s: u64 = a.parse().map_err(|_| ())?;
        let e = if b.is_empty() { size - 1 } else { b.parse::<u64>().map_err(|_| ())?.min(size - 1) };
        (s, e)
    };
    if start >= size || start > end {
        return Err(());
    }
    Ok(Some((start, end)))
}

fn pct(name: &str) -> String {
    let mut o = String::new();
    for b in name.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{:02X}", b)),
        }
    }
    o
}

fn ascii_name(name: &str) -> String {
    name.chars().map(|c| if (' '..='~').contains(&c) && c != '"' && c != '\\' { c } else { '_' }).collect()
}

fn query_u64(q: &str, key: &str) -> Option<u64> {
    q.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == key).and_then(|(_, v)| v.parse().ok()))
}

/// An HLS playlist whose segments are consecutive byte ranges of `url`.
fn playlist(url: &str, size: u64, segment: u64) -> String {
    let mut o = String::with_capacity(64 + (size / segment + 1) as usize * (url.len() + 48));
    o.push_str("#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:1\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n");
    let mut start = 0u64;
    while start < size {
        let n = segment.min(size - start);
        o.push_str(&format!("#EXT-X-BYTERANGE:{n}@{start}\n#EXTINF:1.0,\n{url}\n"));
        start += n;
    }
    o.push_str("#EXT-X-ENDLIST\n");
    o
}

fn describe(e: &EngineError) -> String {
    match e {
        EngineError::Io(m) => format!("io: {m}"),
        EngineError::Timeout(m) => format!("timeout: {m}"),
        EngineError::Rpc { code, message } => format!("rpc {code}: {message}"),
        EngineError::Cdn => "cdn: this file is served by a CDN".into(),
        EngineError::Protocol(m) => format!("protocol: {m}"),
        EngineError::Cancelled => "cancelled".into(),
    }
}

enum Body {
    /// whole answer written, connection may stay open
    Done,
    /// cut the connection (an error after bytes went out, or the peer left)
    Cut,
}

/// Run one engine job for `[start, end]` and copy its chunks to the socket.
fn stream_range(s: &mut TcpStream, link: &Link, start: u64, end: u64, status: u16, hdrs: &[(&str, String)], head_only: bool, keep: bool) -> std::io::Result<Body> {
    if head_only {
        s.write_all(&head(status, hdrs))?;
        return Ok(Body::Done);
    }
    let first = start / link.chunk * link.chunk;
    let window = link.window.min(((end - first + 1).div_ceil(link.chunk) + 1) * link.chunk).max(2 * link.chunk);
    let params = link.params.lock().unwrap().clone();
    let job = match start_native(&params, link.size, link.chunk, first, end, window) {
        Ok(j) => j,
        Err(e) => {
            *link.last_error.lock().unwrap() = Some(describe(&e));
            simple(s, 502, "upstream error", keep, &[])?;
            return Ok(Body::Done);
        }
    };
    let mut skip = (start - first) as usize;
    let mut remaining = end - start + 1;
    let mut sent_head = false;
    let mut last_progress = Instant::now();
    let mut outcome = Body::Done;

    while remaining > 0 {
        let mut parts = job.take_ready(8, Duration::from_millis(25));
        if parts.is_empty() && !job.running() {
            // the engine stopped: take whatever landed after the last look, and only if nothing did it failed
            parts = job.take_ready(8, Duration::ZERO);
            if parts.is_empty() {
                let msg = job.error().map(|e| describe(&e)).unwrap_or_else(|| "stopped early".into());
                *link.last_error.lock().unwrap() = Some(msg);
                if !sent_head {
                    simple(s, 502, "upstream error", keep, &[])?;
                } else {
                    outcome = Body::Cut; // mid-body: cut it, the client retries with a Range request
                }
                break;
            }
        }
        if parts.is_empty() {
            if last_progress.elapsed() > STALL {
                *link.last_error.lock().unwrap() = Some("stalled".into());
                if !sent_head {
                    simple(s, 502, "upstream stalled", keep, &[])?;
                } else {
                    outcome = Body::Cut;
                }
                break;
            }
            continue;
        }
        last_progress = Instant::now();
        if !sent_head {
            s.write_all(&head(status, hdrs))?;
            sent_head = true;
        }
        for part in parts {
            let mut p: &[u8] = &part;
            if skip > 0 {
                let n = skip.min(p.len());
                p = &p[n..];
                skip -= n;
            }
            if p.len() as u64 > remaining {
                p = &p[..remaining as usize];
            }
            if p.is_empty() {
                continue;
            }
            if let Err(e) = s.write_all(p) {
                job.cancel();
                job.finish();
                return Err(e);
            }
            remaining -= p.len() as u64;
            link.bytes.fetch_add(p.len() as u64, Ordering::Relaxed);
        }
    }
    if remaining > 0 || matches!(outcome, Body::Cut) {
        job.cancel();
    }
    job.finish(); // a job that fetched everything returns its warm Telegram connections to the pool here
    Ok(outcome)
}

fn handle(mut s: TcpStream, srv: Arc<Server>) {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(120)));
    let Ok(clone) = s.try_clone() else { return };
    let mut rd = BufReader::new(clone);
    while !srv.stop.load(Ordering::Relaxed) {
        let Some(req) = read_request(&mut rd) else { break };
        let keep = req.http11 && !req.close;
        match serve(&mut s, &srv, &req, keep) {
            Ok(true) if keep => continue,
            _ => break,
        }
    }
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// Answer one request. Ok(true) = the connection can be reused.
fn serve(s: &mut TcpStream, srv: &Server, req: &Req, keep: bool) -> std::io::Result<bool> {
    let head_only = req.method == "HEAD";
    if req.method != "GET" && !head_only {
        simple(s, 405, "method not allowed", keep, &[("Allow", "GET, HEAD".into())])?;
        return Ok(keep);
    }
    let mut segs = req.path.split('/').filter(|x| !x.is_empty());
    let (kind, token) = (segs.next().unwrap_or(""), segs.next().unwrap_or(""));
    let link = if kind == "s" || kind == "p" { links().lock().unwrap().get(token).cloned() } else { None };
    let Some(link) = link else {
        simple(s, 404, "not found", keep, &[])?;
        return Ok(keep);
    };
    link.requests.fetch_add(1, Ordering::Relaxed);
    let conn = if keep { "keep-alive" } else { "close" }.to_string();
    let size = link.size;

    if kind == "p" {
        let seg = query_u64(&req.query, "seg").unwrap_or(8 * MIB).max(link.chunk);
        let seg = seg.div_ceil(link.chunk) * link.chunk; // chunk aligned: neighbouring segments never share a chunk
        let host = req.host.clone().unwrap_or_else(|| format!("127.0.0.1:{}", srv.port));
        let body = playlist(&format!("http://{host}/s/{token}/{}", pct(&link.name)), size, seg);
        let hs = [
            ("Content-Type", "application/vnd.apple.mpegurl".to_string()),
            ("Content-Length", body.len().to_string()),
            ("Cache-Control", "no-store".to_string()),
            ("Connection", conn),
        ];
        s.write_all(&head(200, &hs))?;
        if !head_only {
            s.write_all(body.as_bytes())?;
        }
        return Ok(keep);
    }

    let (start, end, status) = match req.range.as_deref().map(|r| parse_range(r, size)) {
        None | Some(Ok(None)) => (0, size - 1, 200u16),
        Some(Ok(Some((a, b)))) => (a, b, 206u16),
        Some(Err(())) => {
            simple(s, 416, "range not satisfiable", keep, &[("Content-Range", format!("bytes */{size}"))])?;
            return Ok(keep);
        }
    };
    let mut hs = vec![
        ("Content-Type", link.mime.clone()),
        ("Content-Length", (end - start + 1).to_string()),
        ("Accept-Ranges", "bytes".to_string()),
        ("Content-Disposition", format!("attachment; filename=\"{}\"; filename*=UTF-8''{}", ascii_name(&link.name), pct(&link.name))),
        ("Cache-Control", "private, max-age=3600".to_string()),
        ("Connection", conn),
    ];
    if status == 206 {
        hs.push(("Content-Range", format!("bytes {start}-{end}/{size}")));
    }
    match stream_range(s, &link, start, end, status, &hs, head_only, keep)? {
        Body::Done => Ok(keep),
        Body::Cut => Ok(false),
    }
}

fn accept_loop(listener: TcpListener, srv: Arc<Server>) {
    for conn in listener.incoming() {
        if srv.stop.load(Ordering::Relaxed) {
            break;
        }
        let Ok(s) = conn else { continue };
        if srv.conns.load(Ordering::Relaxed) >= MAX_CONNS {
            drop(s);
            continue;
        }
        srv.conns.fetch_add(1, Ordering::Relaxed);
        let srv2 = srv.clone();
        std::thread::spawn(move || {
            handle(s, srv2.clone());
            srv2.conns.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

// ------------------------------------------------------------------ Python API

/// Start the bridge (once per process) and return its port. Loopback only.
#[pyfunction]
#[pyo3(signature = (host="127.0.0.1", port=0))]
fn bridge_start(host: &str, port: u16) -> PyResult<u16> {
    let ip: IpAddr = host.parse().map_err(|_| PyValueError::new_err("host must be an IP address"))?;
    if !ip.is_loopback() && std::env::var("CBCRYPTO_BRIDGE_ALLOW_REMOTE").map_or(true, |v| v != "1") {
        return Err(PyValueError::new_err("the native bridge only listens on loopback (set CBCRYPTO_BRIDGE_ALLOW_REMOTE=1 to override)"));
    }
    let mut slot = server_slot().lock().unwrap();
    if let Some(s) = slot.as_ref() {
        return Ok(s.port);
    }
    let listener = TcpListener::bind((ip, port)).map_err(|e| PyValueError::new_err(format!("cannot listen: {e}")))?;
    let port = listener.local_addr().map_err(|e| PyValueError::new_err(e.to_string()))?.port();
    let srv = Arc::new(Server { port, stop: AtomicBool::new(false), conns: AtomicUsize::new(0) });
    let s2 = srv.clone();
    std::thread::spawn(move || accept_loop(listener, s2));
    *slot = Some(srv);
    Ok(port)
}

#[pyfunction]
fn bridge_stop() {
    let srv = server_slot().lock().unwrap().take();
    if let Some(s) = srv {
        s.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", s.port)); // wake the accept loop
    }
    links().lock().unwrap().clear();
}

/// Register a link: `token` -> the file. Everything the engine needs is passed here, once.
#[pyfunction]
#[pyo3(signature = (token, name, mime, size, host, port, auth_key, auth_key_id, salt, init_prefix, req_prefix,
                    chunk_size=1048576, connections=4, inflight=1, paced=true, rate=24.0, burst=4.0, ceiling=36.0,
                    step=1.0, growth=1.5, slow_start_cap=36.0, time_offset=0.0, recv_buffer=0, read_timeout=30.0,
                    flood_each_cap=30.0, flood_total_cap=300.0, max_reconnects=5, floor=1.0, burst_credit=0.0,
                    sustain=0.0, window=16777216))]
#[allow(clippy::too_many_arguments)]
fn bridge_register(
    token: String,
    name: String,
    mime: String,
    size: u64,
    host: String,
    port: u16,
    auth_key: Vec<u8>,
    auth_key_id: Vec<u8>,
    salt: i64,
    init_prefix: Vec<u8>,
    req_prefix: Vec<u8>,
    chunk_size: u64,
    connections: usize,
    inflight: usize,
    paced: bool,
    rate: f64,
    burst: f64,
    ceiling: f64,
    step: f64,
    growth: f64,
    slow_start_cap: f64,
    time_offset: f64,
    recv_buffer: usize,
    read_timeout: f64,
    flood_each_cap: f64,
    flood_total_cap: f64,
    max_reconnects: u32,
    floor: f64,
    burst_credit: f64,
    sustain: f64,
    window: u64,
) -> PyResult<()> {
    if size == 0 || chunk_size == 0 || chunk_size % 4096 != 0 || chunk_size > MIB {
        return Err(PyValueError::new_err("bad size / chunk_size"));
    }
    if auth_key.len() != 256 || auth_key_id.len() != 8 {
        return Err(PyValueError::new_err("auth_key must be 256 bytes and auth_key_id 8"));
    }
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(PyValueError::new_err("token must be [A-Za-z0-9_-]+"));
    }
    let params = NativeParams {
        conn: ConnCfg {
            host,
            port,
            auth_key,
            auth_key_id,
            salt,
            init_prefix,
            time_offset,
            recv_buf: recv_buffer,
            read_timeout: Duration::from_secs_f64(read_timeout),
        },
        req_prefix,
        inflight,
        max_reconnects,
        connections,
        paced,
        rate,
        burst,
        ceiling,
        step,
        growth,
        slow_start_cap,
        floor,
        burst_credit,
        sustain,
        flood_each_cap,
        flood_total_cap,
    };
    let link = Arc::new(Link {
        params: Mutex::new(params),
        size,
        chunk: chunk_size,
        name,
        mime,
        window: window.max(2 * chunk_size),
        requests: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        last_error: Mutex::new(None),
    });
    links().lock().unwrap().insert(token, link);
    Ok(())
}

/// Swap the request prefix of a link (a refreshed file reference) without changing its URL.
#[pyfunction]
fn bridge_update(token: &str, req_prefix: Vec<u8>) -> PyResult<()> {
    let l = links().lock().unwrap().get(token).cloned().ok_or_else(|| PyKeyError::new_err(token.to_string()))?;
    l.params.lock().unwrap().req_prefix = req_prefix;
    *l.last_error.lock().unwrap() = None;
    Ok(())
}

/// (requests served, bytes sent, last error) of a link.
#[pyfunction]
fn bridge_status(token: &str) -> PyResult<(u64, u64, Option<String>)> {
    let l = links().lock().unwrap().get(token).cloned().ok_or_else(|| PyKeyError::new_err(token.to_string()))?;
    let e = l.last_error.lock().unwrap().clone();
    Ok((l.requests.load(Ordering::Relaxed), l.bytes.load(Ordering::Relaxed), e))
}

#[pyfunction]
fn bridge_remove(token: &str) -> bool {
    links().lock().unwrap().remove(token).is_some()
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(bridge_start, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_stop, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_register, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_update, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_status, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_remove, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_like_the_python_server() {
        assert_eq!(parse_range("bytes=0-99", 1000), Ok(Some((0, 99))));
        assert_eq!(parse_range("bytes=900-", 1000), Ok(Some((900, 999))));
        assert_eq!(parse_range("bytes=-100", 1000), Ok(Some((900, 999))));
        assert_eq!(parse_range("bytes=0-5000", 1000), Ok(Some((0, 999))));
        assert_eq!(parse_range("bytes=1000-", 1000), Err(()));
        assert_eq!(parse_range("bytes=5-2", 1000), Err(()));
        assert_eq!(parse_range("bytes=0-1,5-9", 1000), Ok(None));
        assert_eq!(parse_range("items=0-1", 1000), Ok(None));
    }

    #[test]
    fn the_playlist_covers_the_file_exactly() {
        let p = playlist("http://h/s/t/f", 10, 4);
        assert!(p.contains("#EXT-X-BYTERANGE:4@0\n") && p.contains("#EXT-X-BYTERANGE:4@4\n") && p.contains("#EXT-X-BYTERANGE:2@8\n"));
        assert_eq!(p.matches("#EXT-X-BYTERANGE").count(), 3);
        assert!(p.ends_with("#EXT-X-ENDLIST\n"));
    }

    #[test]
    fn names_are_percent_encoded() {
        assert_eq!(pct("a b/é.mp4"), "a%20b%2F%C3%A9.mp4");
        assert_eq!(ascii_name("a\"é"), "a__");
    }
}
