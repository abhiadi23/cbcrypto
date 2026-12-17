// NOTE: not compiled yet. lib.rs does not declare `mod bridge;` / call `bridge::register(m)` because engine.rs lacks the
// native-job API this file imports (`start_native`, `NativeJob`, `NativeParams`). Once engine.rs has them, add
// `mod bridge;` next to `mod engine;` and `bridge::register(m)?;` after `engine::register(m)?;` in lib.rs.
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
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use pyo3::exceptions::{PyKeyError, PyValueError};
use pyo3::prelude::*;

use crate::engine::{start_native, ConnCfg, EngineError, NativeJob, NativeParams};

const MIB: u64 = 1 << 20;
const MAX_HEAD: usize = 16 * 1024;
const MAX_CONNS: usize = 128;
const STALL: Duration = Duration::from_secs(90);
/// boundary chunks kept per link so a neighbouring range does not fetch (and decrypt) them again
const CACHE_SLOTS: usize = 8;
const MIN_TOKEN: usize = 16;
const IDLE: Duration = Duration::from_secs(60);
/// the file handlers need very little stack: parse a request, copy bytes
const HANDLER_STACK: usize = 256 * 1024;

struct Link {
    params: Mutex<NativeParams>,
    size: u64,
    chunk: u64,
    name: String,
    mime: String,
    window: u64,
    etag: String,
    requests: AtomicU64,
    bytes: AtomicU64,
    /// bytes taken from the engine (what Telegram was asked for); `engine_bytes - bytes` is wasted traffic
    engine_bytes: AtomicU64,
    cache_bytes: AtomicU64,
    cache_hits: AtomicU64,
    active: AtomicUsize,
    peak: AtomicUsize,
    rejected: AtomicU64,
    last_error: Mutex<Option<String>>,
    cache: Mutex<Vec<(u64, Arc<Vec<u8>>)>>,
    /// most engine jobs this one link may run at once (0 = only the global limit applies)
    max_jobs: usize,
    jobs: Mutex<JobSlots>,
    jobs_cv: Condvar,
    /// set when the link is removed: nobody wants its bytes any more, so no new job starts and a running one stops
    gone: AtomicBool,
}

impl Link {
    fn cache_get(&self, off: u64) -> Option<Arc<Vec<u8>>> {
        self.cache.lock().unwrap().iter().find(|(o, _)| *o == off).map(|(_, c)| c.clone())
    }
    fn cache_put(&self, off: u64, c: Arc<Vec<u8>>) {
        let mut v = self.cache.lock().unwrap();
        v.retain(|(o, _)| *o != off);
        v.push((off, c));
        while v.len() > CACHE_SLOTS {
            v.remove(0);
        }
    }
}

/// Job slots of one link (at most `max_jobs` engine jobs, one per Telegram connection). Requests that wait for a
/// slot are served in the order they arrived. The bridge does not look at offsets and does not sort anything: the
/// client (N_m3u8DL-RE) fetches its blocks in parallel and puts them in order itself. Arrival order is only
/// fairness, so that the request that has waited longest is never overtaken by newer ones.
#[derive(Default)]
struct JobSlots {
    used: usize,
    next_ticket: u64,
    waiting: std::collections::VecDeque<u64>,
}

/// counts a request as active for the lifetime of the guard (peak concurrency is what proves a downloader is multi-threaded)
struct Active(Arc<Link>);
impl Active {
    fn new(l: &Arc<Link>) -> Active {
        let n = l.active.fetch_add(1, Ordering::SeqCst) + 1;
        l.peak.fetch_max(n, Ordering::SeqCst);
        Active(l.clone())
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// At most `max` engine jobs run at once. Every job holds up to a window of chunks in RAM and a few sockets to
/// Telegram, so this is what keeps a crowd of clients (or one broken client) from eating the machine.
struct Limiter {
    used: Mutex<usize>,
    cv: Condvar,
    max: usize,
}
struct Permit {
    l: &'static Limiter,
    link: Option<Arc<Link>>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        *self.l.used.lock().unwrap() -= 1;
        self.l.cv.notify_one();
        if let Some(link) = self.link.take() {
            link.jobs.lock().unwrap().used -= 1;
            link.jobs_cv.notify_all();
        }
    }
}
fn limiter() -> &'static Limiter {
    static L: OnceLock<Limiter> = OnceLock::new();
    L.get_or_init(|| {
        let max = std::env::var("CBCRYPTO_BRIDGE_MAX_JOBS").ok().and_then(|v| v.parse().ok()).filter(|n| *n >= 1).unwrap_or(8);
        Limiter { used: Mutex::new(0), cv: Condvar::new(), max }
    })
}
/// longest an HTTP request waits for a free job slot before it is told to come back (503)
fn job_wait() -> Duration {
    static W: OnceLock<Duration> = OnceLock::new();
    *W.get_or_init(|| Duration::from_millis(std::env::var("CBCRYPTO_BRIDGE_JOB_WAIT_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(60_000)))
}

/// Take a slot of the link first (its `max_jobs`, so one download's many HTTP threads share its few Telegram
/// connections), then one of the process-wide slots. Both are given back when the permit drops.
fn acquire(wait: Duration, link: &Arc<Link>) -> Option<Permit> {
    let deadline = Instant::now() + wait;
    if link.max_jobs > 0 {
        let mut st = link.jobs.lock().unwrap();
        let me = st.next_ticket;
        st.next_ticket += 1;
        st.waiting.push_back(me);
        loop {
            if st.used < link.max_jobs && st.waiting.front() == Some(&me) {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                st.waiting.retain(|t| *t != me);
                link.jobs_cv.notify_all(); // the next one in line may be at the head now
                return None;
            }
            st = link.jobs_cv.wait_timeout(st, left).unwrap().0;
        }
        st.waiting.pop_front();
        st.used += 1;
        link.jobs_cv.notify_all(); // a free slot may serve the next waiter as well
    }
    let held = (link.max_jobs > 0).then(|| link.clone());
    let l = limiter();
    let mut used = l.used.lock().unwrap();
    while *used >= l.max {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            drop(used);
            if let Some(link) = held {
                link.jobs.lock().unwrap().used -= 1;
                link.jobs_cv.notify_all();
            }
            return None;
        }
        used = l.cv.wait_timeout(used, left).unwrap().0;
    }
    *used += 1;
    Some(Permit { l, link: held })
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
    if_range: Option<String>,
    host: Option<String>,
    close: bool,
}

/// One header line, never more than what is left of the head budget: a peer that sends bytes without a
/// newline cannot make this grow beyond MAX_HEAD.
fn bounded_line(rd: &mut BufReader<TcpStream>, line: &mut String, used: usize) -> Option<usize> {
    use std::io::Read;
    let room = (MAX_HEAD + 1).saturating_sub(used) as u64;
    let n = rd.by_ref().take(room).read_line(line).ok()?;
    if n as u64 >= room && !line.ends_with('\n') {
        return None;
    }
    Some(n)
}

fn read_request(rd: &mut BufReader<TcpStream>) -> Option<Req> {
    let mut line = String::new();
    let mut total = 0usize;
    // tolerate stray blank lines between pipelined requests
    loop {
        line.clear();
        let n = bounded_line(rd, &mut line, total)?;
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
    let mut req = Req { method, path, query, http11: version.eq_ignore_ascii_case("HTTP/1.1"), range: None, if_range: None, host: None, close: false };
    loop {
        line.clear();
        let n = bounded_line(rd, &mut line, total)?;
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
                "if-range" => req.if_range = Some(v.to_string()),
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
        503 => "Service Unavailable",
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

/// A mime type goes into a header line and the sender of a file chooses it: keep only what a mime type may hold.
fn clean_mime(m: &str) -> String {
    let ok = !m.is_empty()
        && m.len() <= 100
        && m.contains('/')
        && m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'+' | b'-' | b'_' | b';' | b'=' | b' '));
    if ok { m.to_string() } else { "application/octet-stream".to_string() }
}

/// 24 random url-safe characters (144 bits) for a link token.
fn new_token() -> Result<String, String> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut b = [0u8; 18];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    let mut o = String::with_capacity(24);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
        for sh in [18, 12, 6, 0] {
            o.push(A[((n >> sh) & 63) as usize] as char);
        }
    }
    Ok(o)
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

/// Cancel a job without making the caller wait for it: its workers may be blocked on a Telegram socket for up to the
/// read timeout, and the HTTP client must not be held that long. The slot is given back when the workers are gone.
fn abort(job: NativeJob, permit: Permit) {
    job.cancel();
    let _ = std::thread::Builder::new().stack_size(HANDLER_STACK).spawn(move || {
        job.finish();
        drop(permit);
    });
}

/// Answer `[start, end]`: first from a cached boundary chunk if one is there, then from one engine job that covers
/// only the chunks still missing.
fn stream_range(s: &mut TcpStream, link: &Arc<Link>, start: u64, end: u64, status: u16, hdrs: &[(&str, String)], head_only: bool, keep: bool) -> std::io::Result<Body> {
    if head_only {
        s.write_all(&head(status, hdrs))?;
        return Ok(Body::Done);
    }
    let chunk = link.chunk;
    let first = start / chunk * chunk;
    let mut skip = (start - first) as usize;
    let mut remaining = end - start + 1;
    let mut sent_head = false;
    let mut job_first = first;

    // the chunk the previous neighbouring range ended in: no second trip to Telegram, no second decryption
    if let Some(c) = link.cache_get(first) {
        s.write_all(&head(status, hdrs))?;
        sent_head = true;
        let avail = &c[skip.min(c.len())..];
        let n = (avail.len() as u64).min(remaining) as usize;
        s.write_all(&avail[..n])?;
        remaining -= n as u64;
        skip = 0;
        link.bytes.fetch_add(n as u64, Ordering::Relaxed);
        link.cache_bytes.fetch_add(n as u64, Ordering::Relaxed);
        link.cache_hits.fetch_add(1, Ordering::Relaxed);
        if remaining == 0 {
            return Ok(Body::Done);
        }
        job_first = first + chunk;
    }

    let Some(permit) = acquire(job_wait(), link) else {
        link.rejected.fetch_add(1, Ordering::Relaxed);
        if sent_head {
            return Ok(Body::Cut);
        }
        simple(s, 503, "busy, retry", keep, &[("Retry-After", "1".to_string())])?;
        return Ok(Body::Done);
    };
    if link.gone.load(Ordering::SeqCst) {
        drop(permit); // the link was removed while this request waited for a slot
        return Ok(Body::Cut);
    }
    let params = link.params.lock().unwrap().clone();
    // enough read-ahead to keep every request of the pipeline busy, never more than the link's window
    let pipeline = ((params.connections * params.inflight) as u64 + 2) * chunk;
    let window = link.window.max(pipeline);
    let job = match start_native(&params, link.size, chunk, job_first, end, window) {
        Ok(j) => j,
        Err(e) => {
            *link.last_error.lock().unwrap() = Some(describe(&e));
            drop(permit);
            if sent_head {
                return Ok(Body::Cut);
            }
            simple(s, 502, "upstream error", keep, &[])?;
            return Ok(Body::Done);
        }
    };
    let mut off = job_first;
    let mut last_progress = Instant::now();
    let mut outcome = Body::Done;

    while remaining > 0 {
        if link.gone.load(Ordering::SeqCst) {
            outcome = Body::Cut;
            break;
        }
        let mut parts = job.take_ready(8, Duration::from_millis(25));
        if parts.is_empty() && !job.running() {
            // the engine stopped: take whatever landed after the last look, and only if nothing did it failed
            parts = job.take_ready(8, Duration::ZERO);
            if parts.is_empty() {
                let msg = job.error().map(|e| describe(&e)).unwrap_or_else(|| "stopped early".into());
                *link.last_error.lock().unwrap() = Some(msg);
                outcome = if sent_head { Body::Cut } else { Body::Done };
                if !sent_head {
                    simple(s, 502, "upstream error", keep, &[])?;
                }
                break;
            }
        }
        if parts.is_empty() {
            if last_progress.elapsed() > STALL {
                *link.last_error.lock().unwrap() = Some("stalled".into());
                outcome = if sent_head { Body::Cut } else { Body::Done };
                if !sent_head {
                    simple(s, 502, "upstream stalled", keep, &[])?;
                }
                break;
            }
            continue;
        }
        last_progress = Instant::now();
        if !sent_head {
            if let Err(e) = s.write_all(&head(status, hdrs)) {
                abort(job, permit);
                return Err(e);
            }
            sent_head = true;
        }
        for part in parts {
            let part_off = off;
            let part_len = part.len();
            off += part_len as u64;
            link.engine_bytes.fetch_add(part_len as u64, Ordering::Relaxed);
            let a = skip.min(part_len);
            skip -= a;
            let b = if (part_len - a) as u64 > remaining { a + remaining as usize } else { part_len };
            // the range ends inside this chunk: the next range usually starts right after it. Keep the chunk BEFORE
            // the bytes go out, so a client that sends its next request at once always finds it.
            let tail = b > a && (b - a) as u64 == remaining && end + 1 < part_off + part_len as u64;
            let sent = if tail {
                let kept = Arc::new(part);
                link.cache_put(part_off, kept.clone());
                s.write_all(&kept[a..b])
            } else if b > a {
                s.write_all(&part[a..b])
            } else {
                Ok(())
            };
            if let Err(e) = sent {
                abort(job, permit);
                return Err(e);
            }
            if b > a {
                remaining -= (b - a) as u64;
                link.bytes.fetch_add((b - a) as u64, Ordering::Relaxed);
            }
        }
    }
    if remaining > 0 || matches!(outcome, Body::Cut) {
        abort(job, permit);
        return Ok(if matches!(outcome, Body::Cut) { Body::Cut } else { outcome });
    }
    job.finish(); // a job that fetched everything returns its warm Telegram connections to the pool here
    drop(permit);
    Ok(outcome)
}

fn handle(mut s: TcpStream, srv: Arc<Server>) {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(IDLE));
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
    let _active = Active::new(&link);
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

    // If-Range: a validator that is not ours means the client's copy is of something else: send it all
    let range = match (&req.range, &req.if_range) {
        (Some(_), Some(v)) if v.trim() != link.etag => None,
        (r, _) => r.as_deref(),
    };
    let (start, end, status) = match range.map(|r| parse_range(r, size)) {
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
        ("ETag", link.etag.clone()),
        ("Content-Disposition", format!("attachment; filename=\"{}\"; filename*=UTF-8''{}", ascii_name(&link.name), pct(&link.name))),
        ("Cache-Control", "private, max-age=3600".to_string()),
        ("X-Content-Type-Options", "nosniff".to_string()),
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
        let s = match conn {
            Ok(s) => s,
            Err(_) => {
                // out of file descriptors and the like: back off, or this loop would spin at 100% CPU
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if srv.conns.load(Ordering::Relaxed) >= MAX_CONNS {
            drop(s);
            continue;
        }
        srv.conns.fetch_add(1, Ordering::Relaxed);
        let srv2 = srv.clone();
        let spawned = std::thread::Builder::new().stack_size(HANDLER_STACK).spawn(move || {
            handle(s, srv2.clone());
            srv2.conns.fetch_sub(1, Ordering::Relaxed);
        });
        if spawned.is_err() {
            srv.conns.fetch_sub(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(50));
        }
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
                    sustain=0.0, window=8388608, max_jobs=0))]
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
    max_jobs: usize,
) -> PyResult<String> {
    // Telegram takes a limit that is a multiple of 4 KiB and divides 1 MiB: then no request crosses a 1 MiB boundary
    if size == 0 || chunk_size == 0 || chunk_size % 4096 != 0 || chunk_size > MIB || MIB % chunk_size != 0 {
        return Err(PyValueError::new_err("chunk_size must be a multiple of 4096 that divides 1 MiB"));
    }
    if auth_key.len() != 256 || auth_key_id.len() != 8 {
        return Err(PyValueError::new_err("auth_key must be 256 bytes and auth_key_id 8"));
    }
    // an empty token means: make one here (24 random characters), so Python never has to
    let token = if token.is_empty() { new_token().map_err(pyo3::exceptions::PyRuntimeError::new_err)? } else { token };
    if token.len() < MIN_TOKEN || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(PyValueError::new_err("token must be [A-Za-z0-9_-]{16,}"));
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
        pool: connections.max(1) * max_jobs.max(1),
    };
    let link = Arc::new(Link {
        params: Mutex::new(params),
        size,
        chunk: chunk_size,
        etag: etag_for(size, &name),
        name,
        mime: clean_mime(&mime),
        window: window.max(2 * chunk_size),
        requests: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        engine_bytes: AtomicU64::new(0),
        cache_bytes: AtomicU64::new(0),
        cache_hits: AtomicU64::new(0),
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        rejected: AtomicU64::new(0),
        last_error: Mutex::new(None),
        cache: Mutex::new(Vec::new()),
        max_jobs,
        jobs: Mutex::new(JobSlots::default()),
        jobs_cv: Condvar::new(),
        gone: AtomicBool::new(false),
    });
    links().lock().unwrap().insert(token.clone(), link);
    Ok(token)
}

/// A strong validator that depends on what the file is, not on which link serves it.
fn etag_for(size: u64, name: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325; // FNV-1a
    for b in name.bytes().chain(size.to_le_bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("\"cb-{size:x}-{h:x}\"")
}

/// The URL a downloader should be given: the playlist (`playlist=true`, with `seg` bytes per segment) or the file.
#[pyfunction]
#[pyo3(signature = (token, playlist=true, seg=0))]
fn bridge_url(token: &str, playlist: bool, seg: u64) -> PyResult<String> {
    let l = links().lock().unwrap().get(token).cloned().ok_or_else(|| PyKeyError::new_err(token.to_string()))?;
    let port = server_slot().lock().unwrap().as_ref().map(|s| s.port).ok_or_else(|| PyValueError::new_err("bridge not started"))?;
    let name = pct(&l.name);
    Ok(if playlist {
        let q = if seg > 0 { format!("?seg={seg}") } else { String::new() };
        format!("http://127.0.0.1:{port}/p/{token}/{name}.m3u8{q}")
    } else {
        format!("http://127.0.0.1:{port}/s/{token}/{name}")
    })
}

/// Counters of a link: what clients got, what Telegram was asked for, what the cache saved, how many requests ran at once.
#[pyfunction]
fn bridge_stats(py: Python<'_>, token: &str) -> PyResult<PyObject> {
    use pyo3::types::PyDict;
    let l = links().lock().unwrap().get(token).cloned().ok_or_else(|| PyKeyError::new_err(token.to_string()))?;
    let d = PyDict::new_bound(py);
    d.set_item("requests", l.requests.load(Ordering::Relaxed))?;
    d.set_item("bytes_sent", l.bytes.load(Ordering::Relaxed))?;
    d.set_item("engine_bytes", l.engine_bytes.load(Ordering::Relaxed))?;
    d.set_item("cache_bytes", l.cache_bytes.load(Ordering::Relaxed))?;
    d.set_item("cache_hits", l.cache_hits.load(Ordering::Relaxed))?;
    d.set_item("active", l.active.load(Ordering::Relaxed))?;
    d.set_item("peak", l.peak.load(Ordering::Relaxed))?;
    d.set_item("rejected", l.rejected.load(Ordering::Relaxed))?;
    d.set_item("last_error", l.last_error.lock().unwrap().clone())?;
    Ok(d.into())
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

/// (jobs running now, most jobs allowed at once)
#[pyfunction]
fn bridge_jobs() -> (usize, usize) {
    let l = limiter();
    (*l.used.lock().unwrap(), l.max)
}

#[pyfunction]
fn bridge_remove(token: &str) -> bool {
    let link = links().lock().unwrap().remove(token);
    if let Some(l) = &link {
        l.gone.store(true, Ordering::SeqCst);
    }
    link.is_some()
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(bridge_start, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_stop, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_register, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_update, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_status, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_url, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_jobs, m)?)?;
    m.add_function(wrap_pyfunction!(bridge_stats, m)?)?;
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
    fn a_mime_type_cannot_carry_a_header_line() {
        assert_eq!(clean_mime("video/mp4"), "video/mp4");
        assert_eq!(clean_mime("video/x-matroska; charset=utf-8"), "video/x-matroska; charset=utf-8");
        for evil in ["video/mp4\r\nX-Evil: 1", "a\nb/c", "nomime", "", "text/\u{e9}"] {
            assert_eq!(clean_mime(evil), "application/octet-stream", "{evil:?}");
        }
        assert_eq!(clean_mime(&format!("a/{}", "b".repeat(200))), "application/octet-stream");
    }

    #[test]
    fn tokens_are_24_url_safe_characters_and_differ() {
        let (a, b) = (new_token().unwrap(), new_token().unwrap());
        assert_eq!(a.len(), 24);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(a, b);
    }

    #[test]
    fn the_boundary_cache_keeps_the_newest_slots_and_replaces_by_offset() {
        let l = Link {
            params: Mutex::new(NativeParams {
                conn: ConnCfg { host: String::new(), port: 0, auth_key: vec![], auth_key_id: vec![], salt: 0, init_prefix: vec![], time_offset: 0.0, recv_buf: 0, read_timeout: Duration::from_secs(1) },
                req_prefix: vec![], inflight: 1, max_reconnects: 0, connections: 1, paced: false, rate: 1.0, burst: 1.0, ceiling: 1.0, step: 1.0,
                growth: 1.0, slow_start_cap: 1.0, floor: 1.0, burst_credit: 0.0, sustain: 0.0, flood_each_cap: 1.0, flood_total_cap: 1.0, pool: 1,
            }),
            size: 100, chunk: 4096, name: String::new(), mime: String::new(), window: 0, etag: String::new(),
            requests: AtomicU64::new(0), bytes: AtomicU64::new(0), engine_bytes: AtomicU64::new(0), cache_bytes: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0), active: AtomicUsize::new(0), peak: AtomicUsize::new(0), rejected: AtomicU64::new(0),
            last_error: Mutex::new(None), cache: Mutex::new(Vec::new()),
            max_jobs: 0, jobs: Mutex::new(JobSlots::default()), jobs_cv: Condvar::new(), gone: AtomicBool::new(false),
        };
        for i in 0..(CACHE_SLOTS as u64 + 3) {
            l.cache_put(i * 4096, Arc::new(vec![i as u8]));
        }
        assert!(l.cache_get(0).is_none() && l.cache_get(2 * 4096).is_none());      // oldest ones were dropped
        assert_eq!(*l.cache_get((CACHE_SLOTS as u64 + 2) * 4096).unwrap(), vec![CACHE_SLOTS as u8 + 2]);
        l.cache_put(5 * 4096, Arc::new(vec![99]));                                  // same offset: replaced, not duplicated
        assert_eq!(*l.cache_get(5 * 4096).unwrap(), vec![99]);
        assert_eq!(l.cache.lock().unwrap().len(), CACHE_SLOTS);
    }


    fn test_link(max_jobs: usize) -> Arc<Link> {
        Arc::new(Link {
            params: Mutex::new(NativeParams {
                conn: ConnCfg { host: String::new(), port: 0, auth_key: vec![], auth_key_id: vec![], salt: 0, init_prefix: vec![], time_offset: 0.0, recv_buf: 0, read_timeout: Duration::from_secs(1) },
                req_prefix: vec![], inflight: 1, max_reconnects: 0, connections: 1, paced: false, rate: 1.0, burst: 1.0, ceiling: 1.0, step: 1.0,
                growth: 1.0, slow_start_cap: 1.0, floor: 1.0, burst_credit: 0.0, sustain: 0.0, flood_each_cap: 1.0, flood_total_cap: 1.0, pool: 1,
            }),
            size: 100, chunk: 4096, name: String::new(), mime: String::new(), window: 0, etag: String::new(),
            requests: AtomicU64::new(0), bytes: AtomicU64::new(0), engine_bytes: AtomicU64::new(0), cache_bytes: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0), active: AtomicUsize::new(0), peak: AtomicUsize::new(0), rejected: AtomicU64::new(0),
            last_error: Mutex::new(None), cache: Mutex::new(Vec::new()),
            max_jobs, jobs: Mutex::new(JobSlots::default()), jobs_cv: Condvar::new(), gone: AtomicBool::new(false),
        })
    }

    /// Waiting requests get a slot in the order they arrived, whatever their offsets are: the bridge sorts nothing.
    #[test]
    fn waiting_requests_get_a_slot_in_arrival_order() {
        let link = test_link(1);
        let first = acquire(Duration::from_secs(10), &link).expect("free slot");
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for id in [3u64, 1, 4, 2] {
            let (l, o) = (link.clone(), order.clone());
            handles.push(std::thread::spawn(move || {
                let permit = acquire(Duration::from_secs(10), &l).expect("slot in time");
                o.lock().unwrap().push(id);
                std::thread::sleep(Duration::from_millis(15));
                drop(permit);
            }));
            std::thread::sleep(Duration::from_millis(30)); // all four are waiting before the slot is freed
        }
        drop(first);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![3, 1, 4, 2]);
        assert_eq!(link.jobs.lock().unwrap().used, 0);
        assert!(link.jobs.lock().unwrap().waiting.is_empty());
    }

    /// Never more engine jobs (= Telegram connections) than `max_jobs`, however many requests are asked at once.
    #[test]
    fn never_more_jobs_than_max_jobs_even_when_many_are_asked() {
        let link = test_link(4);
        let peak = Arc::new(AtomicUsize::new(0));
        let now = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let (l, p, n) = (link.clone(), peak.clone(), now.clone());
            handles.push(std::thread::spawn(move || {
                let permit = acquire(Duration::from_secs(10), &l).expect("slot in time");
                let c = n.fetch_add(1, Ordering::SeqCst) + 1;
                p.fetch_max(c, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                n.fetch_sub(1, Ordering::SeqCst);
                drop(permit);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        assert_eq!(link.jobs.lock().unwrap().used, 0);
    }

    /// A request that gives up (timeout) must leave the line, or it would block everyone behind it.
    #[test]
    fn a_request_that_times_out_leaves_the_line() {
        let link = test_link(1);
        let held = acquire(Duration::from_secs(10), &link).expect("free slot");
        assert!(acquire(Duration::from_millis(50), &link).is_none());
        assert!(link.jobs.lock().unwrap().waiting.is_empty());
        drop(held);
        assert!(acquire(Duration::from_secs(1), &link).is_some());
    }

    #[test]
    fn names_are_percent_encoded() {
        assert_eq!(pct("a b/é.mp4"), "a%20b%2F%C3%A9.mp4");
        assert_eq!(ascii_name("a\"é"), "a__");
    }
}
