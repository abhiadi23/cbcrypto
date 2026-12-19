//! The cbgram transfer core: file download and upload entirely in Rust.
//!
//! Python hands over what only Python knows (auth key, DC address, the serialized
//! request templates, pacing numbers) and gets back a finished transfer. In between,
//! no Python code runs and the GIL is released: this module owns the TCP sockets, the
//! obfuscated-abridged transport, MTProto framing + crypto, acks / salts / flood waits /
//! reconnects, the adaptive pacer and positional file I/O.
//!
//! Scope (everything else stays in Python): it speaks only to a DC with an already
//! valid auth key; it does not do the auth-key handshake, proxies, or CDN downloads
//! (a CDN redirect is reported to Python, which falls back to its own path).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pyo3::prelude::*;

use crate::pacer::{Pacer, PacerCfg, Wait};
use crate::{ctr_apply, pack_fill, packed_len, parse_plain, unpack_core};

pyo3::create_exception!(cbcrypto, CoreError, pyo3::exceptions::PyException);

// ------------------------------------------------------------------ constructors

const CONTAINER: u32 = 0x73f1f8dc;
const RPC_RESULT: u32 = 0xf35c6d01;
const GZIP_PACKED: u32 = 0x3072cfa1;
const MSGS_ACK: u32 = 0x62d6b459;
const NEW_SESSION: u32 = 0x9ec20908;
const BAD_SERVER_SALT: u32 = 0xedab447b;
const BAD_MSG_NOTIFICATION: u32 = 0xa7eff811;
const RPC_ERROR: u32 = 0x2144ca19;
const UPLOAD_FILE: u32 = 0x096a18d5;
const CDN_REDIRECT: u32 = 0xf18cda44;
const BOOL_TRUE: u32 = 0x997275b5;
const BOOL_FALSE: u32 = 0xbc799737;
const VECTOR: u32 = 0x1cb5c415;
const SAVE_FILE_PART: u32 = 0xb304a621;
const SAVE_BIG_FILE_PART: u32 = 0xde7b673d;

/// Tell Python which constructor ids this build expects, so the test-suite can check
/// them against the generated TL classes instead of trusting my memory.
pub(crate) fn constants() -> Vec<(&'static str, u32)> {
    vec![
        ("CONTAINER", CONTAINER), ("RPC_RESULT", RPC_RESULT), ("GZIP_PACKED", GZIP_PACKED),
        ("MSGS_ACK", MSGS_ACK), ("NEW_SESSION", NEW_SESSION), ("BAD_SERVER_SALT", BAD_SERVER_SALT),
        ("BAD_MSG_NOTIFICATION", BAD_MSG_NOTIFICATION), ("RPC_ERROR", RPC_ERROR),
        ("UPLOAD_FILE", UPLOAD_FILE), ("CDN_REDIRECT", CDN_REDIRECT), ("BOOL_TRUE", BOOL_TRUE),
        ("BOOL_FALSE", BOOL_FALSE), ("VECTOR", VECTOR), ("SAVE_FILE_PART", SAVE_FILE_PART),
        ("SAVE_BIG_FILE_PART", SAVE_BIG_FILE_PART),
    ]
}

// ------------------------------------------------------------------ errors

#[derive(Debug, Clone)]
pub enum EngineError {
    Io(String),
    Timeout(String),
    Rpc { code: i32, message: String },
    Cdn,
    Protocol(String),
    Cancelled,
}

type Res<T> = Result<T, EngineError>;

fn dbg_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("CBCRYPTO_DEBUG").is_some())
}
macro_rules! dbg_log {
    ($($a:tt)*) => { if dbg_on() { eprintln!("[cbcrypto {:?} {}ms] {}", std::thread::current().id(), dbg_ms(), format!($($a)*)); } };
}
fn dbg_ms() -> u128 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_millis()
}

fn ioerr(e: std::io::Error) -> EngineError {
    use std::io::ErrorKind::*;
    match e.kind() {
        WouldBlock | TimedOut => EngineError::Timeout(e.to_string()),
        _ => EngineError::Io(e.to_string()),
    }
}

fn to_pyerr(e: EngineError) -> PyErr {
    let (kind, code, msg) = match e {
        EngineError::Io(m) => ("io", 0, m),
        EngineError::Timeout(m) => ("timeout", 0, m),
        EngineError::Rpc { code, message } => ("rpc", code, message),
        EngineError::Cdn => ("cdn", 0, String::new()),
        EngineError::Protocol(m) => ("protocol", 0, m),
        EngineError::Cancelled => ("cancelled", 0, "cancelled".to_string()),
    };
    PyErr::new::<CoreError, _>((kind.to_string(), code, msg))
}

// ------------------------------------------------------------------ TL helpers

fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()))
}
fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    rd_u32(b, o).map(|v| v as i32)
}
fn rd_i64(b: &[u8], o: usize) -> Option<i64> {
    b.get(o..o + 8).map(|x| i64::from_le_bytes(x.try_into().unwrap()))
}

/// TL `bytes` at `o`: returns (data_start, data_len, next_offset).
fn tl_bytes_at(b: &[u8], o: usize) -> Option<(usize, usize, usize)> {
    let first = *b.get(o)? as usize;
    let (start, len) = if first < 254 {
        (o + 1, first)
    } else {
        let l = b.get(o + 1..o + 4)?;
        (o + 4, l[0] as usize | (l[1] as usize) << 8 | (l[2] as usize) << 16)
    };
    let end = start.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    let total = (start - o) + len;
    Some((start, len, o + total.div_ceil(4) * 4))
}

fn tl_bytes_put(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    let head = if n < 254 {
        out.push(n as u8);
        1
    } else {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        4
    };
    out.extend_from_slice(data);
    let pad = (4 - (head + n) % 4) % 4;
    out.extend(std::iter::repeat(0u8).take(pad));
}

fn gunzip(data: &[u8]) -> Res<Vec<u8>> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::with_capacity(data.len() * 2);
    d.read_to_end(&mut out).map_err(|e| EngineError::Protocol(format!("gzip: {e}")))?;
    Ok(out)
}

// ------------------------------------------------------------------ file I/O

#[cfg(unix)]
fn write_all_at(f: &File, buf: &[u8], off: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, off)
}
#[cfg(unix)]
fn read_exact_at(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, off)
}
#[cfg(windows)]
fn write_all_at(f: &File, mut buf: &[u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_write(buf, off)?;
        buf = &buf[n..];
        off += n as u64;
    }
    Ok(())
}
#[cfg(windows)]
fn read_exact_at(f: &File, mut buf: &mut [u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_read(buf, off)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let tmp = buf;
        buf = &mut tmp[n..];
        off += n as u64;
    }
    Ok(())
}

// (the adaptive pacer lives in `pacer.rs`)

// ------------------------------------------------------------------ MTProto connection

struct CtrSt {
    key: [u8; 32],
    iv: [u8; 16],
    st: u8,
}

impl CtrSt {
    fn apply(&mut self, data: &mut [u8]) {
        ctr_apply(&self.key, data, &mut self.iv, &mut self.st);
    }
}

#[derive(Clone)]
pub struct ConnCfg {
    pub host: String,
    pub port: u16,
    pub auth_key: Vec<u8>,
    pub auth_key_id: Vec<u8>,
    pub salt: i64,
    pub init_prefix: Vec<u8>,
    pub time_offset: f64,
    pub recv_buf: usize,
    pub read_timeout: Duration,
}

enum Event<'a> {
    File { req: i64, data: &'a [u8] },
    Bool { req: i64, ok: bool },
    RpcError { req: i64, code: i32, message: String },
    Cdn,
    BadSalt { bad_msg_id: i64 },
    BadMsg { bad_msg_id: i64, code: i32 },
    Other,
}

struct Conn {
    s: TcpStream,
    enc: CtrSt,
    dec: CtrSt,
    auth_key: Vec<u8>,
    auth_key_id: Vec<u8>,
    session_id: [u8; 8],
    salt: i64,
    seq: u32,
    last_msg_id: i64,
    time_offset: f64,
    acks: Vec<i64>,
    last_ack: Instant,
    /// true once a real result came back, i.e. the server has seen initConnection
    inited: bool,
    init_prefix: Vec<u8>,
    rbuf: Vec<u8>,
}

fn rand_fill(b: &mut [u8]) -> Res<()> {
    getrandom::getrandom(b).map_err(|e| EngineError::Protocol(format!("rng: {e}")))
}

impl Conn {
    fn connect(cfg: &ConnCfg) -> Res<Conn> {
        let addr = (cfg.host.as_str(), cfg.port)
            .to_socket_addrs()
            .map_err(ioerr)?
            .next()
            .ok_or_else(|| EngineError::Io("address did not resolve".into()))?;
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(ioerr)?;
        let _ = s.set_nodelay(true);
        if cfg.recv_buf > 0 {
            let _ = socket2::SockRef::from(&s).set_recv_buffer_size(cfg.recv_buf);
        }
        let _ = s.set_read_timeout(Some(cfg.read_timeout));
        let _ = s.set_write_timeout(Some(Duration::from_secs(30)));

        // obfuscated abridged init, identical to pyrogram's TCPAbridgedO
        let mut nonce = [0u8; 64];
        loop {
            rand_fill(&mut nonce)?;
            let head = &nonce[..4];
            let reserved = head == b"HEAD" || head == b"POST" || head == b"GET " || head == b"OPTI" || head == [0xee; 4];
            if nonce[0] != 0xef && !reserved && nonce[4..8] != [0u8; 4] {
                nonce[56..60].copy_from_slice(&[0xef; 4]);
                break;
            }
        }
        let rev: Vec<u8> = nonce[8..56].iter().rev().copied().collect();
        let mut enc = CtrSt { key: nonce[8..40].try_into().unwrap(), iv: nonce[40..56].try_into().unwrap(), st: 0 };
        let dec = CtrSt { key: rev[0..32].try_into().unwrap(), iv: rev[32..48].try_into().unwrap(), st: 0 };
        let mut enc_nonce = nonce;
        enc.apply(&mut enc_nonce); // advances the send stream past the 64 init bytes
        let mut init = nonce;
        init[56..64].copy_from_slice(&enc_nonce[56..64]);
        let mut s = s;
        s.write_all(&init).map_err(ioerr)?;

        let mut session_id = [0u8; 8];
        rand_fill(&mut session_id)?;
        Ok(Conn {
            s,
            enc,
            dec,
            auth_key: cfg.auth_key.clone(),
            auth_key_id: cfg.auth_key_id.clone(),
            session_id,
            salt: cfg.salt,
            seq: 0,
            last_msg_id: 0,
            time_offset: cfg.time_offset,
            acks: Vec::new(),
            last_ack: Instant::now(),
            inited: false,
            init_prefix: cfg.init_prefix.clone(),
            rbuf: Vec::new(),
        })
    }

    /// Server-corrected unix time as a raw msg_id base (seconds << 32 | fraction), integer exact:
    /// an f64 cannot hold 2^63-sized ids precisely enough to keep two sends apart.
    fn time_id(&self) -> i64 {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let nanos = d.as_nanos() as i128 + (self.time_offset * 1e9) as i128;
        let secs = nanos.div_euclid(1_000_000_000);
        let frac = (nanos.rem_euclid(1_000_000_000) << 32) / 1_000_000_000;
        ((secs << 32) | frac) as i64
    }

    fn new_msg_id(&mut self) -> i64 {
        let mut id = self.time_id() & !3;
        if id <= self.last_msg_id {
            id = self.last_msg_id + 4; // strictly increasing, never a repeat
        }
        self.last_msg_id = id;
        id
    }

    fn sync_time(&mut self, server_msg_id: i64) {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        self.time_offset = (server_msg_id >> 32) as f64 - wall;
        // Forget the "last id" guard only if our earlier ids ran AHEAD of the corrected clock
        // (they would otherwise keep us in the future). Resetting it unconditionally let two
        // messages share an id when several bad_msg_notifications arrived back to back.
        if self.last_msg_id > self.time_id() + (1i64 << 32) {
            self.last_msg_id = 0;
        }
    }

    /// Send one TL body; returns its msg_id. Wraps it in invokeWithLayer+initConnection
    /// until the server has answered once.
    fn send_request(&mut self, body: &[u8]) -> Res<i64> {
        if self.inited || self.init_prefix.is_empty() {
            self.send_body(body, true)
        } else {
            let mut wrapped = Vec::with_capacity(self.init_prefix.len() + body.len());
            wrapped.extend_from_slice(&self.init_prefix);
            wrapped.extend_from_slice(body);
            self.send_body(&wrapped, true)
        }
    }

    fn send_body(&mut self, body: &[u8], content: bool) -> Res<i64> {
        let msg_id = self.new_msg_id();
        let seq_no = if content {
            let v = self.seq * 2 + 1;
            self.seq += 1;
            v
        } else {
            self.seq * 2
        } as i32;
        let plen = packed_len(body.len());
        let words = plen / 4;
        let hdr = if words <= 126 { 1 } else { 4 };
        let mut buf = vec![0u8; hdr + plen];
        if hdr == 1 {
            buf[0] = words as u8;
        } else {
            buf[0] = 0x7f;
            buf[1..4].copy_from_slice(&(words as u32).to_le_bytes()[..3]);
        }
        if !pack_fill(&mut buf[hdr..], msg_id, seq_no, body, self.salt, &self.session_id, &self.auth_key, &self.auth_key_id) {
            return Err(EngineError::Protocol("rng failure".into()));
        }
        self.enc.apply(&mut buf);
        self.s.write_all(&buf).map_err(ioerr)?;
        Ok(msg_id)
    }

    fn read_exact(&mut self, n: usize) -> Res<()> {
        self.rbuf.resize(n, 0);
        self.s.read_exact(&mut self.rbuf[..n]).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => EngineError::Io("connection closed by peer".into()),
            _ => ioerr(e),
        })
    }

    /// Read one transport packet into `self.rbuf`.
    fn recv_packet(&mut self) -> Res<()> {
        self.read_exact(1)?;
        let mut first = [self.rbuf[0]];
        self.dec.apply(&mut first);
        let mut words = first[0] as usize;
        if first[0] == 0x7f {
            self.read_exact(3)?;
            let mut l = [self.rbuf[0], self.rbuf[1], self.rbuf[2]];
            self.dec.apply(&mut l);
            words = l[0] as usize | (l[1] as usize) << 8 | (l[2] as usize) << 16;
        }
        let len = words * 4;
        if len == 0 || len > (1 << 25) {
            return Err(EngineError::Protocol(format!("bad packet length {len}")));
        }
        self.read_exact(len)?;
        let mut buf = std::mem::take(&mut self.rbuf);
        self.dec.apply(&mut buf[..len]);
        self.rbuf = buf;
        if len == 4 {
            let code = i32::from_le_bytes(self.rbuf[..4].try_into().unwrap());
            return Err(EngineError::Io(format!("transport error {code}")));
        }
        Ok(())
    }

    fn recv_events<F>(&mut self, f: &mut F) -> Res<()>
    where
        F: FnMut(Event<'_>) -> Res<()>,
    {
        self.recv_packet()?;
        let packet = std::mem::take(&mut self.rbuf);
        let r = unpack_core(&packet, &self.session_id, &self.auth_key, &self.auth_key_id, true);
        self.rbuf = packet;
        let buf = r.map_err(|e| EngineError::Protocol(e.to_string()))?;
        let p = &buf[32..];
        let (msg_id, seq, length) = parse_plain(p).map_err(|e| EngineError::Protocol(e.to_string()))?;
        let body = &p[32..32 + length as usize];
        self.dispatch(msg_id, seq, body, f)
    }

    fn dispatch<F>(&mut self, msg_id: i64, seq: i32, body: &[u8], f: &mut F) -> Res<()>
    where
        F: FnMut(Event<'_>) -> Res<()>,
    {
        if seq & 1 == 1 {
            self.acks.push(msg_id);
        }
        let bad = || EngineError::Protocol("truncated message".into());
        match rd_u32(body, 0).ok_or_else(bad)? {
            CONTAINER => {
                let n = rd_i32(body, 4).ok_or_else(bad)?;
                let mut off = 8usize;
                for _ in 0..n.clamp(0, 1020) {
                    let mid = rd_i64(body, off).ok_or_else(bad)?;
                    let sq = rd_i32(body, off + 8).ok_or_else(bad)?;
                    let bl = rd_i32(body, off + 12).ok_or_else(bad)?;
                    if bl < 0 {
                        return Err(bad());
                    }
                    let inner = body.get(off + 16..off + 16 + bl as usize).ok_or_else(bad)?;
                    self.dispatch(mid, sq, inner, f)?;
                    off += 16 + bl as usize;
                }
                Ok(())
            }
            GZIP_PACKED => {
                let (s, l, _) = tl_bytes_at(body, 4).ok_or_else(bad)?;
                let inner = gunzip(&body[s..s + l])?;
                self.dispatch(msg_id, 0, &inner, f)
            }
            RPC_RESULT => {
                let req = rd_i64(body, 4).ok_or_else(bad)?;
                self.handle_result(req, body.get(12..).ok_or_else(bad)?, f)
            }
            NEW_SESSION => {
                self.salt = rd_i64(body, 20).ok_or_else(bad)?;
                Ok(())
            }
            BAD_SERVER_SALT => {
                let bad_msg_id = rd_i64(body, 4).ok_or_else(bad)?;
                self.salt = rd_i64(body, 20).ok_or_else(bad)?;
                f(Event::BadSalt { bad_msg_id })
            }
            BAD_MSG_NOTIFICATION => {
                let bad_msg_id = rd_i64(body, 4).ok_or_else(bad)?;
                let code = rd_i32(body, 16).ok_or_else(bad)?;
                if code == 16 || code == 17 {
                    self.sync_time(msg_id);
                }
                f(Event::BadMsg { bad_msg_id, code })
            }
            MSGS_ACK => Ok(()),
            _ => f(Event::Other),
        }
    }

    fn handle_result<F>(&mut self, req: i64, res: &[u8], f: &mut F) -> Res<()>
    where
        F: FnMut(Event<'_>) -> Res<()>,
    {
        let bad = || EngineError::Protocol("truncated result".into());
        match rd_u32(res, 0).ok_or_else(bad)? {
            RPC_ERROR => {
                let code = rd_i32(res, 4).ok_or_else(bad)?;
                let (s, l, _) = tl_bytes_at(res, 8).ok_or_else(bad)?;
                let message = String::from_utf8_lossy(&res[s..s + l]).into_owned();
                f(Event::RpcError { req, code, message })
            }
            UPLOAD_FILE => {
                // ctor, storage.FileType ctor, mtime:int, bytes
                let (s, l, _) = tl_bytes_at(res, 12).ok_or_else(bad)?;
                self.inited = true;
                f(Event::File { req, data: &res[s..s + l] })
            }
            CDN_REDIRECT => f(Event::Cdn),
            BOOL_TRUE => {
                self.inited = true;
                f(Event::Bool { req, ok: true })
            }
            BOOL_FALSE => f(Event::Bool { req, ok: false }),
            GZIP_PACKED => {
                let (s, l, _) = tl_bytes_at(res, 4).ok_or_else(bad)?;
                let inner = gunzip(&res[s..s + l])?;
                self.handle_result(req, &inner, f)
            }
            _ => f(Event::Other),
        }
    }

    fn flush_acks(&mut self, force: bool) -> Res<()> {
        if self.acks.is_empty() {
            return Ok(());
        }
        if !force && self.acks.len() < 8 && self.last_ack.elapsed() < Duration::from_secs(2) {
            return Ok(());
        }
        let ids = std::mem::take(&mut self.acks);
        let mut body = Vec::with_capacity(16 + ids.len() * 8);
        body.extend_from_slice(&MSGS_ACK.to_le_bytes());
        body.extend_from_slice(&VECTOR.to_le_bytes());
        body.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for id in ids {
            body.extend_from_slice(&id.to_le_bytes());
        }
        self.last_ack = Instant::now();
        self.send_body(&body, false)?;
        Ok(())
    }
}

// ------------------------------------------------------------------ shared transfer state

struct Shared {
    cancel: AtomicBool,
    err: Mutex<Option<EngineError>>,
    done_bytes: AtomicU64,
    active: AtomicUsize,
    next: AtomicUsize,
    total: usize,
    retry: Mutex<VecDeque<usize>>,
    pacer: Option<Arc<Pacer>>,
    flood_slept: Mutex<f64>,
    server_errs: AtomicUsize,
    completed: AtomicUsize,
    remaining: usize,
    last_progress: Mutex<Instant>,
    stall_limit: Duration,
    flood_total_cap: f64,
    flood_each_cap: f64,
    file: Option<File>,
    /// set for a job that hands its chunks to the caller in memory instead of writing a file
    mem: Option<MemSink>,
    // geometry
    size: u64,
    unit: u64,
    start: u64,
}

impl Shared {
    fn fail(&self, e: EngineError) {
        let mut g = self.err.lock().unwrap();
        // keep the first real error; Cancelled is only ever a symptom of somebody else's failure
        if g.is_none() && !matches!(e, EngineError::Cancelled) {
            *g = Some(e);
        }
        self.cancel.store(true, Ordering::SeqCst);
    }

    fn take(&self) -> Option<usize> {
        if let Some(i) = self.retry.lock().unwrap().pop_front() {
            return Some(i);
        }
        if let Some(m) = &self.mem {
            // the caller is `window` chunks behind: hold back instead of buffering the whole file. This never
            // blocks (a connection with requests in flight must keep reading), and it is not a stall.
            let nxt = self.next.load(Ordering::SeqCst);
            if nxt < self.total && nxt >= m.consumed.load(Ordering::SeqCst) + m.window_chunks {
                *self.last_progress.lock().unwrap() = Instant::now();
                return None;
            }
        }
        let i = self.next.fetch_add(1, Ordering::SeqCst);
        (i < self.total).then_some(i)
    }

    fn requeue(&self, i: usize) {
        self.retry.lock().unwrap().push_back(i);
    }

    fn sleep_cancellable(&self, secs: f64) -> bool {
        let end = Instant::now() + Duration::from_secs_f64(secs);
        while Instant::now() < end {
            if self.cancel.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }
}

/// With replies in flight, wait at most this long (seconds) for a send permit before going to read them.
const READ_FIRST_WITHIN: f64 = 0.03;

fn parse_flood(message: &str) -> Option<f64> {
    for p in ["FLOOD_WAIT_", "FLOOD_PREMIUM_WAIT_", "SLOWMODE_WAIT_"] {
        if let Some(r) = message.strip_prefix(p) {
            return r.parse::<f64>().ok();
        }
    }
    None
}

/// (chunk index, seconds to wait before re-sending it)
struct Act(usize, f64);

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Download,
    Upload,
}

#[derive(Clone)]
struct TransferCfg {
    conn: ConnCfg,
    mode: Mode,
    inflight: usize,
    max_reconnects: u32,
    // download
    req_prefix: Vec<u8>,
    // upload
    file_id: i64,
    is_big: bool,
    total_parts: i32,
}

fn build_request(sh: &Shared, cfg: &TransferCfg, idx: usize) -> Res<Vec<u8>> {
    let off = sh.start + idx as u64 * sh.unit;
    match cfg.mode {
        Mode::Download => {
            let mut b = Vec::with_capacity(cfg.req_prefix.len() + 12);
            b.extend_from_slice(&cfg.req_prefix);
            b.extend_from_slice(&(off as i64).to_le_bytes());
            b.extend_from_slice(&(sh.unit as i32).to_le_bytes());
            Ok(b)
        }
        Mode::Upload => {
            let len = (sh.size - off).min(sh.unit) as usize;
            let mut data = vec![0u8; len];
            let f = sh.file.as_ref().ok_or_else(|| EngineError::Protocol("no file to read from".into()))?;
            read_exact_at(f, &mut data, off).map_err(ioerr)?;
            let mut b = Vec::with_capacity(len + 40);
            b.extend_from_slice(&(if cfg.is_big { SAVE_BIG_FILE_PART } else { SAVE_FILE_PART }).to_le_bytes());
            b.extend_from_slice(&cfg.file_id.to_le_bytes());
            // part numbers are absolute: `start` is a byte offset only for the unit math
            let part = (off / sh.unit) as i32;
            b.extend_from_slice(&part.to_le_bytes());
            if cfg.is_big {
                b.extend_from_slice(&cfg.total_parts.to_le_bytes());
            }
            tl_bytes_put(&mut b, &data);
            Ok(b)
        }
    }
}

fn send_chunk(sh: &Shared, cfg: &TransferCfg, c: &mut Conn, idx: usize) -> Res<i64> {
    let body = build_request(sh, cfg, idx)?;
    let r = c.send_request(&body);
    dbg_log!("send chunk {idx} -> {:?}", r.as_ref().map_err(|e| format!("{e:?}")));
    r
}

/// One connected session's work loop. Returns Ok when there is nothing left to do.
fn run_session(sh: &Shared, cfg: &TransferCfg, c: &mut Conn, inflight: &mut HashMap<i64, usize>) -> Res<()> {
    let mut delayed: Vec<(Instant, usize)> = Vec::new();
    let result = session_loop(sh, cfg, c, inflight, &mut delayed);
    // a connection that stops early hands its waiting chunks back, like the ones still in flight
    for (_, idx) in delayed {
        sh.requeue(idx);
    }
    result
}

fn session_loop(
    sh: &Shared,
    cfg: &TransferCfg,
    c: &mut Conn,
    inflight: &mut HashMap<i64, usize>,
    delayed: &mut Vec<(Instant, usize)>,
) -> Res<()> {
    // when each request in flight was sent: a FLOOD_WAIT answer to a request sent before the pause that an earlier
    // answer already started is the same flood, and must not be counted (or cut the rate) again
    let mut sent_at: HashMap<i64, Instant> = HashMap::new();
    loop {
        if sh.cancel.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }
        // Re-send refused chunks whose wait is over. Each chunk has its own deadline, so a whole pipeline
        // refused at once waits once, side by side, and replies are still read in the meantime.
        let now = Instant::now();
        while let Some(pos) = delayed.iter().position(|d| d.0 <= now) {
            let idx = delayed[pos].1;
            if let Some(p) = &sh.pacer {
                if inflight.is_empty() {
                    if !p.acquire(&sh.cancel) {
                        return Err(EngineError::Cancelled);
                    }
                } else {
                    // replies are waiting on this socket: never sleep through a flood pause with them unread
                    match p.acquire_within(&sh.cancel, READ_FIRST_WITHIN) {
                        Wait::Granted => {}
                        Wait::Later => break,
                        Wait::Cancelled => return Err(EngineError::Cancelled),
                    }
                }
            }
            let mid = send_chunk(sh, cfg, c, idx)?;
            delayed.swap_remove(pos);
            sent_at.insert(mid, Instant::now());
            if let Some(old) = inflight.insert(mid, idx) {
                sh.requeue(old);
            }
        }
        // fill the pipeline
        while inflight.len() + delayed.len() < cfg.inflight {
            let Some(idx) = sh.take() else { break };
            if let Some(p) = &sh.pacer {
                if inflight.is_empty() {
                    if !p.acquire(&sh.cancel) {
                        sh.requeue(idx);
                        return Err(EngineError::Cancelled);
                    }
                } else {
                    match p.acquire_within(&sh.cancel, READ_FIRST_WITHIN) {
                        Wait::Granted => {}
                        Wait::Later => {
                            sh.requeue(idx);
                            break;
                        }
                        Wait::Cancelled => {
                            sh.requeue(idx);
                            return Err(EngineError::Cancelled);
                        }
                    }
                }
            }
            match send_chunk(sh, cfg, c, idx) {
                Ok(mid) => {
                    sent_at.insert(mid, Instant::now());
                    if let Some(old) = inflight.insert(mid, idx) {
                        sh.requeue(old); // msg_id collision: never lose the earlier chunk
                    }
                }
                Err(e) => {
                    sh.requeue(idx);
                    return Err(e);
                }
            }
        }
        if inflight.is_empty() && !delayed.is_empty() {
            std::thread::sleep(Duration::from_millis(15));
            continue;
        }
        if inflight.is_empty() {
            // a memory job shares its connections with other jobs: once every chunk is taken and none is waiting for a
            // retry, this connection has nothing left to do and goes back to the pool (a connection that fails
            // hands its chunks to itself, after it reconnected, so nobody else has to wait for it)
            if sh.mem.is_some() && sh.next.load(Ordering::SeqCst) >= sh.total && sh.retry.lock().unwrap().is_empty() {
                return Ok(());
            }
            // nothing queued and nothing in flight here: only finish when EVERY chunk is done,
            // another connection may still fail and hand its chunks back to the queue
            if sh.completed.load(Ordering::SeqCst) >= sh.remaining {
                return Ok(());
            }
            if sh.last_progress.lock().unwrap().elapsed() > sh.stall_limit {
                return Err(EngineError::Protocol(format!(
                    "transfer stalled: {} of {} chunks done, none in flight",
                    sh.completed.load(Ordering::SeqCst), sh.remaining
                )));
            }
            std::thread::sleep(Duration::from_millis(15));
            continue;
        }

        let mut acts: Vec<Act> = Vec::new();
        let mut fatal: Option<EngineError> = None;
        let mut reconnect = false;
        let recv = c.recv_events(&mut |ev| {
            match ev {
                Event::File { req, data } if cfg.mode == Mode::Download => {
                    dbg_log!("file for req {req} known={}", inflight.contains_key(&req));
                    sent_at.remove(&req);
                    if let Some(idx) = inflight.remove(&req) {
                        let off = sh.start + idx as u64 * sh.unit;
                        let expect = (sh.size - off).min(sh.unit) as usize;
                        if data.len() < expect {
                            fatal = Some(EngineError::Protocol(format!("short chunk: got {} of {} bytes at offset {}", data.len(), expect, off)));
                            return Ok(());
                        }
                        match (&sh.mem, &sh.file) {
                            (Some(m), _) => m.put(idx, data[..expect].to_vec()),
                            (None, Some(f)) => write_all_at(f, &data[..expect], off).map_err(ioerr)?,
                            (None, None) => {
                                fatal = Some(EngineError::Protocol("no place to put the data".into()));
                                return Ok(());
                            }
                        }
                        sh.done_bytes.fetch_add(expect as u64, Ordering::Relaxed);
                        { sh.completed.fetch_add(1, Ordering::SeqCst); *sh.last_progress.lock().unwrap() = Instant::now(); }
                        if let Some(p) = &sh.pacer {
                            p.on_success();
                        }
                    }
                }
                Event::Bool { req, ok } if cfg.mode == Mode::Upload => {
                    if let Some(idx) = inflight.remove(&req) {
                        if !ok {
                            fatal = Some(EngineError::Protocol(format!("server refused part {idx}")));
                            return Ok(());
                        }
                        let off = sh.start + idx as u64 * sh.unit;
                        sh.done_bytes.fetch_add((sh.size - off).min(sh.unit), Ordering::Relaxed);
                        { sh.completed.fetch_add(1, Ordering::SeqCst); *sh.last_progress.lock().unwrap() = Instant::now(); }
                        if let Some(p) = &sh.pacer {
                            p.on_success();
                        }
                    }
                }
                Event::RpcError { req, code, message } => {
                    let sent = sent_at.remove(&req);
                    if let Some(idx) = inflight.remove(&req) {
                        if let Some(secs) = parse_flood(&message) {
                            let mut slept = sh.flood_slept.lock().unwrap();
                            eprintln!("[cbcrypto] FLOOD_WAIT {secs}s on chunk {idx}");
                            // a refused pipeline answers once per request but waits once, side by side
                            let fresh = match &sh.pacer {
                                Some(p) => p.on_flood_wait_for(secs, sent),
                                None => true,
                            };
                            let add = if fresh { secs } else { 0.0 };
                            if secs > sh.flood_each_cap || *slept + add > sh.flood_total_cap {
                                fatal = Some(EngineError::Rpc { code, message });
                            } else {
                                *slept += add;
                                acts.push(Act(idx, secs));
                            }
                        } else if (500..600).contains(&code) && sh.server_errs.fetch_add(1, Ordering::Relaxed) < 20 {
                            acts.push(Act(idx, 1.0)); // INTERNAL & friends: transient, retry
                        } else {
                            fatal = Some(EngineError::Rpc { code, message });
                        }
                    }
                }
                Event::Cdn => fatal = Some(EngineError::Cdn),
                Event::BadSalt { bad_msg_id } => {
                    dbg_log!("bad_salt for {bad_msg_id} inflight={}", inflight.contains_key(&bad_msg_id));
                    if let Some(idx) = inflight.remove(&bad_msg_id) {
                        acts.push(Act(idx, 0.0));
                    }
                }
                Event::BadMsg { bad_msg_id, code } => { dbg_log!("bad_msg {code} for {bad_msg_id} inflight={}", inflight.contains_key(&bad_msg_id)); match code {
                    16 | 17 => {
                        if let Some(idx) = inflight.remove(&bad_msg_id) {
                            acts.push(Act(idx, 0.0));
                        }
                    }
                    32 | 33 => reconnect = true, // seq_no out of step: a fresh session fixes it
                    _ => fatal = Some(EngineError::Protocol(format!("bad_msg_notification {code}"))),
                } },
                _ => {}
            }
            Ok(())
        });
        if let Err(e) = recv {
            for Act(idx, _) in acts.drain(..) {
                sh.requeue(idx);
            }
            return Err(e);
        }

        if let Some(e) = fatal {
            return Err(e);
        }
        if reconnect {
            return Err(EngineError::Io("server asked for a fresh session".into()));
        }
        let now = Instant::now();
        let mut resend = Vec::new();
        for Act(idx, secs) in acts {
            if secs > 0.0 {
                delayed.push((now + Duration::from_secs_f64(secs + crate::pacer::FLOOD_MARGIN), idx));
            } else {
                resend.push(idx);
            }
        }
        // no wait asked for (bad salt / clock): due at once
        delayed.extend(resend.into_iter().map(|idx| (now, idx)));
        c.flush_acks(false)?;
    }
}

/// A connection that broke counts as a failure only if the job made no progress since the last one: a socket the
/// server closed after a flood pause is routine and must not use up the job's reconnect budget (it used to fail
/// the whole range after a handful of them, at 8/8 chunks done).
fn note_reconnect(sh: &Shared, failures: &mut u32, last_done: &mut usize) {
    let done = sh.completed.load(Ordering::SeqCst);
    if done > *last_done {
        *failures = 0;
        *last_done = done;
    }
    *failures += 1;
}

/// The first reconnect after progress is immediate (the old 0.5 s x n sleep cost more than the lost socket);
/// repeated failures without progress back off.
fn reconnect_pause(failures: u32) -> f64 {
    if failures <= 1 {
        0.0
    } else {
        (0.25 * (failures - 1) as f64).min(2.0)
    }
}

fn worker(sh: Arc<Shared>, cfg: TransferCfg) {
    let mut conn: Option<Conn> = None;
    let mut inflight: HashMap<i64, usize> = HashMap::new();
    let mut failures = 0u32;
    let mut last_done = sh.completed.load(Ordering::SeqCst);
    loop {
        if sh.cancel.load(Ordering::Relaxed) {
            break;
        }
        if conn.is_none() {
            match Conn::connect(&cfg.conn) {
                Ok(c) => conn = Some(c),
                Err(e) => {
                    failures += 1;
                    if failures > cfg.max_reconnects {
                        sh.fail(e);
                        break;
                    }
                    if !sh.sleep_cancellable(0.5 * failures as f64) {
                        break;
                    }
                    continue;
                }
            }
        }
        let c = conn.as_mut().unwrap();
        match run_session(&sh, &cfg, c, &mut inflight) {
            Ok(()) => {
                let _ = c.flush_acks(true);
                break;
            }
            Err(EngineError::Cancelled) => {
                break;
            }
            Err(e @ (EngineError::Io(_) | EngineError::Timeout(_))) => {
                if std::env::var_os("CBCRYPTO_DEBUG").is_some() {
                    eprintln!("[cbcrypto] reconnecting after: {e:?}");
                }
                for (_, idx) in inflight.drain() {
                    sh.requeue(idx);
                }
                conn = None;
                note_reconnect(&sh, &mut failures, &mut last_done);
                if failures > cfg.max_reconnects {
                    sh.fail(e);
                    break;
                }
                if !sh.sleep_cancellable(reconnect_pause(failures)) {
                    break;
                }
            }
            Err(e) => {
                sh.fail(e);
                break;
            }
        }
    }
    dbg_log!("worker exit (completed {}/{})", sh.completed.load(Ordering::SeqCst), sh.remaining);
    sh.active.fetch_sub(1, Ordering::SeqCst);
}

// ------------------------------------------------------------------ in-memory jobs (the HTTP bridge)

/// Where a job's chunks wait for the caller: filled by the workers in any order, drained in order.
struct MemSink {
    slots: Mutex<BTreeMap<usize, Vec<u8>>>,
    cv: Condvar,
    /// chunks already handed to the caller (they are numbered from 0 within the job)
    consumed: AtomicUsize,
    /// how far ahead of the caller the workers may fetch
    window_chunks: usize,
}

impl MemSink {
    fn put(&self, idx: usize, data: Vec<u8>) {
        self.slots.lock().unwrap().insert(idx, data);
        self.cv.notify_all();
    }
}

/// Everything a job needs to talk to Telegram; one per registered file, cloned for each job.
#[derive(Clone)]
pub struct NativeParams {
    pub conn: ConnCfg,
    pub req_prefix: Vec<u8>,
    pub inflight: usize,
    pub max_reconnects: u32,
    pub connections: usize,
    pub paced: bool,
    pub rate: f64,
    pub burst: f64,
    pub ceiling: f64,
    pub step: f64,
    pub growth: f64,
    pub slow_start_cap: f64,
    pub floor: f64,
    pub burst_credit: f64,
    pub sustain: f64,
    pub flood_each_cap: f64,
    pub flood_total_cap: f64,
    /// connections the whole link may hold open at once: the connections of one job times the jobs that run together
    pub pool: usize,
}

/// One pacer per account and DC, shared by every job. Telegram judges the request rate of the account, not of one
/// HTTP request: a fresh pacer per range request would slow-start from scratch every time and forget every flood.
fn shared_pacer(p: &NativeParams) -> Option<Arc<Pacer>> {
    static POOL: OnceLock<Mutex<HashMap<(String, u16, Vec<u8>), Arc<Pacer>>>> = OnceLock::new();
    if !p.paced {
        return None;
    }
    let key = (p.conn.host.clone(), p.conn.port, p.conn.auth_key_id.clone());
    let mut pool = POOL.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
    let pacer = pool
        .entry(key)
        .or_insert_with(|| {
            Arc::new(Pacer::new(&PacerCfg {
                rate: p.rate,
                burst: p.burst,
                ceiling: p.ceiling,
                step: p.step,
                growth: p.growth,
                slow_start_cap: p.slow_start_cap,
                hard_floor: p.floor,
                burst_credit: p.burst_credit,
                sustain: p.sustain,
            }))
        })
        .clone();
    pacer.lift_to_dip_level();
    Some(pacer)
}

/// Warm Telegram connections shared by the jobs of one account and DC. Telegram answers a crowd of sockets with
/// resets, and every new socket costs a handshake: a download client that runs 30 HTTP threads must end up on a
/// handful of connections, not 30.
struct ConnPool {
    st: Mutex<PoolSt>,
    cv: Condvar,
}
struct PoolSt {
    idle: Vec<(Conn, Instant)>,
    /// connections that exist: idle ones plus the ones leased to a worker
    open: usize,
    cap: usize,
    /// how many connections are allowed right now: `cap`, less while the server keeps resetting them
    soft: usize,
    /// resets in the last few seconds
    resets: Vec<Instant>,
    last_reset: Instant,
}

/// This many resets within `RESET_WINDOW` take one connection away from the pool (never below `MIN_CONNS`).
const RESET_LIMIT: usize = 4;
const RESET_WINDOW: Duration = Duration::from_secs(10);
const MIN_CONNS: usize = 2;
/// One connection comes back after this long without a reset.
const RESTORE_AFTER: Duration = Duration::from_secs(30);

impl PoolSt {
    fn new() -> Self {
        PoolSt { idle: Vec::new(), open: 0, cap: 1, soft: usize::MAX, resets: Vec::new(), last_reset: Instant::now() }
    }
    /// Connections this pool may have open now.
    fn limit(&mut self, now: Instant) -> usize {
        if self.soft < self.cap && now.duration_since(self.last_reset) >= RESTORE_AFTER {
            self.soft += 1;
            self.last_reset = now;
        }
        self.soft.min(self.cap).max(1)
    }
    /// The server closed a connection under us. Resets in a burst mean there are more sockets than it tolerates
    /// (the speed logs show a reset every ~4 requests with many open and none with few), so open fewer.
    fn note_reset(&mut self, now: Instant) {
        self.resets.retain(|t| now.duration_since(*t) < RESET_WINDOW);
        self.resets.push(now);
        if self.resets.len() >= RESET_LIMIT {
            let cur = self.soft.min(self.cap);
            self.soft = cur.saturating_sub(1).max(MIN_CONNS.min(self.cap));
            self.resets.clear();
            self.last_reset = now;
        }
    }
}
/// an idle connection older than this may have been closed by the server: do not trust it
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);

type PoolKey = (String, u16, Vec<u8>);
fn pool_key(c: &ConnCfg) -> PoolKey {
    (c.host.clone(), c.port, c.auth_key_id.clone())
}

fn conn_pool(p: &NativeParams) -> Arc<ConnPool> {
    static POOLS: OnceLock<Mutex<HashMap<PoolKey, Arc<ConnPool>>>> = OnceLock::new();
    let mut m = POOLS.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
    let pool = m
        .entry(pool_key(&p.conn))
        .or_insert_with(|| Arc::new(ConnPool { st: Mutex::new(PoolSt::new()), cv: Condvar::new() }))
        .clone();
    {
        let mut st = pool.st.lock().unwrap();
        st.cap = st.cap.max(p.pool.max(p.connections).max(1));
    }
    pool
}

/// A connection on loan from the pool. Dropping it closes the connection; `give_back` keeps it warm.
struct Lease {
    pool: Arc<ConnPool>,
    conn: Option<Conn>,
}
impl Lease {
    fn conn(&mut self) -> &mut Conn {
        self.conn.as_mut().expect("lease holds a connection")
    }
    fn give_back(mut self) {
        if let Some(c) = self.conn.take() {
            self.pool.st.lock().unwrap().idle.push((c, Instant::now()));
            self.pool.cv.notify_one();
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.conn.is_some() {
            self.conn = None; // closes the socket
            self.pool.st.lock().unwrap().open -= 1;
            self.pool.cv.notify_one();
        }
    }
}

impl ConnPool {
    /// A warm connection if there is one, a new one while below the cap, otherwise wait for one to come back.
    fn checkout(self: &Arc<Self>, cfg: &ConnCfg, cancel: &AtomicBool) -> Res<Lease> {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(EngineError::Cancelled);
            }
            let mut st = self.st.lock().unwrap();
            let now = Instant::now();
            let before = st.idle.len();
            st.idle.retain(|(_, since)| now.duration_since(*since) < POOL_IDLE_TTL);
            st.open -= before - st.idle.len();
            if let Some((c, _)) = st.idle.pop() {
                return Ok(Lease { pool: self.clone(), conn: Some(c) });
            }
            let limit = st.limit(now);
            if st.open < limit {
                st.open += 1;
                drop(st);
                return match Conn::connect(cfg) {
                    Ok(c) => Ok(Lease { pool: self.clone(), conn: Some(c) }),
                    Err(e) => {
                        self.st.lock().unwrap().open -= 1;
                        self.cv.notify_one();
                        Err(e)
                    }
                };
            }
            let _ = self.cv.wait_timeout(st, Duration::from_millis(20)).unwrap();
        }
    }
}

/// `worker`, but its connections come from (and go back to) the shared pool.
fn native_worker(sh: Arc<Shared>, cfg: TransferCfg, pool: Arc<ConnPool>) {
    let mut inflight: HashMap<i64, usize> = HashMap::new();
    let mut failures = 0u32;
    let mut last_done = sh.completed.load(Ordering::SeqCst);
    loop {
        if sh.cancel.load(Ordering::Relaxed) {
            break;
        }
        if inflight.is_empty() && sh.next.load(Ordering::SeqCst) >= sh.total && sh.retry.lock().unwrap().is_empty() {
            break; // every chunk is taken: do not borrow a connection for nothing
        }
        let mut lease = match pool.checkout(&cfg.conn, &sh.cancel) {
            Ok(l) => l,
            Err(EngineError::Cancelled) => break,
            Err(e) => {
                failures += 1;
                if failures > cfg.max_reconnects {
                    sh.fail(e);
                    break;
                }
                if !sh.sleep_cancellable(0.5 * failures as f64) {
                    break;
                }
                continue;
            }
        };
        match run_session(&sh, &cfg, lease.conn(), &mut inflight) {
            Ok(()) => {
                let _ = lease.conn().flush_acks(true);
                lease.give_back();
                break;
            }
            // dropping the lease closes the socket: answers to what is still in flight would confuse its next user
            Err(EngineError::Cancelled) => break,
            Err(e @ (EngineError::Io(_) | EngineError::Timeout(_))) => {
                dbg_log!("native worker reconnecting after: {e:?}");
                for (_, idx) in inflight.drain() {
                    sh.requeue(idx);
                }
                drop(lease);
                pool.st.lock().unwrap().note_reset(Instant::now());
                note_reconnect(&sh, &mut failures, &mut last_done);
                if failures > cfg.max_reconnects {
                    sh.fail(e);
                    break;
                }
                if !sh.sleep_cancellable(reconnect_pause(failures)) {
                    break;
                }
            }
            Err(e) => {
                sh.fail(e);
                break;
            }
        }
    }
    dbg_log!("native worker exit (completed {}/{}, err {:?})", sh.completed.load(Ordering::SeqCst), sh.remaining, sh.err.lock().unwrap().is_some());
    sh.active.fetch_sub(1, Ordering::SeqCst);
}

/// A running download of the chunks `[first, end]` of one file whose plain bytes are handed over in order.
pub struct NativeJob {
    sh: Arc<Shared>,
    handles: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl NativeJob {
    /// Up to `max` chunks that are next in line, waiting at most `wait` for the first one. Empty = none yet.
    pub fn take_ready(&self, max: usize, wait: Duration) -> Vec<Vec<u8>> {
        let Some(m) = &self.sh.mem else { return Vec::new() };
        let deadline = Instant::now() + wait;
        let mut slots = m.slots.lock().unwrap();
        loop {
            let next = m.consumed.load(Ordering::SeqCst);
            if slots.contains_key(&next) {
                break;
            }
            let now = Instant::now();
            if now >= deadline || self.sh.cancel.load(Ordering::Relaxed) {
                return Vec::new();
            }
            slots = m.cv.wait_timeout(slots, deadline - now).unwrap().0;
        }
        let mut out = Vec::new();
        let mut next = m.consumed.load(Ordering::SeqCst);
        while out.len() < max {
            match slots.remove(&next) {
                Some(v) => {
                    out.push(v);
                    next += 1;
                }
                None => break,
            }
        }
        m.consumed.store(next, Ordering::SeqCst);
        out
    }

    /// true while any worker is still fetching
    pub fn running(&self) -> bool {
        self.sh.active.load(Ordering::SeqCst) > 0
    }

    pub fn error(&self) -> Option<EngineError> {
        self.sh.err.lock().unwrap().clone()
    }

    /// Ask the workers to stop; does not wait for them.
    pub fn cancel(&self) {
        self.sh.cancel.store(true, Ordering::SeqCst);
        if let Some(m) = &self.sh.mem {
            m.cv.notify_all();
        }
    }

    /// Wait for the workers to end (they are done, or cancelled and out of their socket read).
    pub fn finish(&self) {
        let handles: Vec<_> = self.handles.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for NativeJob {
    fn drop(&mut self) {
        self.sh.cancel.store(true, Ordering::SeqCst); // a job nobody reads any more must not keep fetching
    }
}

/// Start fetching the chunks that cover `[first, end]` (`first` is chunk aligned, `end` inclusive) of a file of
/// `size` bytes, keeping at most `window` bytes ahead of whoever reads them.
pub fn start_native(p: &NativeParams, size: u64, chunk: u64, first: u64, end: u64, window: u64) -> Result<NativeJob, EngineError> {
    if chunk == 0 || first % chunk != 0 || first > end || end >= size {
        return Err(EngineError::Protocol(format!("bad range {first}..={end} of {size} bytes (chunk {chunk})")));
    }
    let total = (end / chunk - first / chunk + 1) as usize;
    dbg_log!("start_native {first}..={end} total={total} conns={}", p.connections);
    let window_chunks = ((window / chunk) as usize).max(2);
    let cfg = TransferCfg {
        conn: p.conn.clone(),
        mode: Mode::Download,
        inflight: p.inflight.max(1),
        max_reconnects: p.max_reconnects,
        req_prefix: p.req_prefix.clone(),
        file_id: 0,
        is_big: false,
        total_parts: 0,
    };
    let sh = Arc::new(Shared {
        cancel: AtomicBool::new(false),
        err: Mutex::new(None),
        done_bytes: AtomicU64::new(0),
        active: AtomicUsize::new(0),
        next: AtomicUsize::new(0),
        total,
        retry: Mutex::new(VecDeque::new()),
        pacer: shared_pacer(p),
        flood_slept: Mutex::new(0.0),
        server_errs: AtomicUsize::new(0),
        completed: AtomicUsize::new(0),
        remaining: total,
        last_progress: Mutex::new(Instant::now()),
        stall_limit: Duration::from_secs_f64((p.conn.read_timeout.as_secs_f64() * 2.0 + p.flood_each_cap + 5.0).max(10.0)),
        flood_total_cap: p.flood_total_cap,
        flood_each_cap: p.flood_each_cap,
        file: None,
        mem: Some(MemSink {
            slots: Mutex::new(BTreeMap::new()),
            cv: Condvar::new(),
            consumed: AtomicUsize::new(0),
            window_chunks,
        }),
        size,
        unit: chunk,
        start: first,
    });
    let n = p.connections.max(1).min(total);
    sh.active.store(n, Ordering::SeqCst);
    let pool = conn_pool(p);
    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let (s, c, pl) = (sh.clone(), cfg.clone(), pool.clone());
        match std::thread::Builder::new().name("cbcrypto-native".into()).spawn(move || native_worker(s, c, pl)) {
            Ok(h) => handles.push(h),
            Err(e) => {
                // this worker never ran: take it out of the count, or `running()` would stay true forever
                sh.active.fetch_sub(1, Ordering::SeqCst);
                if handles.is_empty() {
                    sh.cancel.store(true, Ordering::SeqCst);
                    return Err(EngineError::Io(format!("cannot start a worker thread: {e}")));
                }
            }
        }
    }
    Ok(NativeJob { sh, handles: Mutex::new(handles) })
}

// ------------------------------------------------------------------ python entry points

#[allow(clippy::too_many_arguments)]
fn run_transfer(
    py: Python<'_>,
    cfg: TransferCfg,
    file: File,
    size: u64,
    unit: u64,
    start: u64,
    total_units: usize,
    first_unit: usize,
    connections: usize,
    pacer: Option<PacerCfg>,
    flood_each_cap: f64,
    flood_total_cap: f64,
    progress: Option<PyObject>,
) -> PyResult<u64> {
    let sh = Arc::new(Shared {
        cancel: AtomicBool::new(false),
        err: Mutex::new(None),
        done_bytes: AtomicU64::new(0),
        active: AtomicUsize::new(0),
        next: AtomicUsize::new(first_unit),
        total: total_units,
        retry: Mutex::new(VecDeque::new()),
        pacer: pacer.as_ref().map(|c| Arc::new(Pacer::new(c))),
        flood_slept: Mutex::new(0.0),
        server_errs: AtomicUsize::new(0),
        completed: AtomicUsize::new(0),
        remaining: total_units.saturating_sub(first_unit),
        last_progress: Mutex::new(Instant::now()),
        stall_limit: Duration::from_secs_f64((cfg.conn.read_timeout.as_secs_f64() * 2.0 + flood_each_cap + 5.0).max(10.0)),
        flood_total_cap,
        flood_each_cap,
        file: Some(file),
        mem: None,
        size,
        unit,
        start,
    });
    let n = connections.max(1).min(total_units.saturating_sub(first_unit).max(1));
    sh.active.store(n, Ordering::SeqCst);
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let (s, c) = (sh.clone(), cfg.clone());
            std::thread::spawn(move || worker(s, c))
        })
        .collect();

    let mut last_reported = u64::MAX;
    let mut py_err: Option<PyErr> = None;
    loop {
        py.allow_threads(|| std::thread::sleep(Duration::from_millis(40)));
        if let Err(e) = py.check_signals() {
            py_err = Some(e);
            sh.cancel.store(true, Ordering::SeqCst);
            break;
        }
        let done = sh.done_bytes.load(Ordering::Relaxed);
        if let Some(cb) = &progress {
            // every tick, even without new bytes: this is also how Python gets to cancel a stalled transfer
            last_reported = done;
            if let Err(e) = cb.call1(py, (done,)) {
                py_err = Some(e);
                sh.cancel.store(true, Ordering::SeqCst);
                break;
            }
        }
        if sh.active.load(Ordering::SeqCst) == 0 {
            break;
        }
    }
    py.allow_threads(|| {
        for h in handles {
            let _ = h.join();
        }
    });
    if let Some(e) = py_err {
        return Err(e);
    }
    let done = sh.done_bytes.load(Ordering::Relaxed);
    if let Some(cb) = &progress {
        if done != last_reported {
            cb.call1(py, (done,))?;
        }
    }
    if let Some(e) = sh.err.lock().unwrap().take() {
        return Err(to_pyerr(e));
    }
    let expected = if cfg.mode == Mode::Download {
        size - start
    } else {
        size - (first_unit as u64 * unit).min(size)
    };
    if done != expected {
        return Err(to_pyerr(EngineError::Protocol(format!("incomplete transfer: {done} of {expected} bytes"))));
    }
    Ok(done)
}

#[allow(clippy::too_many_arguments)]
fn pacer_cfg(paced: bool, rate: f64, burst: f64, ceiling: f64, step: f64, growth: f64, cap: f64, floor: f64, burst_credit: f64, sustain: f64) -> Option<PacerCfg> {
    paced.then_some(PacerCfg { rate, burst, ceiling, step, growth, slow_start_cap: cap, hard_floor: floor, burst_credit, sustain })
}

#[pyfunction]
#[pyo3(signature = (host, port, auth_key, auth_key_id, salt, init_prefix, req_prefix, path, file_size,
                    start_offset=0, chunk_size=1048576, connections=5, inflight=3, paced=true,
                    rate=8.0, burst=8.0, ceiling=150.0, step=0.5, growth=1.5, slow_start_cap=40.0,
                    progress=None, time_offset=0.0, recv_buffer=0, read_timeout=30.0,
                    flood_each_cap=30.0, flood_total_cap=300.0, max_reconnects=5, floor=1.0, burst_credit=0.0, sustain=0.0))]
#[allow(clippy::too_many_arguments)]
fn download(
    py: Python<'_>,
    host: String,
    port: u16,
    auth_key: Vec<u8>,
    auth_key_id: Vec<u8>,
    salt: i64,
    init_prefix: Vec<u8>,
    req_prefix: Vec<u8>,
    path: String,
    file_size: u64,
    start_offset: u64,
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
    progress: Option<PyObject>,
    time_offset: f64,
    recv_buffer: usize,
    read_timeout: f64,
    flood_each_cap: f64,
    flood_total_cap: f64,
    max_reconnects: u32,
    floor: f64,
    burst_credit: f64,
    sustain: f64,
) -> PyResult<u64> {
    check_common(&auth_key, &auth_key_id, chunk_size)?;
    if start_offset % chunk_size != 0 || start_offset >= file_size {
        return Err(pyo3::exceptions::PyValueError::new_err("start_offset must be chunk aligned and inside the file"));
    }
    let total = ((file_size - start_offset).div_ceil(chunk_size)) as usize;
    let file = std::fs::OpenOptions::new().write(true).open(&path).map_err(|e| to_pyerr(ioerr(e)))?;
    let cfg = TransferCfg {
        conn: ConnCfg {
            host, port, auth_key, auth_key_id, salt, init_prefix, time_offset, recv_buf: recv_buffer,
            read_timeout: Duration::from_secs_f64(read_timeout),
        },
        mode: Mode::Download,
        inflight: inflight.max(1),
        max_reconnects,
        req_prefix,
        file_id: 0,
        is_big: false,
        total_parts: 0,
    };
    run_transfer(
        py, cfg, file, file_size, chunk_size, start_offset, total, 0, connections,
        pacer_cfg(paced, rate, burst, ceiling, step, growth, slow_start_cap, floor, burst_credit, sustain),
        flood_each_cap, flood_total_cap, progress,
    )
}

#[pyfunction]
#[pyo3(signature = (host, port, auth_key, auth_key_id, salt, init_prefix, path, file_size, file_id,
                    part_size=524288, start_part=0, is_big=true, connections=5, inflight=3, paced=true,
                    rate=32.0, burst=16.0, ceiling=300.0, step=1.0, growth=1.5, slow_start_cap=80.0,
                    progress=None, time_offset=0.0, recv_buffer=0, read_timeout=30.0,
                    flood_each_cap=30.0, flood_total_cap=300.0, max_reconnects=5, floor=1.0, burst_credit=0.0, sustain=0.0))]
#[allow(clippy::too_many_arguments)]
fn upload(
    py: Python<'_>,
    host: String,
    port: u16,
    auth_key: Vec<u8>,
    auth_key_id: Vec<u8>,
    salt: i64,
    init_prefix: Vec<u8>,
    path: String,
    file_size: u64,
    file_id: i64,
    part_size: u64,
    start_part: usize,
    is_big: bool,
    connections: usize,
    inflight: usize,
    paced: bool,
    rate: f64,
    burst: f64,
    ceiling: f64,
    step: f64,
    growth: f64,
    slow_start_cap: f64,
    progress: Option<PyObject>,
    time_offset: f64,
    recv_buffer: usize,
    read_timeout: f64,
    flood_each_cap: f64,
    flood_total_cap: f64,
    max_reconnects: u32,
    floor: f64,
    burst_credit: f64,
    sustain: f64,
) -> PyResult<u64> {
    check_common(&auth_key, &auth_key_id, part_size)?;
    let total_parts = file_size.div_ceil(part_size) as usize;
    if total_parts == 0 || start_part >= total_parts {
        return Err(pyo3::exceptions::PyValueError::new_err("nothing to upload"));
    }
    let file = File::open(&path).map_err(|e| to_pyerr(ioerr(e)))?;
    let cfg = TransferCfg {
        conn: ConnCfg {
            host, port, auth_key, auth_key_id, salt, init_prefix, time_offset, recv_buf: recv_buffer,
            read_timeout: Duration::from_secs_f64(read_timeout),
        },
        mode: Mode::Upload,
        inflight: inflight.max(1),
        max_reconnects,
        req_prefix: Vec::new(),
        file_id,
        is_big,
        total_parts: total_parts as i32,
    };
    run_transfer(
        py, cfg, file, file_size, part_size, 0, total_parts, start_part, connections,
        pacer_cfg(paced, rate, burst, ceiling, step, growth, slow_start_cap, floor, burst_credit, sustain),
        flood_each_cap, flood_total_cap, progress,
    )
}

fn check_common(auth_key: &[u8], auth_key_id: &[u8], unit: u64) -> PyResult<()> {
    use pyo3::exceptions::PyValueError;
    if auth_key.len() != 256 {
        return Err(PyValueError::new_err("auth_key must be 256 bytes"));
    }
    if auth_key_id.len() != 8 {
        return Err(PyValueError::new_err("auth_key_id must be 8 bytes"));
    }
    if unit == 0 || unit % 1024 != 0 {
        return Err(PyValueError::new_err("chunk/part size must be a positive multiple of 1024"));
    }
    Ok(())
}

#[pyfunction]
fn _constants() -> HashMap<&'static str, u32> {
    constants().into_iter().collect()
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(download, m)?)?;
    m.add_function(wrap_pyfunction!(upload, m)?)?;
    m.add_function(wrap_pyfunction!(_constants, m)?)?;
    m.add("CoreError", m.py().get_type_bound::<CoreError>())?;
    Ok(())
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn repeated_resets_shrink_the_pool_and_calm_brings_it_back() {
        let mut st = PoolSt::new();
        st.cap = 4;
        let t0 = Instant::now();
        assert_eq!(st.limit(t0), 4);
        for i in 0..3 {
            st.note_reset(t0 + Duration::from_millis(100 * i));
        }
        assert_eq!(st.limit(t0 + Duration::from_secs(1)), 4, "three resets are not a burst");
        st.note_reset(t0 + Duration::from_millis(400));
        assert_eq!(st.limit(t0 + Duration::from_secs(1)), 3, "four in 10 s take one connection away");
        for i in 0..8 {
            st.note_reset(t0 + Duration::from_millis(500 + 100 * i));
        }
        assert_eq!(st.limit(t0 + Duration::from_secs(2)), 2, "and again, but never below the minimum");
        assert_eq!(st.limit(t0 + Duration::from_secs(10)), 2);
        assert_eq!(st.limit(t0 + Duration::from_secs(40)), 3, "30 s without a reset gives one back");
        assert_eq!(st.limit(t0 + Duration::from_secs(75)), 4);
    }
}
