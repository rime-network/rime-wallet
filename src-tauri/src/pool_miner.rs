//! Embedded 100% open-source Stratum CPU miner (`rx/rime` login/job/submit) for Rime Wallet.
//! Connects directly to compatible Rime mining pools with no external closed-source binaries.
use rime_chain::pow::Pow;
use rime_cli::NET;
use rime_cli::fast;
use rime_core::address;
use rime_core::hash::H48;
use serde::Serialize;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Job {
    job_id: String,
    blob: Vec<u8>,
    seed_hash: H48,
    target: Vec<u8>,
    height: u64,
    nonce_offset: usize,
    nonce_size: usize,
}

#[derive(Default)]
struct JobSlot {
    job: Option<Job>,
    epoch: u64,
}

#[derive(Serialize, Clone)]
pub struct PoolMineStatusDto {
    pub running: bool,
    pub pool: String,
    pub address: String,
    pub threads: usize,
    pub fast: bool,
    pub status: String,
    pub height: u64,
    pub hashes: u64,
    pub hashrate: f64,
    pub accepted: u64,
    pub rejected: u64,
}

struct Inner {
    running: AtomicBool,
    stop: AtomicBool,
    hashes: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    height: AtomicU64,
    meta: Mutex<Meta>,
}

struct Meta {
    pool: String,
    address: String,
    threads: usize,
    fast: bool,
    status: String,
    started: Option<Instant>,
}

pub struct PoolMiner {
    inner: Arc<Inner>,
}

impl Default for PoolMiner {
    fn default() -> Self {
        Self {
            inner: Arc::new(Inner {
                running: AtomicBool::new(false),
                stop: AtomicBool::new(false),
                hashes: AtomicU64::new(0),
                accepted: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
                height: AtomicU64::new(0),
                meta: Mutex::new(Meta {
                    pool: "rime.koboldpool.com:4300".into(),
                    address: String::new(),
                    threads: 2,
                    fast: false,
                    status: "idle".into(),
                    started: None,
                }),
            }),
        }
    }
}

impl PoolMiner {
    pub fn status(&self) -> PoolMineStatusDto {
        let m = self.inner.meta.lock().unwrap_or_else(|e| e.into_inner());
        let hashes = self.inner.hashes.load(Ordering::Relaxed);
        let running = self.inner.running.load(Ordering::Relaxed);
        let hashrate = if running {
            m.started.map_or(0.0, |t| hashes as f64 / t.elapsed().as_secs_f64().max(0.5))
        } else {
            0.0
        };
        PoolMineStatusDto {
            running,
            pool: m.pool.clone(),
            address: m.address.clone(),
            threads: m.threads,
            fast: m.fast,
            status: m.status.clone(),
            height: self.inner.height.load(Ordering::Relaxed),
            hashes,
            hashrate,
            accepted: self.inner.accepted.load(Ordering::Relaxed),
            rejected: self.inner.rejected.load(Ordering::Relaxed),
        }
    }

    pub fn stop(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        self.inner.running.store(false, Ordering::Relaxed);
        let mut m = self.inner.meta.lock().unwrap_or_else(|e| e.into_inner());
        m.status = "stopped".into();
        m.started = None;
    }

    pub fn start(&self, pool: String, addr: String, threads: usize, fast_mode: bool) -> Result<PoolMineStatusDto, String> {
        let pool = pool.trim().to_string();
        let addr = addr.trim().to_string();
        if pool.is_empty() || !pool.contains(':') {
            return Err("pool must be host:port (e.g. rime.koboldpool.com:4300)".into());
        }
        let (v, _) = address::decode(NET.hrp, &addr)
            .ok_or_else(|| format!("invalid {} payout address", NET.hrp))?;
        if v != rime_core::tx::POLICY_V0 {
            return Err(format!("unsupported policy version {v}"));
        }
        let threads = threads.clamp(1, 64);
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Err("pool miner is already running".into());
        }
        self.inner.stop.store(false, Ordering::SeqCst);
        self.inner.hashes.store(0, Ordering::Relaxed);
        self.inner.accepted.store(0, Ordering::Relaxed);
        self.inner.rejected.store(0, Ordering::Relaxed);
        self.inner.height.store(0, Ordering::Relaxed);
        {
            let mut m = self.inner.meta.lock().unwrap_or_else(|e| e.into_inner());
            m.pool = pool.clone();
            m.address = addr.clone();
            m.threads = threads;
            m.fast = fast_mode;
            m.status = if fast_mode { "connecting (fast 2 GiB mode)...".into() } else { "connecting...".into() };
            m.started = Some(Instant::now());
        }

        let inner = Arc::clone(&self.inner);
        let datasets = fast_mode.then(fast::Datasets::default);
        thread::spawn(move || {
            while !inner.stop.load(Ordering::Relaxed) {
                match run_session(&inner, &pool, &addr, threads, datasets.as_ref()) {
                    Ok(()) => break,
                    Err(e) => {
                        if inner.stop.load(Ordering::Relaxed) {
                            break;
                        }
                        {
                            let mut m = inner.meta.lock().unwrap_or_else(|e| e.into_inner());
                            m.status = format!("reconnecting ({e})");
                        }
                        for _ in 0..50 {
                            if inner.stop.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            }
            inner.running.store(false, Ordering::Relaxed);
        });

        Ok(self.status())
    }
}

fn run_session(inner: &Arc<Inner>, pool: &str, addr: &str, threads: usize, datasets: Option<&fast::Datasets>) -> Result<(), String> {
    let stream = TcpStream::connect(pool).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let writer = Arc::new(Mutex::new(stream.try_clone().map_err(|e| e.to_string())?));
    let mut reader = BufReader::new(stream);

    let login = format!(
        "{{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"login\",\"params\":{{\"login\":\"{}\",\"pass\":\"x\",\"agent\":\"rime-wallet/{}\"}}}}\n",
        escape(addr),
        env!("CARGO_PKG_VERSION"),
    );
    writer.lock().unwrap_or_else(|e| e.into_inner()).write_all(login.as_bytes()).map_err(|e| e.to_string())?;

    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("pool closed connection".into());
    }
    if let Some(err) = json_error_message(&line) {
        inner.stop.store(true, Ordering::Relaxed);
        let mut m = inner.meta.lock().unwrap_or_else(|e| e.into_inner());
        m.status = format!("rejected: {err}");
        return Ok(());
    }
    let session_id = extract_str_field(&line, "id", true).ok_or("missing session id")?;
    let first_job = parse_job(&line).ok_or("missing initial job")?;
    inner.height.store(first_job.height, Ordering::Relaxed);
    {
        let mut m = inner.meta.lock().unwrap_or_else(|e| e.into_inner());
        m.status = format!("mining (session {session_id})");
    }

    let slot = Arc::new(Mutex::new(JobSlot { job: Some(first_job), epoch: 1 }));
    let session_stop = Arc::new(AtomicBool::new(false));
    let next_req_id = Arc::new(AtomicU64::new(10));
    let mut workers = Vec::with_capacity(threads);

    for tid in 0..threads {
        let inner = Arc::clone(inner);
        let datasets = datasets.cloned();
        let slot = Arc::clone(&slot);
        let writer = Arc::clone(&writer);
        let session_stop = Arc::clone(&session_stop);
        let next_req_id = Arc::clone(&next_req_id);
        let session_id = session_id.clone();

        workers.push(thread::spawn(move || {
            let mut pow = Pow::default();
            let mut fast_vm: Option<(H48, fast::Vm)> = None;
            let mut local_epoch = 0u64;
            let mut cur: Option<Job> = None;
            let mut buf: Vec<u8> = Vec::new();
            let mut nonce = tid as u64;

            while !session_stop.load(Ordering::Relaxed) && !inner.stop.load(Ordering::Relaxed) {
                let e = {
                    let s = slot.lock().unwrap_or_else(|e| e.into_inner());
                    if s.epoch != local_epoch {
                        cur = s.job.clone();
                        s.epoch
                    } else {
                        local_epoch
                    }
                };
                if e != local_epoch {
                    local_epoch = e;
                    nonce = tid as u64;
                    if let Some(j) = &cur {
                        buf = j.blob.clone();
                    }
                }
                let Some(job) = cur.as_ref() else {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                if job.nonce_offset + job.nonce_size > buf.len() {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let nbytes = encode_nonce(nonce, job.nonce_size);
                buf[job.nonce_offset..job.nonce_offset + job.nonce_size].copy_from_slice(&nbytes);
                let hash_res = if let Some(ds) = &datasets {
                    if fast_vm.as_ref().is_none_or(|(k, _)| k != &job.seed_hash) {
                        fast_vm = ds.vm(&job.seed_hash).map(|vm| (job.seed_hash, vm));
                        if fast_vm.is_some() && tid == 0 {
                            let mut m = inner.meta.lock().unwrap_or_else(|e| e.into_inner());
                            m.status = format!("mining fast 2 GiB (session {session_id})");
                        }
                    }
                    if let Some((_, vm)) = &fast_vm {
                        Ok(vm.hash(&buf))
                    } else {
                        pow.hash(&job.seed_hash, &buf)
                    }
                } else {
                    pow.hash(&job.seed_hash, &buf)
                };
                if let Ok(hash) = hash_res {
                    inner.hashes.fetch_add(1, Ordering::Relaxed);
                    if share_meets_target(&hash, &job.target) {
                        let req_id = next_req_id.fetch_add(1, Ordering::Relaxed);
                        let submit = format!(
                            "{{\"id\":{req_id},\"jsonrpc\":\"2.0\",\"method\":\"submit\",\"params\":{{\"id\":\"{}\",\"job_id\":\"{}\",\"nonce\":\"{}\",\"result\":\"{}\"}}}}\n",
                            escape(&session_id),
                            escape(&job.job_id),
                            hex(&nbytes),
                            hex(&hash),
                        );
                        if let Ok(mut w) = writer.lock() {
                            let _ = w.write_all(submit.as_bytes());
                        }
                    }
                }
                nonce = nonce.wrapping_add(threads as u64);
            }
        }));
    }

    let mut idle_ticks = 0u32;
    let res: Result<(), String> = (|| {
        while !inner.stop.load(Ordering::Relaxed) {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => return Err("pool closed connection".into()),
                Ok(_) => {
                    idle_ticks = 0;
                    if line.contains("\"method\":\"job\"") {
                        if let Some(job) = parse_job(&line) {
                            inner.height.store(job.height, Ordering::Relaxed);
                            let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
                            s.job = Some(job);
                            s.epoch = s.epoch.wrapping_add(1);
                        }
                    } else if line.contains("\"status\":\"OK\"") {
                        inner.accepted.fetch_add(1, Ordering::Relaxed);
                    } else if json_error_message(&line).is_some() {
                        inner.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                    idle_ticks += 1;
                    if idle_ticks >= 24 {
                        return Err("pool read timeout".into());
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    })();

    session_stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.join();
    }
    res
}

fn encode_nonce(nonce: u64, size: usize) -> Vec<u8> {
    if size == 8 { nonce.to_le_bytes().to_vec() } else { (nonce as u32).to_le_bytes().to_vec() }
}

fn share_meets_target(hash: &[u8; 32], target: &[u8]) -> bool {
    match target.len() {
        4 => u32::from_le_bytes(hash[28..32].try_into().expect("4")) <= u32::from_le_bytes(target.try_into().expect("4")),
        8 => u64::from_le_bytes(hash[24..32].try_into().expect("8")) <= u64::from_le_bytes(target.try_into().expect("8")),
        32 => hash.iter().rev().le(target.iter().rev()),
        _ => false,
    }
}

fn parse_job(line: &str) -> Option<Job> {
    let job_id = extract_str_field(line, "job_id", false)?;
    let blob = decode_hex(&extract_str_field(line, "blob", false)?)?;
    let seed_hash: H48 = decode_hex(&extract_str_field(line, "seed_hash", false)?)?.try_into().ok()?;
    let target = decode_hex(&extract_str_field(line, "target", false)?)?;
    let height = extract_u64_field(line, "height").unwrap_or(0);
    let nonce_offset = extract_u64_field(line, "nonce_offset").map_or(68, |v| v as usize);
    let nonce_size = extract_u64_field(line, "nonce_size").map_or(4, |v| v as usize);
    if nonce_size != 4 && nonce_size != 8 {
        return None;
    }
    Some(Job { job_id, blob, seed_hash, target, height, nonce_offset, nonce_size })
}

fn json_error_message(line: &str) -> Option<String> {
    let idx = line.find("\"error\"")?;
    let rest = &line[idx + 7..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with("null") {
        return None;
    }
    extract_str_field(after, "message", false).or_else(|| Some("pool error".into()))
}

fn extract_str_field(haystack: &str, key: &str, in_result: bool) -> Option<String> {
    let scope = if in_result { &haystack[haystack.find("\"result\"")?..] } else { haystack };
    let needle = format!("\"{key}\"");
    let mut start = 0;
    while let Some(pos) = scope[start..].find(&needle) {
        let mut i = start + pos + needle.len();
        let bytes = scope.as_bytes();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut out = String::new();
                while i < bytes.len() {
                    match bytes[i] {
                        b'"' => return Some(out),
                        b'\\' if i + 1 < bytes.len() => { out.push(bytes[i + 1] as char); i += 2; }
                        c => { out.push(c as char); i += 1; }
                    }
                }
            }
        }
        start += pos + needle.len();
    }
    None
}

fn extract_u64_field(haystack: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = haystack.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = haystack.as_bytes();
    while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b':') { i += 1; }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
    haystack[start..i].parse().ok()
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) { return None; }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = match bytes[i] { b'0'..=b'9' => bytes[i] - b'0', b'a'..=b'f' => bytes[i] - b'a' + 10, b'A'..=b'F' => bytes[i] - b'A' + 10, _ => return None };
        let lo = match bytes[i + 1] { b'0'..=b'9' => bytes[i + 1] - b'0', b'a'..=b'f' => bytes[i + 1] - b'a' + 10, b'A'..=b'F' => bytes[i + 1] - b'A' + 10, _ => return None };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}
