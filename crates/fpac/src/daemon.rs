//! `fpac`: the disk's daemon in the guest (docs/design.md).
//!
//! fpac mount --dir <path> [--host <h>] [--port <p>] [--state <dir>] [--cache <file>] [--read-only]
//! fpac status [--state <dir>]
//!
//! `mount` opens this life's disk from the remote, serves it as one FUSE
//! file, puts a loop device over that and ext4 on the loop device at
//! `--dir` (making ext4 first on a new disk), and stays: it flushes about
//! once a second, and on SIGTERM or SIGINT it unmounts, makes its last
//! flush, the pack and a checkpoint, and exits 0. With `--read-only` it
//! reads the disk's head as it is: no flusher, no head posted, nothing
//! put, ext4 mounted read-only with its journal left as it is; a disk
//! with nothing shipped is refused. Each step is one JSON
//! line on stderr with its time. `status` prints what the daemon last
//! wrote to `<state>/status.json`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fpac_device::linux::{self, FuseMount, Loop};
use fpac_device::serve::{Backing, File};
use fpac_format::limits::EXTENT_BYTES;
use fpac_remote::Remote;
use fpac_store::evict::Taken;
use fpac_store::{Ask, OpenInfo, PackView, Store, StoreError};
use serde_json::{json, Value};

use crate::disk::{self, pool, Disk, FileCache, CACHE_DISK_HEADROOM_BYTES};
use crate::flush::{self, Progress};

/// The intercepted host the guest reaches the remote by.
const REMOTE_HOST: &str = "fpac.fragment.internal";
/// How long the boot's reads are noted for the next wake's pack.
const BOOT_RECORD_MS: u64 = 60_000;
/// Bytes of the pack each parallel ranged get brings, and gets at once.
const PACK_RANGE_BYTES: u64 = 4 << 20;
const PACK_FETCHES: usize = 8;
/// Opening may wait this long for an unavailable remote.
const OPEN_MS_MAX: u64 = 60_000;
/// How long the unmount waits for the last user of `--dir` to leave;
/// past it the file system is frozen instead, which makes the device
/// consistent with files still open (a sleep's caller stops its programs
/// first; this is the guard if one is left).
const UMOUNT_MS_MAX: u64 = 2_000;
/// How often the cache's disk's free room is read (statvfs) while
/// mounted, so the cache gives room back to a writer beside it.
const ROOM_MS: u64 = 1000;
/// The kernel's writeback in the guest (docs/contract.md, the loss
/// window): a page only written goes to the device within 5 s, not
/// Linux's default 30 s, and the flusher wakes every second.
const DIRTY_EXPIRE_CENTISECS: &str = "500";
const DIRTY_WRITEBACK_CENTISECS: &str = "100";

/// The daemon's memory may be locked up to this (its buffers, the cut's
/// copy): so reclaim never waits on the daemon that serves the writes.
const MEMLOCK_BYTES: u64 = 768 << 20;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn event(t0: Instant, what: &str, extra: Value) {
    let mut v = json!({ "fpac": what, "ms": t0.elapsed().as_secs_f64() * 1000.0 });
    if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
        o.extend(e);
    }
    eprintln!("{v}");
}

/// One compaction pass as the cleaner's life (`fpac clean`).
fn clean(host: &str, port: u16, sizes: &Path, budget: u64, key: Option<[u8; 32]>) -> Result<Value, String> {
    let t0 = Instant::now();
    // a sealed disk's key stays in locked memory, as a mount's does
    let locked = key.is_some() && lock_memory();
    let text = std::fs::read_to_string(sizes).map_err(|e| format!("{}: {e}", sizes.display()))?;
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<u64> = line.split_whitespace().map(|x| x.parse::<u64>()).collect::<Result<_, _>>().map_err(|e| format!("a sizes line {line:?}: {e}"))?;
        let [epoch, seq, bytes] = f[..] else { return Err(format!("a sizes line {line:?}: three numbers")) };
        map.insert(fpac_format::SegId { epoch, seq }, bytes);
    }
    let mut r = Remote::new(host, port);
    let o = r.open().map_err(|e| format!("the open: {e}"))?;
    let seal = key.map(|k| Arc::new(fpac_format::Sealer::new(&k, &o.disk)));
    let info = OpenInfo { epoch: o.epoch, volume_bytes: o.volume_bytes - o.volume_bytes % EXTENT_BYTES as u64, head: o.head, seal };
    let mut posts = Vec::new();
    let c = {
        let mut gate = Remote::new(host, port);
        fpac_store::clean::compact(&mut gate, &info, &map, budget, |h| {
            let ok = r.post_head(h).is_ok();
            // as it happens, so a cleaner killed partway says how far it got
            eprintln!("{}", json!({ "fpac": "clean-head", "head": h.encode(), "taken": ok, "ms": t0.elapsed().as_secs_f64() * 1000.0 }));
            posts.push(json!({ "head": h.encode(), "taken": ok }));
            ok
        })
        .map_err(|e| e.to_string())?
    };
    Ok(json!({ "fpac": "cleaned", "disk": o.disk, "epoch": o.epoch, "segments_listed": map.len(), "live_before": c.live_before, "live_after": c.live_after, "segments_compacted": c.segments_compacted, "extents_moved": c.extents_moved, "head": c.head.encode(), "posts": posts, "sealed": key.is_some(), "memory_locked": locked, "ms": t0.elapsed().as_secs_f64() * 1000.0 }))
}

/// A disk's data key from its file: 64 hex digits, a newline allowed. The
/// file is removed once read: the key lives in the daemon's (locked)
/// memory alone.
fn read_key(p: &Path) -> Result<[u8; 32], String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("the key file: {e}"))?;
    std::fs::remove_file(p).map_err(|e| format!("the key file, removed once read: {e}"))?;
    fpac_remote::unhex32(s.trim_end_matches('\n')).ok_or_else(|| "the key file holds no key (64 lowercase hex digits)".to_string())
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    let state = PathBuf::from(arg(&args, "--state").unwrap_or_else(|| "/run/fpac".into()));
    match args.get(1).map(String::as_str) {
        Some("mount") => {
            let Some(dir) = arg(&args, "--dir") else {
                eprintln!("fpac mount --dir <path>");
                std::process::exit(2);
            };
            let host = arg(&args, "--host").unwrap_or_else(|| REMOTE_HOST.into());
            let port: u16 = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(80);
            let cache = PathBuf::from(arg(&args, "--cache").unwrap_or_else(|| "/var/lib/fpac/cache".into()));
            // a lower cache bound than the disk's room, in bytes: a
            // measurement aid (docs/costs.md)
            let cache_max: Option<u64> = arg(&args, "--cache-max").and_then(|b| b.parse().ok());
            // a lower unshipped budget, in bytes (docs/design.md, The
            // cache): a streaming writer's, whose cache's disk has less
            // room. Read before the key, whose file goes once read (Codex)
            let unshipped_max = match unshipped_flag(&args) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("{}", json!({ "fpac": "error", "why": e }));
                    std::process::exit(2);
                }
            };
            // a sealed disk (docs/encryption.md): its data key, 64 hex
            // digits in a file the caller made (never on a command line)
            let key = match arg(&args, "--key-file").map(|p| read_key(Path::new(&p))).transpose() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", json!({ "fpac": "error", "why": e }));
                    std::process::exit(1);
                }
            };
            // a read of the disk as its head left it, nothing written: a
            // platform's check of what a disk holds (docs/design.md)
            let read_only = args.iter().any(|a| a == "--read-only");
            match mount(Path::new(&dir), (&host, port), &state, &cache, (cache_max, unshipped_max), key, read_only) {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("{}", json!({ "fpac": "error", "why": e }));
                    std::process::exit(1);
                }
            }
        }
        // the cleaner's life (docs/design.md, The cleaner): compacts the
        // disk this container was started for, while it is asleep, and
        // ends with a clean head. `--sizes` names a file of the segments'
        // sizes ("<epoch> <seq> <bytes>" a line), from the platform's
        // listing (the guest cannot list).
        // `--key-file`: a sealed disk's key, as a mount takes it.
        Some("clean") => {
            let host = arg(&args, "--host").unwrap_or_else(|| REMOTE_HOST.into());
            let port: u16 = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(80);
            let budget: u64 = arg(&args, "--budget-bytes").and_then(|b| b.parse().ok()).unwrap_or(fpac_store::clean::COMPACT_BYTES_MAX).min(fpac_store::clean::COMPACT_BYTES_MAX);
            // a sealed disk's cleaner holds its key (docs/encryption.md)
            let key = arg(&args, "--key-file").map(|p| read_key(Path::new(&p))).transpose();
            match key.and_then(|key| arg(&args, "--sizes").ok_or_else(|| "--sizes <file>".to_string()).and_then(|f| clean(&host, port, Path::new(&f), budget, key))) {
                Ok(v) => println!("{v}"),
                Err(e) => {
                    eprintln!("{}", json!({ "fpac": "error", "why": e }));
                    std::process::exit(1);
                }
            }
        }
        Some("status") => match std::fs::read_to_string(state.join("status.json")) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("fpac status: {e}");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("usage: fpac mount --dir <path> [--host h] [--port p] [--state dir] [--cache file] [--cache-max bytes] [--unshipped-max bytes] [--key-file path] [--read-only] | fpac clean --sizes file [--host h] [--port p] [--budget-bytes n] [--key-file path] | fpac status [--state dir]");
            std::process::exit(2);
        }
    }
}

/// Blocks SIGTERM and SIGINT in this thread and every thread it starts,
/// so only `sigwait` below takes them.
fn block_signals() -> libc::sigset_t {
    // SAFETY: signal-set calls on a set we own.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

/// Locks the daemon's memory where the container allows it (it may raise
/// its own limit with CAP_SYS_RESOURCE): answers whether it did.
fn lock_memory() -> bool {
    let lim = libc::rlimit { rlim_cur: MEMLOCK_BYTES, rlim_max: MEMLOCK_BYTES };
    // SAFETY: plain syscalls.
    // MCL_ONFAULT: pages are locked as they are first touched, not all
    // at once (a thread's whole stack, faulted in, cost tens of ms).
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) == 0 && libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) == 0 }
}

/// A mount's `--unshipped-max`, if given: one named with no value is
/// refused, never taken as absent (Codex).
fn unshipped_flag(args: &[String]) -> Result<Option<u64>, String> {
    let Some(at) = args.iter().position(|a| a == "--unshipped-max") else { return Ok(None) };
    let said = args.get(at + 1).ok_or("--unshipped-max: a number of bytes")?;
    unshipped_budget(said).map(Some)
}

/// A mount's `--unshipped-max`: bytes within the format's
/// `UNSHIPPED_BYTES_MIN..=UNSHIPPED_BYTES_MAX` (one cut at least, never
/// past the format's), refused otherwise.
fn unshipped_budget(said: &str) -> Result<u64, String> {
    use fpac_format::limits::{UNSHIPPED_BYTES_MAX, UNSHIPPED_BYTES_MIN};
    let bytes: u64 = said.parse().map_err(|_| format!("--unshipped-max {said:?}: a number of bytes"))?;
    if !(UNSHIPPED_BYTES_MIN..=UNSHIPPED_BYTES_MAX).contains(&bytes) {
        return Err(format!("--unshipped-max {bytes}: from {UNSHIPPED_BYTES_MIN} (one cut) to {UNSHIPPED_BYTES_MAX}"));
    }
    Ok(bytes)
}

/// What a mount holds for its life: its state directory (a lock file in
/// it) and its cache file itself, each locked (`flock`, exclusive) before
/// either is touched, so a second mount that names either, by any path (a
/// link to the cache locks the same file), is refused before it truncates
/// a cache another holds unshipped writes in, or mounts over another's
/// FUSE file (a verifier beside a running disk given the writer's
/// defaults: Codex on v0.1.2). Opened without truncating; released as the
/// process ends, however it ends.
struct Claim {
    _state: std::fs::File,
    _cache: std::fs::File,
}

fn claim(state: &Path, cache: &Path) -> Result<Claim, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let lock = |p: PathBuf, what: &str| -> Result<std::fs::File, String> {
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).custom_flags(libc::O_CLOEXEC).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        let e = std::io::Error::last_os_error();
        Err(match e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            true => format!("{what} is another mount's ({} is locked)", p.display()),
            false => format!("lock {}: {e}", p.display()),
        })
    };
    Ok(Claim { _state: lock(state.join("lock"), "the state directory")?, _cache: lock(cache.to_path_buf(), "the cache")? })
}

/// Fetches at once in the open's round (docs/design.md, A wake): a
/// 20 GB ext4 spreads its metadata over 22 map pages, with 16 segment
/// headers and the pack's head that is 39 asks, and each round trip to R2
/// is about 100 ms, so all of them go at once.
const OPEN_FETCHES: usize = 64;


/// The remote for an open. The store names its second round at once
/// (`prefetch`: pages, the replay's first headers, the pack's head); this
/// fetches them in parallel and answers the calls that follow from them.
/// A replay past the asked headers fetches the next OPEN_SEGMENT_HEADERS
/// at once on its first miss. A fetch that failed is not kept: the call
/// that follows makes it again, directly.
struct Prefetching<'a> {
    remote: &'a mut Remote,
    host: String,
    port: u16,
    fetched: std::collections::HashMap<Ask, Option<Vec<u8>>>,
    /// Each parallel round: its asks and its time, for the open's event.
    rounds: Vec<Value>,
}

/// A ranged ask larger than this is fetched as pieces of it in parallel
/// and joined: one 4 MiB get took 250 to 590 ms on Cloudflare, four 1 MiB
/// ones at once about a round trip (P5's four parallel gets: 176 to 194
/// MB/s).
const OPEN_PIECE_BYTES: usize = 1 << 20;

impl Prefetching<'_> {
    fn fetch_all(&mut self, asks: Vec<Ask>) {
        // the big ranges in pieces, joined below
        let mut pieces: Vec<(usize, Ask)> = Vec::new();
        for (i, a) in asks.iter().enumerate() {
            match a {
                Ask::Range { name, offset, len } if *len > OPEN_PIECE_BYTES => {
                    let mut at = 0;
                    while at < *len {
                        let n = OPEN_PIECE_BYTES.min(len - at);
                        pieces.push((i, Ask::Range { name: name.clone(), offset: offset + at as u64, len: n }));
                        at += n;
                    }
                }
                _ => pieces.push((i, a.clone())),
            }
        }
        let t = Instant::now();
        let count = asks.len();
        let (host, port) = (self.host.clone(), self.port);
        let fetched = pool(pieces.iter().map(|(_, a)| a.clone()).collect(), OPEN_FETCHES, |a| {
            let mut r = Remote::new(&host, port);
            match &a {
                Ask::Whole(name) => {
                    let mut body = Vec::new();
                    r.get(name, &mut |b| body.extend_from_slice(b)).ok().map(|o| o.map(|_| body))
                }
                Ask::Range { name, offset, len } => {
                    let mut b = vec![0u8; *len];
                    match r.get_range(name, *offset, &mut b) {
                        Ok(o) => Some(o.map(|k| {
                            b.truncate(k);
                            b
                        })),
                        // a piece past the object's end: it ended before
                        Err(fpac_remote::RemoteError::Refused { status: 416, .. }) => Some(None),
                        Err(_) => None,
                    }
                }
            }
        });
        // join each ask's pieces in order: absent if the first is, short
        // where the object ended, failed if any piece failed
        let mut joined: Vec<Option<Option<Vec<u8>>>> = vec![Some(None); asks.len()];
        let mut started = vec![false; asks.len()];
        for ((i, _), g) in pieces.iter().zip(fetched) {
            let slot = &mut joined[*i];
            match (g, slot.as_mut()) {
                (None, _) => *slot = None,
                (Some(None), Some(_)) if !started[*i] => {}
                (Some(Some(b)), Some(acc)) => {
                    started[*i] = true;
                    acc.get_or_insert_with(Vec::new).extend_from_slice(&b);
                }
                _ => {}
            }
        }
        let mut failed = 0;
        for (a, g) in asks.into_iter().zip(joined) {
            match g {
                Some(g) => {
                    self.fetched.insert(a, g);
                }
                None => failed += 1,
            }
        }
        self.rounds.push(json!({ "asks": count, "failed": failed, "ms": t.elapsed().as_secs_f64() * 1000.0 }));
    }
}

impl fpac_store::RemoteGate for Prefetching<'_> {
    fn get_range(&mut self, name: &str, offset: u64, buf: &mut [u8]) -> Result<Option<usize>, fpac_remote::RemoteError> {
        let ask = Ask::Range { name: name.to_string(), offset, len: buf.len() };
        if !self.fetched.contains_key(&ask) {
            // a replay's header past the asked ones: the next round of them
            let seg = name.split_once("/s").and_then(|(e, n)| Some((e.to_string(), n.parse::<u64>().ok()?)));
            if let (0, Some((epoch, seq))) = (offset, seg) {
                let asks = (seq..seq + u64::from(fpac_store::OPEN_SEGMENT_HEADERS)).map(|q| Ask::Range { name: format!("{epoch}/s{q}"), offset: 0, len: buf.len() }).collect();
                self.fetch_all(asks);
            }
        }
        // one answer per ask: a header that fails its checksum is
        // fetched again directly
        if let Some(h) = self.fetched.remove(&ask) {
            return Ok(h.map(|b| {
                buf[..b.len()].copy_from_slice(&b);
                b.len()
            }));
        }
        self.remote.get_range(name, offset, buf)
    }

    fn get(&mut self, name: &str, sink: &mut dyn FnMut(&[u8])) -> Result<Option<u64>, fpac_remote::RemoteError> {
        if let Some(b) = self.fetched.remove(&Ask::Whole(name.to_string())) {
            return Ok(b.map(|b| {
                sink(&b);
                b.len() as u64
            }));
        }
        self.remote.get(name, sink)
    }

    fn put(&mut self, name: &str, body: &[u8]) -> Result<fpac_remote::Put, fpac_remote::RemoteError> {
        self.remote.put(name, body)
    }

    fn prefetch(&mut self, asks: &[Ask]) {
        self.fetch_all(asks.to_vec());
    }
}

/// An opened store, and what the open's round fetched that the open did
/// not read: the pack's head, when there is a pack.
struct Opened {
    store: Store,
    volume: u64,
    disk: String,
    fresh: bool,
    /// The packs to fetch (the boot pack, and after a crash the crash
    /// pack), each with the head the open's round fetched, if it did.
    packs: Vec<(&'static str, String, fpac_format::PackRef, Option<Vec<u8>>)>,
    rounds: Vec<Value>,
}

fn open_store(host: &str, port: u16, key: Option<[u8; 32]>) -> Result<Opened, String> {
    let t0 = Instant::now();
    let mut last = String::new();
    // Bounded by OPEN_MS_MAX.
    while t0.elapsed() < Duration::from_millis(OPEN_MS_MAX) {
        let mut r = Remote::new(host, port);
        match r.open() {
            Ok(o) => {
                let fresh = o.head.is_none();
                // the seal binds the disk's name, which the open answers
                let seal = key.map(|k| Arc::new(fpac_format::Sealer::new(&k, &o.disk)));
                let info = OpenInfo { epoch: o.epoch, volume_bytes: o.volume_bytes - o.volume_bytes % EXTENT_BYTES as u64, head: o.head, seal };
                let mut gate = Prefetching { remote: &mut r, host: host.to_string(), port, fetched: Default::default(), rounds: Vec::new() };
                match Store::open(&mut gate, &info) {
                    Ok(store) => {
                        let packs = [("pack", store.pack_to_fetch()), ("crash-pack", store.crash_pack_to_fetch())]
                            .into_iter()
                            .filter_map(|(kind, p)| p.map(|(name, pr)| (kind, name, pr)))
                            .map(|(kind, name, pr)| {
                                let head = gate.fetched.remove(&Ask::Range { name: name.clone(), offset: 0, len: fpac_store::pack_head_fetch_bytes(store.sealed()) }).flatten();
                                (kind, name, pr, head)
                            })
                            .collect();
                        let rounds = std::mem::take(&mut gate.rounds);
                        return Ok(Opened { store, volume: info.volume_bytes, disk: o.disk, fresh, packs, rounds });
                    }
                    Err(StoreError::Unavailable(e)) => last = e,
                    Err(e) => return Err(format!("the disk does not open: {e}")),
                }
            }
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("the remote is unavailable: {last}"))
}

/// The pack this life opened with: its head (its header and first
/// extents, fetched in the open's round, or here when that fetch failed),
/// those extents installed at once and the rest marked as coming, so a
/// read of one waits for it rather than fetching it twice. Answers the
/// pack's name, header and how many extents the head held; None when
/// there is no pack.
fn pack_header(disk: &Disk, t0: Instant, kind: &str, name: String, pr: fpac_format::PackRef, head: Option<Vec<u8>>) -> Option<(PackView, u64)> {
    let sealed = disk.inner.lock().unwrap().store.sealed();
    let head = head.or_else(|| {
        let mut r = disk.remote();
        let mut b = vec![0u8; fpac_store::pack_head_fetch_bytes(sealed)];
        let got = r.get_range(&name, 0, &mut b);
        disk.give_back(r);
        got.ok().flatten().map(|n| {
            b.truncate(n);
            b
        })
    });
    let header = match &head {
        Some(b) => disk.inner.lock().unwrap().store.pack_header(&name, &pr, b),
        None => Err(StoreError::Unavailable("the pack's head".into())),
    };
    match (header, head) {
        (Ok(v), Some(b)) => {
            let (at, stride) = (v.images_at as usize, v.stride as usize);
            let held = (b.len().saturating_sub(at) / stride).min(v.header.entries.len());
            disk.expect_pack(v.header.entries.iter().enumerate().skip(held).map(|(i, (e, _))| (*e, i)));
            let t = Instant::now();
            let installed = {
                let mut g = disk.inner.lock().unwrap();
                let k = {
                    let disk::Inner { store, cache } = &mut *g;
                    store.pack_install(cache, &v, v.images_at, &b[at..at + held * stride]).unwrap_or(0)
                };
                let _ = disk.took(&mut g, v.header.entries.iter().take(held).map(|(e, _)| *e), Taken::Ahead);
                k
            };
            let install_ms = t.elapsed().as_secs_f64() * 1000.0;
            event(t0, &format!("{kind}-header"), json!({ "extents": v.header.entries.len(), "head_extents": held, "head_installed": installed, "head_install_ms": install_ms, "sealed": sealed }));
            Some((v, held as u64))
        }
        (r, _) => {
            let why = r.err().map(|e| e.to_string()).unwrap_or_default();
            event(t0, &format!("{kind}-skipped"), json!({ "why": why }));
            None
        }
    }
}

/// Fetches the rest of the pack, from extent `from`, in ranges on
/// PACK_FETCHES connections at once, installing each range as it arrives;
/// whatever did not arrive stops being waited for at the end.
fn fetch_pack(disk: &Disk, t0: Instant, kind: &str, v: PackView, from: u64) {
    let ranges = Store::pack_ranges(&v, from, PACK_RANGE_BYTES);
    let installed = std::sync::atomic::AtomicU32::new(0);
    // the time ranges spent arriving, and installing (opening each seal
    // and writing the cache), summed over the connections (µs)
    let (fetch_us, install_us) = (AtomicU64::new(0), AtomicU64::new(0));
    let entries = &v.header.entries;
    pool(ranges, PACK_FETCHES, |(off, len)| {
        let mut r = disk.remote();
        let mut b = vec![0u8; len as usize];
        let t = Instant::now();
        let got = r.get_range(&v.name, off, &mut b);
        fetch_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        disk.give_back(r);
        let first = ((off - v.images_at) / v.stride) as usize;
        let count = (len / v.stride) as usize;
        if let Ok(Some(n)) = got {
            let t = Instant::now();
            let mut g = disk.inner.lock().unwrap();
            let k = {
                let disk::Inner { store, cache } = &mut *g;
                store.pack_install(cache, &v, off, &b[..n - n % v.stride as usize])
            };
            if let Ok(k) = k {
                installed.fetch_add(k, Ordering::Relaxed);
            }
            let _ = disk.took(&mut g, entries.iter().skip(first).take(count).map(|(e, _)| *e), Taken::Ahead);
            drop(g);
            install_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
        // this range's extents are no longer coming
        disk.arrived(entries.iter().skip(first).take(count).map(|(e, _)| *e));
    });
    disk.arrived(entries.iter().map(|(e, _)| *e));
    event(t0, kind, json!({ "extents": entries.len(), "from": from, "waited_at": *disk.waited.lock().unwrap(), "installed": installed.into_inner(), "bytes": entries.len() as u64 * v.stride, "fetch_ms_summed": fetch_us.into_inner() as f64 / 1000.0, "install_ms_summed": install_us.into_inner() as f64 / 1000.0 }));
}

/// A crash wake's fetch of what its replay brought back: PACK_FETCHES
/// ranged gets at once, each installed as it arrives.
fn fetch_replayed(disk: &Disk, t0: Instant, fetches: Vec<fpac_store::Fetch>) {
    let n = fetches.len();
    let installed = std::sync::atomic::AtomicU32::new(0);
    pool(fetches, PACK_FETCHES, |f| {
        let mut r = disk.remote();
        let mut window = vec![0u8; f.len];
        let got = r.get_range(&f.name, f.offset, &mut window);
        disk.give_back(r);
        if let Ok(Some(k)) = got {
            let mut g = disk.inner.lock().unwrap();
            let ok = {
                let disk::Inner { store, cache } = &mut *g;
                store.install(cache, &f, &window[..k], &mut vec![0u8; EXTENT_BYTES as usize])
            };
            if ok.is_ok() {
                installed.fetch_add(1, Ordering::Relaxed);
            }
            let _ = disk.took(&mut g, f.extents(), Taken::Ahead);
        }
        disk.arrived(f.extents());
    });
    event(t0, "replay-fetched", json!({ "fetches": n, "installed": installed.into_inner() }));
}

/// The daemon's CPU time so far, user and system (ms): with the bytes
/// shipped, what a sealed disk costs per GB (docs/encryption.md).
fn cpu_ms() -> serde_json::Value {
    // SAFETY: getrusage fills the struct it is given.
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) } != 0 {
        return serde_json::Value::Null;
    }
    let ms = |t: libc::timeval| t.tv_sec as f64 * 1000.0 + t.tv_usec as f64 / 1000.0;
    json!({ "user": ms(u.ru_utime), "system": ms(u.ru_stime) })
}

fn status_writer(state: PathBuf, t0: Instant) -> impl Fn(&Disk, &Progress) {
    move |disk: &Disk, p: &Progress| {
        let (dirty, shipping, epoch) = {
            let g = disk.inner.lock().unwrap();
            (g.store.dirty_extents(), g.store.shipping(), g.store.epoch())
        };
        let s = json!({
            "epoch": epoch, "up_ms": t0.elapsed().as_millis() as u64, "dirty_extents": dirty, "shipping_segments": shipping,
            "cuts": p.cuts.load(Ordering::Relaxed), "segments": p.segments.load(Ordering::Relaxed), "bytes_shipped": p.bytes.load(Ordering::Relaxed),
            "checkpoints": p.checkpoints.load(Ordering::Relaxed), "shipping_behind": p.behind.load(Ordering::Relaxed), "durable_ms": p.durable_ms.load(Ordering::SeqCst), "head_posted": p.head_posted.load(Ordering::SeqCst),
            "unshipped_extents": disk.inner.lock().unwrap().store.unshipped_extents(), "planned_segments": disk.inner.lock().unwrap().store.planned(), "misses": disk.stats.misses.load(Ordering::Relaxed), "pack_waits": disk.stats.pack_waits.load(Ordering::Relaxed), "page_loads": disk.stats.page_loads.load(Ordering::Relaxed), "ahead_windows": disk.stats.ahead_windows.load(Ordering::Relaxed), "ahead_extents": disk.stats.ahead_extents.load(Ordering::Relaxed), "ahead_waits": disk.stats.ahead_waits.load(Ordering::Relaxed), "pages_unloaded": disk.inner.lock().unwrap().store.pages_unloaded(), "evictions": disk.stats.evictions.load(Ordering::Relaxed), "room_evictions": disk.stats.room_evictions.load(Ordering::Relaxed), "cache_bound_extents": disk.cache_bound(), "write_errors": disk.stats.write_errors.load(Ordering::Relaxed), "no_space_errors": disk.stats.no_space_errors.load(Ordering::Relaxed), "cached_extents": disk.inner.lock().unwrap().store.cached_extents(), "fetch_retries": disk.stats.fetch_retries.load(Ordering::Relaxed),
            "read_errors": disk.stats.read_errors.load(Ordering::Relaxed), "full_waits": disk.stats.full_waits.load(Ordering::Relaxed),
            "syncs": disk.stats.syncs.load(Ordering::Relaxed), "cpu_ms": cpu_ms(),
            "lock_waits_over_1ms": disk.stats.lock_waits_over_1ms.load(Ordering::Relaxed), "lock_wait_max_us": disk.stats.lock_wait_max_us.load(Ordering::Relaxed),
            "fenced": disk.fenced.load(Ordering::SeqCst), "now_ms": flush::now_ms(),
        });
        let tmp = state.join("status.json.tmp");
        if std::fs::write(&tmp, s.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, state.join("status.json"));
        }
    }
}

/// The cache's bound (docs/design.md, The cache): what the cache file's
/// disk has free at the mount (`cache_bound_for`).
fn cache_bound(cache_path: &Path, volume: u64, asked: Option<u64>, unshipped: u64) -> Result<u64, String> {
    let free = disk_free(cache_path).map_err(|e| format!("the cache's disk: {e}"))?;
    cache_bound_for(free, volume, asked, unshipped)
}

/// The cache's bound for `free` bytes free on its disk: less the shadow
/// file's worst case (the mount's unshipped budget, `unshipped`) and
/// CACHE_DISK_HEADROOM_BYTES, and at most the volume. `--cache-max`
/// (`asked`) may only lower it. A disk with less room than twice the
/// unshipped budget is refused: writes there could fill it. A lower
/// budget (`--unshipped-max`) asks that much less room.
fn cache_bound_for(free: u64, volume: u64, asked: Option<u64>, unshipped: u64) -> Result<u64, String> {
    let bound = free.saturating_sub(unshipped + CACHE_DISK_HEADROOM_BYTES).min(volume);
    if bound < 2 * unshipped && asked.is_none() {
        return Err(format!("the cache's disk has {free} bytes free: the cache needs {} at least", 3 * unshipped + CACHE_DISK_HEADROOM_BYTES));
    }
    Ok(asked.map_or(bound, |a| a.min(bound)) / EXTENT_BYTES as u64 * EXTENT_BYTES as u64)
}

/// The free room, in bytes, of the disk that holds `file` (statvfs: what
/// an unprivileged writer may still take).
fn disk_free(file: &Path) -> std::io::Result<u64> {
    let dir = file.parent().unwrap_or(Path::new("/"));
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: statvfs fills the struct it is given, for a NUL-ended path.
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut v) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(v.f_bavail.saturating_mul(v.f_frsize))
}

/// Gives room back (docs/design.md, The cache): each ROOM_MS, the cache's
/// disk's free room sets the cache's bound (`Disk::give_room`), until the
/// mount ends. An error reading the room or dropping an extent is
/// logged, and the bound stays.
fn room_watcher(disk: Arc<Disk>, cache_path: PathBuf, t0: Instant) {
    let mut last = disk.cache_bound();
    // Unbounded on purpose: the life of the mount, until a stop.
    while !disk.stopping() {
        std::thread::sleep(Duration::from_millis(ROOM_MS));
        let r = disk_free(&cache_path).map_err(|e| e.to_string()).and_then(|free| disk.give_room(free).map(|b| (free, b)).map_err(|e| e.to_string()));
        match r {
            // a change of a GiB or more, logged
            Ok((free, bound)) if bound.abs_diff(last) >= (1 << 30) / EXTENT_BYTES as usize => {
                event(t0, "cache-room", json!({ "free_bytes": free, "bound_bytes": bound as u64 * EXTENT_BYTES as u64 }));
                last = bound;
            }
            Ok(_) => {}
            Err(e) => event(t0, "cache-room", json!({ "error": e })),
        }
    }
}

/// `remote`: the host and port it reaches the remote by.
fn mount(dir: &Path, remote: (&str, u16), state: &Path, cache_path: &Path, (cache_max, unshipped_max): (Option<u64>, Option<u64>), key: Option<[u8; 32]>, read_only: bool) -> Result<(), String> {
    let (host, port) = remote;
    let t0 = Instant::now();
    let signals = block_signals();
    let locked = lock_memory();
    let writeback = ["dirty_expire_centisecs", "dirty_writeback_centisecs"]
        .iter()
        .zip([DIRTY_EXPIRE_CENTISECS, DIRTY_WRITEBACK_CENTISECS])
        .all(|(k, v)| std::fs::write(format!("/proc/sys/vm/{k}"), v).is_ok());
    std::fs::create_dir_all(state).map_err(|e| format!("{}: {e}", state.display()))?;
    if let Some(parent) = cache_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // before the cache or the FUSE file is touched
    let _claim = claim(state, cache_path)?;
    let Opened { mut store, volume, disk: disk_name, fresh, packs, rounds } = open_store(host, port, key)?;
    // a read-only mount writes nothing: none of its cache's disk is held
    // for unshipped writes, so it asks the least room (one cut's budget)
    let unshipped_max = unshipped_max.or(read_only.then_some(fpac_format::limits::UNSHIPPED_BYTES_MIN));
    if let Some(bytes) = unshipped_max {
        store.set_unshipped_max(bytes);
    }
    let store_unshipped = store.unshipped_max_bytes();
    event(t0, "opened", json!({ "disk": disk_name, "epoch": store.epoch(), "volume_bytes": volume, "new": fresh, "replayed": store.opened().replayed, "extents_mapped": store.opened().extents_mapped, "pages": store.opened().pages, "rounds": rounds, "memory_locked": locked, "writeback_set": writeback, "sealed": store.sealed(), "read_only": read_only, "unshipped_max_bytes": store_unshipped }));
    if read_only && fresh {
        return Err("a read-only mount of a disk with nothing shipped".into());
    }
    if !read_only {
        store.record_boot();
    }
    // a sealed disk's cache holds only ciphertext: the host's disk is not
    // trusted (docs/encryption.md)
    let cache_seal = key.map(|k| (Arc::new(fpac_format::Sealer::new(&k, &disk_name)), store.epoch()));
    let cache = FileCache::create(cache_path, volume, cache_seal).map_err(|e| format!("the cache file: {e}"))?;
    let bound = cache_bound(cache_path, volume, cache_max, store_unshipped)?;
    event(t0, "cache", json!({ "bound_bytes": bound, "asked_bytes": cache_max }));
    let disk = Arc::new(Disk::new(store, cache, host, port, bound).map_err(|e| format!("the cache file: {e}"))?);
    disk.read_only.store(read_only, Ordering::SeqCst);
    disk.set_me();
    let progress = Arc::new(Progress::default());
    // the pack's head before the mount; the rest of it beside the mount
    // after a crash: the newest extents the replay brought back, beside
    // the mount (ext4's recovery reads them)
    let replay = disk.inner.lock().unwrap().store.replay_fetches();
    if !replay.is_empty() {
        disk.expect_pack(replay.iter().flat_map(|f| f.extents().collect::<Vec<_>>()).map(|e| (e, usize::MAX)));
        let d = disk.clone();
        std::thread::spawn(move || fetch_replayed(&d, t0, replay));
    }
    for (kind, name, pr, head) in packs {
        if let Some((v, from)) = pack_header(&disk, t0, kind, name, pr, head) {
            let d = disk.clone();
            std::thread::spawn(move || fetch_pack(&d, t0, kind, v, from));
        }
    }
    // a read-only mount ships nothing and posts no head: no flusher
    let flusher = (!read_only).then(|| {
        let (d, p, w) = (disk.clone(), progress.clone(), status_writer(state.to_path_buf(), t0));
        std::thread::spawn(move || flush::run(d, p, w))
    });
    {
        let (d, c) = (disk.clone(), cache_path.to_path_buf());
        std::thread::spawn(move || room_watcher(d, c, t0));
    }
    if !read_only {
        let d = disk.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(BOOT_RECORD_MS));
            d.inner.lock().unwrap().store.stop_boot();
        });
    }
    let fuse_dir = state.join("fuse");
    std::fs::create_dir_all(&fuse_dir).map_err(|e| e.to_string())?;
    let backing: Arc<dyn Backing> = disk.clone();
    let fuse = FuseMount::mount(&fuse_dir, File::new(volume), backing).map_err(|e| e.to_string())?;
    event(t0, "fuse", json!({ "io_flusher": fuse.io_flusher }));
    let lo = Loop::attach(&fuse.path(), true, read_only).map_err(|e| e.to_string())?;
    event(t0, "loop", json!({ "device": lo.path, "direct_io": lo.direct_io }));
    if read_only {
        // refused (its ext4 needs its journal replayed): nothing left mounted
        if let Err(e) = linux::mount_ext4_read_only(&lo.path, dir) {
            let _ = lo.detach();
            let _ = fuse.unmount();
            return Err(e.to_string());
        }
    } else {
        if fresh {
            linux::mkfs_ext4(&lo.path).map_err(|e| e.to_string())?;
            event(t0, "mkfs", json!({}));
        }
        linux::mount_ext4(&lo.path, dir).map_err(|e| e.to_string())?;
    }
    event(t0, "mounted", json!({ "dir": dir, "misses": disk.stats.misses.load(Ordering::Relaxed), "pack_waits": disk.stats.pack_waits.load(Ordering::Relaxed), "waited_at": *disk.waited.lock().unwrap() }));
    // until SIGTERM or SIGINT
    let mut sig: libc::c_int = 0;
    // SAFETY: sigwait on the set this thread blocked.
    unsafe { libc::sigwait(&signals, &mut sig) };
    event(t0, "signal", json!({ "signal": sig }));
    let unmounted = linux::umount(dir, Duration::from_millis(UMOUNT_MS_MAX));
    let ok = unmounted.is_ok();
    event(t0, "ext4-unmounted", json!({ "ok": ok, "error": unmounted.err().map(|e| e.to_string()) }));
    if ok {
        let _ = lo.detach();
    } else {
        let frozen = linux::freeze(dir);
        event(t0, "ext4-frozen", json!({ "ok": frozen.is_ok(), "error": frozen.err().map(|e| e.to_string()) }));
    }
    let Some(flusher) = flusher else {
        // read-only: nothing to ship, nothing posted
        assert!(read_only, "only a read-only mount runs no flusher");
        if ok {
            let _ = fuse.unmount();
        }
        event(t0, "exit", json!({ "read_only": true }));
        return if ok { Ok(()) } else { Err("its ext4 would not unmount".into()) };
    };
    disk.stop_flusher();
    let _ = flusher.join();
    let last = flush::last(&disk, &progress).map_err(|e| e.to_string());
    status_writer(state.to_path_buf(), t0)(&disk, &progress);
    event(t0, "flushed", json!({ "last": last.as_ref().ok(), "error": last.as_ref().err() }));
    if ok {
        let _ = fuse.unmount();
    }
    event(t0, "exit", json!({}));
    last.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use fpac_device::serve::Backing;
    use fpac_format::limits::PAGE_EXTENTS;
    use fpac_testkit::folder::{Folder, Listen};

    use super::*;

    const E: u64 = EXTENT_BYTES as u64;
    /// An extent in the disk's first map page, and two in its second.
    const IN_PAGE_0: u64 = 3;
    const IN_PAGE_1: u64 = PAGE_EXTENTS as u64 + 7;

    /// A life of the disk `folder` holds: its remote served on a port of
    /// this host, its store opened, its disk over a cache in `dir`, and
    /// the segments its open replayed.
    fn life(folder: Folder, dir: &Path) -> (Arc<Folder>, Arc<Disk>, u32) {
        let running = folder.start(Listen::Tcp(std::net::TcpListener::bind("127.0.0.1:0").unwrap()));
        let port = running.port.expect("a TCP port");
        let Opened { store, volume, .. } = open_store("127.0.0.1", port, None).unwrap();
        let replayed = store.opened().replayed;
        let cache = FileCache::create(&dir.join(format!("cache-e{}", store.epoch())), volume, None).unwrap();
        let disk = Arc::new(Disk::new(store, cache, "127.0.0.1", port, volume).unwrap());
        disk.set_me();
        (running.folder, disk, replayed)
    }

    fn write(disk: &Disk, extent: u64, byte: u8) {
        disk.write_at(extent * E, &vec![byte; E as usize]).unwrap();
    }

    fn read(disk: &Disk, extent: u64) -> u8 {
        let mut b = vec![0u8; E as usize];
        disk.read_at(extent * E, &mut b).unwrap();
        assert!(b.iter().all(|x| *x == b[0]), "extent {extent} reads as one write");
        b[0]
    }

    /// Goal: a mount's room rule (`cache_bound_for`) asks for its own
    /// unshipped budget: with the format's 4 GiB a cache's disk needs 14 GiB
    /// free (three budgets and the headroom), with a lowered one
    /// (`--unshipped-max`) that much less, and with less it is refused;
    /// `--cache-max` lowers the bound and skips the floor, as before.
    #[test]
    fn a_lower_unshipped_budget_asks_less_room() {
        use fpac_format::limits::{UNSHIPPED_BYTES_MAX, UNSHIPPED_BYTES_MIN};
        let gib = 1u64 << 30;
        let volume = 20 * gib;
        let full = 3 * UNSHIPPED_BYTES_MAX + CACHE_DISK_HEADROOM_BYTES;
        assert_eq!(cache_bound_for(full, volume, None, UNSHIPPED_BYTES_MAX), Ok(2 * UNSHIPPED_BYTES_MAX));
        assert!(cache_bound_for(full - gib, volume, None, UNSHIPPED_BYTES_MAX).unwrap_err().contains("at least"));
        // 512 MiB unshipped: 3.5 GiB free is enough, where 14 GiB was asked
        let low = 512 << 20;
        let low_full = 3 * low + CACHE_DISK_HEADROOM_BYTES;
        assert_eq!(cache_bound_for(low_full, volume, None, low), Ok(2 * low));
        assert!(cache_bound_for(low_full, volume, None, UNSHIPPED_BYTES_MAX).is_err(), "the format's budget, the same room: refused");
        assert!(cache_bound_for(low_full - gib, volume, None, low).is_err());
        assert_eq!(cache_bound_for(low_full, volume, Some(gib / 2), low), Ok(gib / 2), "--cache-max lowers it");
        // the flag's range: one cut to the format's
        assert_eq!(unshipped_budget(&UNSHIPPED_BYTES_MIN.to_string()), Ok(UNSHIPPED_BYTES_MIN));
        assert_eq!(unshipped_budget(&UNSHIPPED_BYTES_MAX.to_string()), Ok(UNSHIPPED_BYTES_MAX));
        for bad in [(UNSHIPPED_BYTES_MIN - 1).to_string(), (UNSHIPPED_BYTES_MAX + 1).to_string(), "512M".into(), String::new()] {
            assert!(unshipped_budget(&bad).is_err(), "{bad:?}");
        }
        // as a mount reads its arguments: absent is the format's, named
        // with no value is refused (Codex)
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(unshipped_flag(&args(&["fpac", "mount", "--dir", "/data"])), Ok(None));
        assert_eq!(unshipped_flag(&args(&["fpac", "mount", "--unshipped-max", "268435456"])), Ok(Some(256 << 20)));
        assert!(unshipped_flag(&args(&["fpac", "mount", "--dir", "/data", "--unshipped-max"])).is_err(), "no value: refused");
    }

    /// Goal (Codex on v0.1.2): a mount that names a state directory or a
    /// cache a running mount holds, the cache by a link too, is refused
    /// before it touches either, the held cache's bytes left as they were;
    /// once the first is gone, they are free. Method: claims in one process (an `flock` held by
    /// one open file refuses another's).
    #[test]
    fn a_mount_never_takes_another_mounts_state_or_cache() {
        let dir = std::env::temp_dir().join(format!("fpac-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (state, other_state) = (dir.join("state"), dir.join("state-2"));
        for d in [&state, &other_state] {
            std::fs::create_dir_all(d).unwrap();
        }
        let cache = dir.join("cache");
        std::fs::write(&cache, b"unshipped").unwrap();
        let first = claim(&state, &cache).unwrap();
        let e = claim(&state, &dir.join("cache-2")).err().expect("the same state directory is refused");
        assert!(e.contains("the state directory is another mount's"), "{e}");
        let e = claim(&other_state, &cache).err().expect("the same cache is refused");
        assert!(e.contains("the cache is another mount's"), "{e}");
        // a link to it names the same file (Codex on v0.1.2)
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&cache, &alias).unwrap();
        let e = claim(&other_state, &alias).err().expect("a link to the same cache is refused");
        assert!(e.contains("the cache is another mount's"), "{e}");
        assert_eq!(std::fs::read(&cache).unwrap(), b"unshipped", "a refused claim touches no cache");
        drop(first);
        claim(&state, &cache).expect("free once the first mount is gone");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_read_only_disk_reads_what_its_head_holds_and_refuses_every_write() {
        use fpac_device::serve::BackingError;
        let dir = std::env::temp_dir().join(format!("fpac-read-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (first, disk, _) = life(Folder::new(&dir, "disk", 1), &dir);
        write(&disk, IN_PAGE_0, 0xa1);
        write(&disk, IN_PAGE_1, 0xa2);
        flush::last(&disk, &Progress::default()).unwrap();
        let (second, disk, _) = life(first.next_life(2), &dir);
        disk.read_only.store(true, Ordering::SeqCst);
        let head = *second.head.lock().unwrap();
        assert!(head.is_some_and(|h| h.epoch == 1 && h.clean), "the first life slept clean");
        assert_eq!((read(&disk, IN_PAGE_0), read(&disk, IN_PAGE_1)), (0xa1, 0xa2), "it reads what the head holds");
        assert!(matches!(disk.write_at(IN_PAGE_0 * E, &vec![0xee; E as usize]), Err(BackingError::ReadOnly)), "a write is refused");
        assert!(matches!(disk.punch(IN_PAGE_1 * E, E), Err(BackingError::ReadOnly)), "a punch is refused");
        // nothing changed: the extents read as before, the head is the
        // first life's, and nothing was put under the read's own life
        assert_eq!((read(&disk, IN_PAGE_0), read(&disk, IN_PAGE_1)), (0xa1, 0xa2));
        assert_eq!(*second.head.lock().unwrap(), head, "no head posted");
        assert!(std::fs::read_dir(dir.join("disk").join("e2")).map_or(true, |mut d| d.next().is_none()), "nothing put under its life");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two lives: the first writes in both pages and sleeps clean, its
    /// pack empty; the second opens with neither page loaded and writes in
    /// the second,
    /// which its sleep's checkpoint must load. Answers the second life,
    /// its first segments landed (as its last turn begins), and the dir.
    fn second_life(name: &str) -> (std::path::PathBuf, Arc<Folder>, Arc<Disk>, Progress) {
        let dir = std::env::temp_dir().join(format!("fpac-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (first, disk, _) = life(Folder::new(&dir, "disk", 1), &dir);
        write(&disk, IN_PAGE_0, 0xa1);
        write(&disk, IN_PAGE_1, 0xa2);
        // landed, then dropped from the cache (as a bounded cache drops
        // them), so the sleep packs neither: a pack's pages are the next
        // open's (FIN-933), and this second life must open with none
        let p = Progress::default();
        flush::first_head(&disk, &p).unwrap();
        flush::flush_once(&disk, &p).unwrap();
        {
            let mut g = disk.inner.lock().unwrap();
            let crate::disk::Inner { store, cache } = &mut *g;
            for e in [IN_PAGE_0, IN_PAGE_1] {
                assert!(store.evict(cache, e).unwrap(), "extent {e} is clean");
            }
        }
        flush::last(&disk, &p).unwrap();
        assert!(first.head.lock().unwrap().is_some_and(|h| h.clean), "the first life slept clean");
        let (second, disk, _) = life(first.next_life(2), &dir);
        write(&disk, IN_PAGE_1, 0xb2);
        write(&disk, IN_PAGE_1 + 1, 0xb3);
        let p = Progress::default();
        flush::first_head(&disk, &p).unwrap();
        flush::flush_once(&disk, &p).unwrap();
        // else this proves nothing: its sleep's checkpoint loads a page
        let needs = disk.inner.lock().unwrap().store.checkpoint_needs(true);
        assert!(!needs.is_empty(), "the second life's sleep must load a page it never read");
        (dir, second, disk, p)
    }

    /// The third life: what it replayed, and each extent as it reads.
    fn third_life(dir: &Path, second: &Folder) -> (u32, [u8; 3]) {
        let (_, disk, replayed) = life(second.next_life(3), dir);
        (replayed, [read(&disk, IN_PAGE_0), read(&disk, IN_PAGE_1), read(&disk, IN_PAGE_1 + 1)])
    }

    #[test]
    fn a_sleep_whose_page_loads_are_refused_asks_again_and_sleeps_clean() {
        let (dir, second, disk, p) = second_life("sleep-loads");
        // one refusal more than a periodic checkpoint's tries (v0.1.0's
        // sleep gave up there), then the store answers
        let refused = flush::PAGE_TRIES + 1;
        second.faults.unavailable_page_gets.store(refused, Ordering::SeqCst);
        let last = flush::last(&disk, &p);
        assert!(last.is_ok(), "the sleep waits for its page loads: {last:?}");
        assert_eq!(second.faults.unavailable_page_gets.load(Ordering::SeqCst), 0, "every refusal was asked through");
        assert!(second.head.lock().unwrap().is_some_and(|h| h.epoch == 2 && h.clean), "its head is clean");
        // the next life replays nothing, and reads every write
        assert_eq!(third_life(&dir, &second), (0, [0xa1, 0xb2, 0xb3]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_read_asks_again_for_a_page_that_came_back_damaged() {
        let (dir, second, disk, _) = second_life("read-damaged");
        // the second life never read the first page: this read loads it,
        // and its first answer is damaged
        second.faults.damage_page_gets.store(1, Ordering::SeqCst);
        assert_eq!(read(&disk, IN_PAGE_0), 0xa1, "the read asks again and reads the first life's write");
        assert_eq!(second.faults.damage_page_gets.load(Ordering::SeqCst), 0, "else this proves nothing: the page came back damaged once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sleep_whose_page_is_refused_for_good_fails_at_once_and_a_crash_open_keeps_every_write() {
        let (dir, second, disk, p) = second_life("sleep-refused");
        // the store refuses the page as asked (a 4xx), every time: a call
        // never tried again, unlike a remote that is down
        second.faults.refuse_page_gets.store(u32::MAX, Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let d = disk.clone();
        std::thread::spawn(move || {
            let _ = tx.send(flush::last(&d, &p));
        });
        // bounded: a sleep that asked a refusal again would never end
        let last = rx.recv_timeout(Duration::from_secs(10)).expect("the sleep ends: a refusal is not asked again");
        assert!(matches!(&last, Err(StoreError::Refused(_))), "its error: {last:?}");
        assert_eq!(second.faults.refuse_page_gets.load(Ordering::SeqCst), u32::MAX - 1, "asked once: a refusal is not asked again");
        assert!(second.head.lock().unwrap().is_some_and(|h| h.epoch == 2 && !h.clean), "its head is not clean");
        // every write landed before the checkpoint: the next life replays it
        let (replayed, read) = third_life(&dir, &second);
        assert!(replayed > 0, "a head not clean is replayed");
        assert_eq!(read, [0xa1, 0xb2, 0xb3]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
