//! Restores: what a wake reads, after any history of lives.
//!
//! The input is a run of operations over a few lives of one disk: writes
//! (whole and partial), discards, reads, cuts, segments built while writes
//! go on and landed in any order, periodic checkpoints (each with its
//! crash pack), evictions, the boot's end, clean sleeps, crashes anywhere,
//! and the platform's cleaner (`clean::compact`), itself stopped after any
//! of its remote calls. Every wake installs its packs as a mount does
//! (the boot pack's head first, then the crash pack's, then the rest), and
//! a model kept apart from the store says what each extent must hold.
//!
//! Invariants:
//! - every read, in a life and at every wake, is the extent as last
//!   written, as of the last cut whose segments (and every earlier cut's)
//!   all reached the store: an acknowledged write is never lost, and
//!   nothing unacknowledged appears torn (a cut is whole or absent);
//! - a cleaner, stopped anywhere or not, changes no extent;
//! - the head only ever moves by the platform's rules.
//!
//! The simulator (`crates/store/tests/sim.rs`) runs the same rules from
//! seeds; this lets libFuzzer steer the history instead. Checked against
//! v0.1.2's FIN-933 (a wake took a pack's older copy): found in seconds.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use arbitrary::{Arbitrary, Unstructured};
use fpac_format::limits::{EXTENT_BYTES, PAGE_EXTENTS};
use fpac_format::{self as format, SegId};
use fpac_remote::{Put, RemoteError};
use fpac_store::head::{decide, Decision};
use fpac_store::{clean, Building, CacheGate, Head, Kind, MemCache, OpenInfo, Outgoing, RemoteGate, Store, StoreError};
use libfuzzer_sys::fuzz_target;

const EXT: usize = EXTENT_BYTES as usize;
/// Four map pages, so which pages an open loads matters.
const PAGES: u64 = 4;
const VOLUME: u64 = PAGES * PAGE_EXTENTS as u64 * EXTENT_BYTES as u64;
const LIVES_MAX: u64 = 10;
const OPS_MAX: usize = 300;

/// The extents a run touches: eight on each page, a few adjacent (so a
/// fetch's read-ahead and a segment's runs come up).
fn extent(i: u8) -> u64 {
    let page = u64::from(i % PAGES as u8);
    let slot = u64::from(i / PAGES as u8 % 8);
    page * u64::from(PAGE_EXTENTS) + if slot < 4 { slot } else { 100 + slot * 37 }
}

fn content(tag: u64) -> Vec<u8> {
    let mut v = vec![0u8; EXT];
    let mut x = tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for c in v.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        c.copy_from_slice(&x.to_le_bytes());
    }
    v
}

#[derive(Debug, Arbitrary)]
enum Op {
    Write { e: u8, partial: Option<(u16, u8)> },
    Punch { e: u8 },
    Read { e: u8 },
    Cut,
    /// Take the next planned segment to build; its bytes are read later.
    BuildTake,
    /// Build the segment taken (or the next), from the cache as it is now.
    Build,
    Land { pick: u8 },
    Checkpoint,
    Evict { e: u8 },
    StopBoot,
    /// The life ends here, as a kill ends it.
    Crash,
    /// Everything lands, the pack, a checkpoint, the clean head.
    Sleep,
    /// The life crashes, then the platform's cleaner runs, stopped after
    /// `stop` of its remote calls (never, when None).
    Compact { stop: Option<u8> },
}

#[derive(Default)]
struct Mem {
    objects: BTreeMap<String, Vec<u8>>,
    /// Remote calls left before the gate stops answering (a cleaner's
    /// crash); None: never.
    left: Option<u64>,
}

impl Mem {
    fn take(&mut self) -> Result<(), RemoteError> {
        match &mut self.left {
            Some(0) => Err(RemoteError::Unavailable("stopped".into())),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

impl RemoteGate for Mem {
    fn get_range(&mut self, name: &str, offset: u64, buf: &mut [u8]) -> Result<Option<usize>, RemoteError> {
        self.take()?;
        let Some(o) = self.objects.get(name) else { return Ok(None) };
        let at = offset as usize;
        if at >= o.len() {
            return Err(RemoteError::Refused { status: 416, detail: String::new() });
        }
        let n = buf.len().min(o.len() - at);
        buf[..n].copy_from_slice(&o[at..at + n]);
        Ok(Some(n))
    }
    fn get(&mut self, name: &str, sink: &mut dyn FnMut(&[u8])) -> Result<Option<u64>, RemoteError> {
        self.take()?;
        Ok(self.objects.get(name).map(|o| {
            sink(o);
            o.len() as u64
        }))
    }
    fn put(&mut self, name: &str, body: &[u8]) -> Result<Put, RemoteError> {
        self.take()?;
        Ok(match self.objects.get(name) {
            Some(o) if o == body => Put::Same,
            Some(o) => Put::Conflict { sha256: format::sha256(o) },
            None => {
                self.objects.insert(name.to_string(), body.to_vec());
                Put::Created
            }
        })
    }
}

/// The platform: the head, moved only by `decide`.
struct Platform {
    head: Option<Head>,
    running: u64,
}

impl Platform {
    fn post(&mut self, h: &Head) -> bool {
        match decide(self.head.as_ref(), self.running, h) {
            Decision::Take => {
                self.head = Some(*h);
                true
            }
            Decision::Same => true,
            Decision::Refuse(why) => panic!("the platform refused a head: {why}"),
        }
    }
}

/// The model: what each extent holds now, what the life opened to, and
/// each cut it took (its segments' names and the extents' bytes then).
struct Model {
    live: BTreeMap<u64, Vec<u8>>,
    opened: BTreeMap<u64, Vec<u8>>,
    head_posted: bool,
    cuts: Vec<(Vec<String>, BTreeMap<u64, Vec<u8>>)>,
    landed: BTreeSet<String>,
}

impl Model {
    fn get(&self, e: u64) -> Vec<u8> {
        self.live.get(&e).cloned().unwrap_or_else(|| vec![0u8; EXT])
    }

    /// What the next life must open to.
    fn after(&self, remote: &Mem) -> BTreeMap<u64, Vec<u8>> {
        let mut s = self.opened.clone();
        if !self.head_posted {
            return s;
        }
        let acked = self.cuts.iter().take_while(|(n, _)| n.iter().all(|x| self.landed.contains(x))).count();
        let mut complete = 0;
        for (names, shipped) in &self.cuts {
            if !names.iter().all(|n| remote.objects.contains_key(n)) {
                break;
            }
            s.extend(shipped.iter().map(|(e, b)| (*e, b.clone())));
            complete += 1;
        }
        assert!(complete >= acked, "an acknowledged cut is not in the store");
        s
    }
}

fn ship_all(r: &mut Mem, out: &[Outgoing]) {
    for o in out {
        match r.put(&o.name, &o.body).unwrap() {
            Put::Created | Put::Same => {}
            Put::Conflict { .. } => panic!("{}: another writer", o.name),
        }
    }
}

struct Life {
    store: Store,
    cache: MemCache,
    model: Model,
    in_flight: Vec<Outgoing>,
    building: Option<Building>,
}

impl Life {
    fn read_check(&mut self, r: &mut Mem, e: u64, when: &str) {
        let mut buf = vec![0u8; EXT];
        self.store.read(r, &mut self.cache, e, &mut buf).unwrap_or_else(|err| panic!("{when}: extent {e}: {err}"));
        assert!(buf == self.model.get(e), "{when}: extent {e} reads other bytes than were last written");
    }

    fn cut(&mut self) {
        let planned = self.store.cut().unwrap();
        if planned.is_empty() {
            return;
        }
        let mut shipped = BTreeMap::new();
        let mut names = Vec::new();
        for (seq, extents) in &planned {
            names.push(format::segment_name(SegId { epoch: self.store.epoch(), seq: *seq }));
            for e in extents {
                shipped.insert(*e, self.model.get(*e));
            }
        }
        self.model.cuts.push((names, shipped));
    }

    fn build(&mut self) -> bool {
        let Some(b) = self.building.take().or_else(|| self.store.build_take().unwrap()) else { return false };
        let mut bytes = vec![vec![0u8; EXT]; b.extents().len()];
        for (&e, buf) in b.extents().iter().zip(bytes.iter_mut()) {
            self.cache.read(e, buf).unwrap();
        }
        self.store.build_resolve(&mut self.cache, &b, &mut bytes).unwrap();
        let body = b.encode(&bytes);
        self.in_flight.push(self.store.build_done(b, body));
        true
    }

    fn land(&mut self, r: &mut Mem, pick: usize) {
        if self.in_flight.is_empty() && !self.build() {
            return;
        }
        let o = self.in_flight.remove(pick % self.in_flight.len());
        ship_all(r, std::slice::from_ref(&o));
        let Kind::Segment(seq) = o.kind else { unreachable!() };
        self.store.landed(seq);
        self.model.landed.insert(o.name);
    }

    fn checkpoint(&mut self, r: &mut Mem, p: &mut Platform, sleep: bool) {
        if !self.store.checkpoint_due() {
            return;
        }
        if !sleep {
            if let Some(c) = self.store.crash_pack(&mut self.cache).unwrap() {
                ship_all(r, std::slice::from_ref(&c));
                let Kind::CrashPack(pr) = c.kind else { unreachable!() };
                self.store.crash_pack_landed(pr);
            }
        }
        for pr in self.store.checkpoint_needs(sleep) {
            let body = r.objects[&fpac_store::page_name(&pr)].clone();
            self.store.install_page(pr, &body).unwrap();
        }
        let out = self.store.checkpoint();
        ship_all(r, &out);
        self.store.checkpoint_landed(&out);
        let Some(Kind::Checkpoint(cr)) = out.last().map(|o| o.kind) else { unreachable!() };
        assert!(p.post(&Head { epoch: self.store.epoch(), checkpoint: Some(cr), clean: false }));
    }

    fn sleep(&mut self, r: &mut Mem, p: &mut Platform) {
        self.cut();
        // Bounded by the segments planned and in flight.
        while self.build() {}
        while !self.in_flight.is_empty() {
            self.land(r, 0);
        }
        self.store.stop_boot();
        if let Some(o) = self.store.pack(&mut self.cache).unwrap() {
            ship_all(r, std::slice::from_ref(&o));
            let Kind::Pack(pr) = o.kind else { unreachable!() };
            self.store.pack_landed(pr);
        }
        self.checkpoint(r, p, true);
        assert!(p.post(&self.store.clean_head()));
    }
}

/// A wake: the open, then the packs as a mount installs them, then every
/// extent the run touches read and checked.
fn wake(r: &mut Mem, p: &mut Platform, epoch: u64, expected: BTreeMap<u64, Vec<u8>>) -> Life {
    p.running = epoch;
    let mut store = Store::open(r, &OpenInfo { epoch, volume_bytes: VOLUME, head: p.head, seal: None }).unwrap_or_else(|e| panic!("life {epoch} does not open: {e}"));
    let mut cache = MemCache::default();
    let packs: Vec<_> = [store.pack_to_fetch(), store.crash_pack_to_fetch()].into_iter().flatten().collect();
    for (name, pr) in packs {
        let mut head = vec![0u8; fpac_store::pack_head_fetch_bytes(false)];
        let n = r.get_range(&name, 0, &mut head).unwrap().expect("a pack its checkpoint names");
        let v = store.pack_header(&name, &pr, &head[..n]).unwrap();
        let (at, stride) = (v.images_at as usize, v.stride as usize);
        let held = (n.saturating_sub(at) / stride).min(v.header.entries.len());
        store.pack_install(&mut cache, &v, v.images_at, &head[at..at + held * stride]).unwrap();
        for (off, len) in Store::pack_ranges(&v, held as u64, 3 * EXTENT_BYTES as u64) {
            let mut b = vec![0u8; len as usize];
            let got = r.get_range(&name, off, &mut b).unwrap().unwrap();
            store.pack_install(&mut cache, &v, off, &b[..got - got % stride]).unwrap();
        }
    }
    store.record_boot();
    let model = Model { live: expected.clone(), opened: expected, head_posted: false, cuts: Vec::new(), landed: BTreeSet::new() };
    let mut life = Life { store, cache, model, in_flight: Vec::new(), building: None };
    life.store.stop_boot();
    // every extent the run may touch (extent() has 32 values)
    for i in 0..32u8 {
        life.read_check(r, extent(i), &format!("the wake of life {epoch}"));
    }
    life.store.record_boot();
    let (out, head) = life.store.prepare_head();
    ship_all(r, &out);
    if !out.is_empty() {
        life.store.checkpoint_landed(&out);
    }
    assert!(p.post(&head));
    life.store.head_posted();
    life.model.head_posted = true;
    life
}

fn segment_sizes(r: &Mem) -> BTreeMap<SegId, u64> {
    r.objects
        .iter()
        .filter_map(|(n, b)| {
            let (e, rest) = n.strip_prefix('e')?.split_once('/')?;
            Some((SegId { epoch: e.parse().ok()?, seq: rest.strip_prefix('s')?.parse().ok()? }, b.len() as u64))
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(ops) = u.arbitrary::<Vec<Op>>() else { return };
    let mut r = Mem::default();
    let mut p = Platform { head: None, running: 0 };
    let mut epoch = 1;
    let mut life = wake(&mut r, &mut p, epoch, BTreeMap::new());
    let mut tag = 0u64;
    for op in ops.into_iter().take(OPS_MAX) {
        tag += 1;
        let end = match op {
            Op::Write { e, partial } => {
                let e = extent(e);
                let data = content(tag);
                let (off, data) = match partial {
                    Some((off, len)) => {
                        let off = usize::from(off) % (EXT - 1);
                        let len = (usize::from(len) + 1).min(EXT - off);
                        (off, &data[..len])
                    }
                    None => (0, &data[..]),
                };
                match life.store.write(&mut r, &mut life.cache, e, off as u32, data) {
                    Ok(()) => {
                        let mut b = life.model.get(e);
                        b[off..off + data.len()].copy_from_slice(data);
                        life.model.live.insert(e, b);
                    }
                    Err(StoreError::Full(_)) => {}
                    Err(err) => panic!("a write: {err}"),
                }
                None
            }
            Op::Punch { e } => {
                let e = extent(e);
                match life.store.punch(&mut life.cache, e) {
                    Ok(()) => {
                        life.model.live.insert(e, vec![0u8; EXT]);
                    }
                    Err(StoreError::Full(_)) => {}
                    Err(err) => panic!("a punch: {err}"),
                }
                None
            }
            Op::Read { e } => {
                life.read_check(&mut r, extent(e), "a read");
                None
            }
            Op::Cut => {
                life.cut();
                None
            }
            Op::BuildTake => {
                if life.building.is_none() {
                    life.building = life.store.build_take().unwrap();
                }
                None
            }
            Op::Build => {
                life.build();
                None
            }
            Op::Land { pick } => {
                life.land(&mut r, usize::from(pick));
                None
            }
            Op::Checkpoint => {
                life.checkpoint(&mut r, &mut p, false);
                None
            }
            Op::Evict { e } => {
                life.store.evict(&mut life.cache, extent(e)).unwrap();
                None
            }
            Op::StopBoot => {
                life.store.stop_boot();
                None
            }
            Op::Crash => Some(None),
            Op::Sleep => {
                life.sleep(&mut r, &mut p);
                Some(None)
            }
            Op::Compact { stop } => Some(Some(stop)),
        };
        let Some(compact) = end else { continue };
        let expected = life.model.after(&r);
        drop(life);
        if epoch == LIVES_MAX {
            return;
        }
        if let Some(stop) = compact {
            // the platform's cleaner, a life of its own while the disk
            // sleeps: it changes no extent, stopped anywhere or not
            epoch += 1;
            p.running = epoch;
            let sizes = segment_sizes(&r);
            r.left = stop.map(u64::from);
            let info = OpenInfo { epoch, volume_bytes: VOLUME, head: p.head, seal: None };
            let _ = clean::compact(&mut r, &info, &sizes, clean::COMPACT_BYTES_MAX, |h| p.post(h));
            r.left = None;
        }
        epoch += 1;
        life = wake(&mut r, &mut p, epoch, expected);
    }
    // the run ends as a crash: one more wake checks it
    let expected = life.model.after(&r);
    drop(life);
    let _ = wake(&mut r, &mut p, epoch + 1, expected);
});
