//! The open of a damaged head: what a wake, a read-only mount (an open
//! and its reads, nothing shipped) and the cleaner do with objects that
//! are not what their writer put.
//!
//! A real disk is made once: a life writes across four map pages and
//! sleeps (a boot pack), the next rewrites some of it, takes a periodic
//! checkpoint (a crash pack), writes more (segments after it) and
//! crashes. Each run then changes one of its objects (bytes flipped, cut
//! short or grown), and may recompute its own seal and update what names
//! it (the checkpoint for a page or a pack, the platform's head for the
//! checkpoint), as a writer of that object could.
//!
//! Invariants:
//! - no damaged object panics the store: an open, a pack's install, a
//!   read, a later life's writes, checkpoint and sleep, and a cleaner each
//!   answer or refuse with a typed error;
//! - damage still under a seal or an extent's own sum never reaches a
//!   reader: whatever reads, reads the disk's own bytes (only placements
//!   made whole again, which are their writer's word, may move a read);
//! - a pack places nothing and is a copy the disk can do without: one
//!   damaged in any way, made whole again or not, changes no read and
//!   fails neither the open nor any read.

#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use fpac_format::limits::{EXTENT_BYTES, PAGE_EXTENTS};
use fpac_format::{self as format, SegId};
use fpac_remote::{Put, RemoteError};
use fpac_store::{clean, CacheGate, CheckpointRef, Head, Kind, MemCache, OpenInfo, Outgoing, RemoteGate, Store};
use libfuzzer_sys::fuzz_target;

const EXT: usize = EXTENT_BYTES as usize;
const VOLUME: u64 = 4 * PAGE_EXTENTS as u64 * EXTENT_BYTES as u64;

fn extent(i: u64) -> u64 {
    (i % 4) * u64::from(PAGE_EXTENTS) + (i / 4) * 3
}

fn content(tag: u64) -> Vec<u8> {
    (0..EXT as u64).map(|i| (i.wrapping_mul(tag | 1) >> 5) as u8 ^ tag as u8).collect()
}

#[derive(Clone, Default)]
struct Mem(BTreeMap<String, Vec<u8>>);

impl RemoteGate for Mem {
    fn get_range(&mut self, name: &str, offset: u64, buf: &mut [u8]) -> Result<Option<usize>, RemoteError> {
        let Some(o) = self.0.get(name) else { return Ok(None) };
        let at = offset as usize;
        if at >= o.len() {
            return Err(RemoteError::Refused { status: 416, detail: String::new() });
        }
        let n = buf.len().min(o.len() - at);
        buf[..n].copy_from_slice(&o[at..at + n]);
        Ok(Some(n))
    }
    fn get(&mut self, name: &str, sink: &mut dyn FnMut(&[u8])) -> Result<Option<u64>, RemoteError> {
        Ok(self.0.get(name).map(|o| {
            sink(o);
            o.len() as u64
        }))
    }
    fn put(&mut self, name: &str, body: &[u8]) -> Result<Put, RemoteError> {
        Ok(match self.0.get(name) {
            Some(o) if o == body => Put::Same,
            Some(o) => Put::Conflict { sha256: format::sha256(o) },
            None => {
                self.0.insert(name.to_string(), body.to_vec());
                Put::Created
            }
        })
    }
}

fn ship(r: &mut Mem, out: &[Outgoing]) {
    for o in out {
        r.put(&o.name, &o.body).unwrap();
    }
}

/// A life's turn: its writes cut, built and landed.
fn land(s: &mut Store, c: &mut MemCache, r: &mut Mem) {
    s.cut().unwrap();
    while let Some(o) = s.build_next(c).unwrap() {
        ship(r, std::slice::from_ref(&o));
        let Kind::Segment(seq) = o.kind else { unreachable!() };
        s.landed(seq);
    }
}

fn checkpoint(s: &mut Store, c: &mut MemCache, r: &mut Mem, sleep: bool) -> CheckpointRef {
    if !sleep {
        if let Some(p) = s.crash_pack(c).unwrap() {
            ship(r, std::slice::from_ref(&p));
            let Kind::CrashPack(pr) = p.kind else { unreachable!() };
            s.crash_pack_landed(pr);
        }
    }
    for pr in s.checkpoint_needs(sleep) {
        let body = r.0[&fpac_store::page_name(&pr)].clone();
        s.install_page(pr, &body).unwrap();
    }
    let out = s.checkpoint();
    ship(r, &out);
    s.checkpoint_landed(&out);
    let Some(Kind::Checkpoint(cr)) = out.last().map(|o| o.kind) else { unreachable!() };
    cr
}

/// The disk every run starts from, its head, and what each extent holds.
fn base() -> &'static (Mem, Head, BTreeMap<u64, Vec<u8>>) {
    static BASE: OnceLock<(Mem, Head, BTreeMap<u64, Vec<u8>>)> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut r = Mem::default();
        let mut model = BTreeMap::new();
        let mut write = |s: &mut Store, c: &mut MemCache, r: &mut Mem, e: u64, tag: u64| {
            let b = content(tag);
            s.write(r, c, e, 0, &b).unwrap();
            model.insert(e, b);
        };
        let (mut s, mut c) = (Store::open(&mut r, &OpenInfo { epoch: 1, volume_bytes: VOLUME, head: None, seal: None }).unwrap(), MemCache::default());
        s.record_boot();
        s.head_posted();
        for i in 0..24 {
            write(&mut s, &mut c, &mut r, extent(i), i);
        }
        land(&mut s, &mut c, &mut r);
        s.stop_boot();
        let p = s.pack(&mut c).unwrap().unwrap();
        ship(&mut r, std::slice::from_ref(&p));
        let Kind::Pack(pr) = p.kind else { unreachable!() };
        s.pack_landed(pr);
        let cr = checkpoint(&mut s, &mut c, &mut r, true);
        let head = Head { epoch: 1, checkpoint: Some(cr), clean: true };
        let (mut s, mut c) = (Store::open(&mut r, &OpenInfo { epoch: 2, volume_bytes: VOLUME, head: Some(head), seal: None }).unwrap(), MemCache::default());
        s.head_posted();
        for round in 0..2 {
            for i in (0..24).step_by(3) {
                write(&mut s, &mut c, &mut r, extent(i), 100 + round * 50 + i);
            }
            land(&mut s, &mut c, &mut r);
        }
        let cr = checkpoint(&mut s, &mut c, &mut r, false);
        for i in (1..24).step_by(5) {
            write(&mut s, &mut c, &mut r, extent(i), 300 + i);
        }
        land(&mut s, &mut c, &mut r);
        (r, Head { epoch: 2, checkpoint: Some(cr), clean: false }, model)
    })
}

#[derive(Debug, Arbitrary)]
enum Change {
    Flip { at: u32, x: u8 },
    /// A flip in the object's header (all of a page or a checkpoint): its
    /// structure is there, a segment's or a pack's extents after it
    FlipHead { at: u16, x: u8 },
    Cut { len: u32 },
    Grow { bytes: Vec<u8> },
}

/// Where an object's own seal ends (its header's last 32 bytes), from the
/// count its fixed part claims; None when it has none or is too short.
fn seal_end(name: &str, b: &[u8]) -> Option<usize> {
    let u32_at = |at: usize| b.get(at..at + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()) as usize);
    let kind = name.split('/').nth(1)?.chars().next()?;
    let end = match kind {
        's' => format::segment_header_len(u32_at(88)?.min(1 << 16)),
        'p' => format::pack_header_len(u32_at(16)?.min(1 << 16)),
        'c' | 'm' => b.len(),
        _ => return None,
    };
    (end >= 44 && end <= b.len()).then_some(end)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let (base, head, model) = base();
    let mut r = base.clone();
    let mut head = *head;
    let names: Vec<String> = r.0.keys().cloned().collect();
    let (Ok(which), Ok(changes), Ok(whole)) = (u.choose(&names), u.arbitrary::<Vec<Change>>(), u.arbitrary::<bool>()) else { return };
    let name = which.clone();
    let mut b = r.0[&name].clone();
    let before = b.clone();
    for ch in changes.into_iter().take(8) {
        match ch {
            Change::Flip { at, x } if !b.is_empty() => {
                let at = at as usize % b.len();
                b[at] ^= x.max(1);
            }
            Change::FlipHead { at, x } if !b.is_empty() => {
                let head = seal_end(&name, &b).unwrap_or(b.len().min(4096));
                let at = usize::from(at) % head;
                b[at] ^= x.max(1);
            }
            Change::Cut { len } => b.truncate(len as usize % (b.len() + 1)),
            Change::Grow { bytes } => b.extend(bytes.into_iter().take(1 << 16)),
            _ => {}
        }
    }
    if b == before {
        return;
    }
    let made_whole = whole && seal_end(&name, &b).is_some();
    if made_whole {
        // as its writer would: its own seal, then what names it
        let end = seal_end(&name, &b).unwrap();
        let sum = format::sha256(&b[..end - 32]);
        b[end - 32..end].copy_from_slice(&sum);
        let cr = head.checkpoint.unwrap();
        let cname = format::checkpoint_name(cr.epoch, cr.seq);
        let mut c = match format::decode_checkpoint(&r.0[&cname]) {
            Ok(c) => c,
            Err(_) => return,
        };
        let kind = name.split('/').nth(1).and_then(|n| n.chars().next());
        match kind {
            Some('m') => {
                for p in c.pages.iter_mut().filter(|p| fpac_store::page_name(p) == name) {
                    p.sum = format::sha256(&b);
                }
            }
            Some('p') => {
                if let Ok(h) = format::decode_pack_header(&b) {
                    for p in [c.pack.as_mut(), c.crash_pack.as_mut()].into_iter().flatten().filter(|p| format::pack_name(p.epoch, p.seq) == name) {
                        p.header_sum = format::sha256(&b[..h.len()]);
                    }
                }
            }
            _ => {}
        }
        if name == cname {
            head.checkpoint = Some(CheckpointRef { sum: format::sha256(&b), ..cr });
        } else if kind == Some('m') || kind == Some('p') {
            let body = format::encode_checkpoint(&c);
            head.checkpoint = Some(CheckpointRef { sum: format::sha256(&body), ..cr });
            r.0.insert(cname, body);
        }
    }
    // what the change may move: placements made whole are the writer's
    // word (a page, a checkpoint, a segment header that now says anything
    // else), but bytes still under an extent's own sum never are, so
    // every read of them must be the disk's bytes or refused. A pack
    // places nothing (FIN-933): whatever it holds, reads are the disk's
    let kind = name.split('/').nth(1).and_then(|n| n.chars().next());
    let placed_anew = made_whole
        && match kind {
            // any field of a segment's header made whole (its entries, which
            // cut it ends, the link it follows) moves what a replay applies
            Some('s') => format::decode_segment_header(&b).is_ok_and(|h| format::decode_segment_header(&before).map_or(true, |o| format::SegmentHeader { seal: h.seal, ..o } != h)),
            Some('p') => false,
            _ => true,
        };
    // and a pack is a copy the disk can do without: the open goes on, and
    // every read answers
    let optional = kind == Some('p');
    r.0.insert(name.clone(), b);

    // a wake (or a read-only mount): the open, its packs, every extent
    let mut s = match Store::open(&mut r, &OpenInfo { epoch: 3, volume_bytes: VOLUME, head: Some(head), seal: None }) {
        Ok(s) => s,
        Err(e) if optional => panic!("a damaged pack ({name}) failed the open: {e}"),
        Err(_) => return,
    };
    let mut c = MemCache::default();
    for (pname, pr) in [s.pack_to_fetch(), s.crash_pack_to_fetch()].into_iter().flatten() {
        let mut ph = vec![0u8; fpac_store::pack_head_fetch_bytes(false)];
        let Ok(Some(n)) = r.get_range(&pname, 0, &mut ph) else { continue };
        let Ok(v) = s.pack_header(&pname, &pr, &ph[..n]) else { continue };
        let (at, stride) = (v.images_at as usize, v.stride as usize);
        let held = (n.saturating_sub(at) / stride).min(v.header.entries.len());
        let _ = s.pack_install(&mut c, &v, v.images_at, &ph[at..at + held * stride]);
        for (off, len) in Store::pack_ranges(&v, held as u64, 4 * EXTENT_BYTES as u64) {
            let mut pb = vec![0u8; len as usize];
            if let Ok(Some(got)) = r.get_range(&pname, off, &mut pb) {
                let _ = s.pack_install(&mut c, &v, off, &pb[..got - got % stride]);
            }
        }
    }
    let mut buf = vec![0u8; EXT];
    for i in 0..24 {
        let e = extent(i);
        match s.read(&mut r, &mut c, e, &mut buf) {
            // damaged under its seal or its extents' sums: refused, or never
            // seen by a read
            Ok(()) if !placed_anew => assert!(buf == model[&e], "extent {e} reads other bytes than the disk holds; {name} was damaged"),
            Ok(()) => {}
            Err(e) if optional => panic!("a damaged pack ({name}) failed a read: {e}"),
            Err(_) => {}
        }
    }
    // a later life's turn on it: writes, its head, a checkpoint, a sleep
    let (objs, _) = s.prepare_head();
    let _ = objs.iter().try_for_each(|o| fpac_store::ship(&mut r, o, 1));
    if !objs.is_empty() {
        s.checkpoint_landed(&objs);
    }
    s.head_posted();
    for i in 0..6 {
        let _ = s.write(&mut r, &mut c, extent(i * 4 + 1), 0, &content(900 + i));
        let _ = s.write(&mut r, &mut c, extent(i * 4 + 2), 77, &content(950 + i)[..100]);
    }
    if s.cut().is_ok() {
        while let Ok(Some(o)) = s.build_next(&mut c) {
            if fpac_store::ship(&mut r, &o, 1).is_err() {
                break;
            }
            let Kind::Segment(seq) = o.kind else { unreachable!() };
            s.landed(seq);
        }
    }
    let mut loaded = true;
    for pr in s.checkpoint_needs(true) {
        let mut body = Vec::new();
        match r.get(&fpac_store::page_name(&pr), &mut |x| body.extend_from_slice(x)) {
            Ok(Some(_)) if s.install_page(pr, &body).is_ok() => {}
            _ => loaded = false,
        }
    }
    if loaded && s.checkpoint_due() {
        let out = s.checkpoint();
        let _ = out.iter().try_for_each(|o| fpac_store::ship(&mut r, o, 1));
    }
    drop(s);
    // the platform's cleaner, on the damaged head
    let sizes: BTreeMap<SegId, u64> = r
        .0
        .iter()
        .filter_map(|(n, b)| {
            let (e, rest) = n.strip_prefix('e')?.split_once('/')?;
            Some((SegId { epoch: e.parse().ok()?, seq: rest.strip_prefix('s')?.parse().ok()? }, b.len() as u64))
        })
        .collect();
    let info = OpenInfo { epoch: 4, volume_bytes: VOLUME, head: Some(head), seal: None };
    let _ = clean::compact(&mut r, &info, &sizes, clean::COMPACT_BYTES_MAX, |_| true);
    let _ = c.read(0, &mut buf);
});
