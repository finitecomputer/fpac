# The fuzz targets

Each target narrows one of fpac's gates, a place where bytes it did not
make come in, and asserts its invariants: no input panics it, whatever it
accepts is canonical (refuse or round-trip), and a sealed object changed
under its seal is refused. The simulator (`crates/store/tests/sim.rs`)
stays the test of whole-system sequences; these test one decoder each.

| Target | The gate | Invariants |
| -- | -- | -- |
| `format` | segments' and packs' headers, map pages, checkpoints, as R2 hands them back | no panic; accepted ⇒ re-encodes to the same bytes; changed under its seal ⇒ refused. Most runs build a valid object, change bytes, and seal it again (reaching the layout checks) or not |
| `fuse` | a request from `/dev/fuse` | a request every decoder accepts is answered without a panic; the answer's header names its length and the request; a read answers at most what it asked; the backing is never asked past the file |
| `http` | the remote's answer, in pieces of any size | no panic; the body is at most its limit, and its Content-Length when it has one; a second exchange on the connection never panics |
| `head` | the head's wire form and the rules that move it | one spelling (raw input, and one-character edits of real heads); over any sequence of lives and posts only the running life moves the head, a life's checkpoint only goes forward, the clean mark is never lost |
| `restore` | what a wake reads, after any history of one disk: whole and partial writes, bursts wide enough that a cut is two segments, discards, segments built while writes go on and landed in any order, periodic checkpoints and their crash packs, evictions, sleeps, crashes anywhere (part way through a checkpoint or a sleep too), and the platform's cleaner stopped after any remote call (its head posts are not counted); every wake installs its packs as a mount does | each cut names exactly what was written since the last (the model's own record); a read in a life is the latest write; what a wake's packs put in the cache, and every read at a wake, is the disk as of the last cut that fully reached the store and never older than an acknowledged one; extents never written read as zeros; a cleaner changes no extent; the head moves only by its rules |
| `open` | the open of a damaged head: one object of a real disk (a crash after a periodic checkpoint) changed, then its own seal recomputed and what names it updated, or not | no damaged object panics an open, a pack's install, a read, a later life or a cleaner; damage still under a seal or an extent's own sum never reaches a reader (only placements made whole again may move a read); a pack, damaged in any way, changes no read and fails nothing |

Each was checked against a planted bug: a decoder that let a reserved
field through (`format`, found in seconds), a head decoder that took a
sign or a leading zero (`head`, once the one-character edits were added),
and a rule that let a clean head lose its mark (`head`). `restore` was
checked against v0.1.2's store, which let a wake take a pack's older
copy of an extent its last life rewrote (FIN-933): found in 512 s. `open`
was checked against v0.1.2's replay, which asserted, rather than refused,
a segment past the volume (FIN-941): found in 155 s with
`-len_control=0` (its inputs need a few dozen bytes before they reach a
segment's header).

## Running

On nightly, with `cargo-fuzz` 0.13.2 (`cargo install cargo-fuzz --locked
--version 0.13.2`):

```sh
cd fuzz
cargo +nightly fuzz run -O format -- -max_total_time=60
```

CI runs each target for 30 seconds on every push (`.github/workflows/ci.yml`,
the `fuzz` job). Longer runs go on a workstation, one target at a time;
on the box this was written on, inside `agent-work.slice`.
