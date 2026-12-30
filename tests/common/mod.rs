//! Shared test helpers: a fixed-seed SplitMix64 PRNG, the three demo machines
//! used by the falsifiable MVP, and the log builders that feed them.
//!
//! The PRNG is a plain SplitMix64 implementation (the same public algorithm),
//! written here so the crate keeps zero dependencies and the test runs are
//! reproducible bit-for-bit across debug and release.
//!
//! All three machines read the *same* event vocabulary, so one log can drive
//! all of them:
//!
//! - kind 0 - a write: the counter adds, the RAM machine executes, the map
//!   writer puts.
//! - kind 1 - a reset: the counter sets, the RAM machine reloads its
//!   accumulator, the map writer deletes.
//! - kind 2 - an event no machine acts on.

#![allow(dead_code)]

use std::collections::BTreeMap;

use determinism_harness::sha256::sha256;
use determinism_harness::{Event, EventLog, Step, StepError, HEADER_LEN};

/// Fixed-seed SplitMix64: deterministic across debug/release and platforms.
pub struct SplitMix64(u64);

impl SplitMix64 {
    /// New generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next 64-bit output.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform value in `0..n` (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// Uniform value in `lo..hi` (lo < hi).
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo)
    }
}

/// Lowercase hex of a byte string.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Lowercase hex of a 32-byte digest.
pub fn hex32(digest: &[u8; 32]) -> String {
    hex(digest)
}

/// The three demo machines of the falsifiable MVP.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    /// Integer counter lattice.
    Counter,
    /// Tiny 256-byte RAM machine.
    Ram,
    /// Ordered-map writer.
    Map,
}

impl Family {
    /// Every family.
    pub const ALL: [Family; 3] = [Family::Counter, Family::Ram, Family::Map];

    /// Short name used in reports.
    pub fn name(self) -> &'static str {
        match self {
            Family::Counter => "counter",
            Family::Ram => "ram",
            Family::Map => "map",
        }
    }
}

/// Fold a byte string into a 64-bit value.
///
/// The fold is position-weighted, so two payloads that differ in one byte
/// always fold to different values: changing the byte at position `i`
/// changes the result by `(b - b') * 257^(n-1-i)`, and neither factor is
/// zero modulo 2^64.
pub fn fold(bytes: &[u8]) -> u64 {
    let mut value: u64 = 0;
    for byte in bytes {
        value = value.wrapping_mul(257).wrapping_add(*byte as u64);
    }
    value
}

//  ---------------------------------------------------------------------
// Machine 1: integer counter lattice.
//  ---------------------------------------------------------------------

/// State of the counter lattice: one total plus a per-actor lane of counters.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CounterState {
    /// The total counter.
    pub total: u64,
    /// Per-actor counters, sorted by actor.
    pub lanes: Vec<(u32, u64)>,
}

/// The integer counter lattice machine.
///
/// kind 0 (`Write`) adds the folded payload to the total and to the actor's
/// lane; kind 1 (`Reset`) sets the total to the folded payload; kind 2 is a
/// no-op. Both mutating kinds are *total* functions of the state and the
/// payload: two payloads that differ always produce different states, so a
/// corrupted payload always shows up in the state fingerprint.
#[derive(Clone, Copy, Debug)]
pub struct CounterLattice;

impl Step for CounterLattice {
    type State = CounterState;

    fn init(&self, seed: u64) -> CounterState {
        CounterState {
            total: seed,
            lanes: Vec::new(),
        }
    }

    fn step(&self, state: &mut CounterState, event: &Event) -> Result<(), StepError> {
        match event.kind {
            0 | 1 => {}
            _ => return Ok(()),
        }
        if event.payload.is_empty() {
            return Err(StepError::new(
                event.seq,
                event.kind,
                "counter payload must not be empty",
            ));
        }
        let value = fold(&event.payload);
        if event.kind == 0 {
            state.total = state.total.wrapping_add(value);
            match state.lanes.iter_mut().find(|l| l.0 == event.actor) {
                Some(lane) => lane.1 = lane.1.wrapping_add(value),
                None => {
                    let pos = state
                        .lanes
                        .iter()
                        .position(|l| l.0 > event.actor)
                        .unwrap_or(state.lanes.len());
                    state.lanes.insert(pos, (event.actor, value));
                }
            }
        } else {
            state.total = value;
        }
        Ok(())
    }

    fn fingerprint(state: &CounterState) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(16 + state.lanes.len() * 12);
        bytes.extend_from_slice(&state.total.to_be_bytes());
        bytes.extend_from_slice(&(state.lanes.len() as u64).to_be_bytes());
        for (actor, count) in &state.lanes {
            bytes.extend_from_slice(&actor.to_be_bytes());
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        sha256(&bytes)
    }
}

//  ---------------------------------------------------------------------
// Machine 2: tiny 256-byte RAM machine.
//  ---------------------------------------------------------------------

/// State of the RAM machine.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RamState {
    /// 256 bytes of memory.
    pub ram: [u8; 256],
    /// Program counter.
    pub pc: u16,
    /// Accumulator.
    pub acc: u32,
}

/// A 256-byte RAM machine with a program counter and an accumulator.
///
/// kind 0 (`Write`) decodes a four-byte instruction word `[op, a, b0, b1]`
/// from the front of the payload: the accumulator absorbs `a`, the low half
/// of the word, the high bits of `op` and a distinct constant per `op`'s
/// low three bits; the remaining payload bytes are folded into the
/// accumulator; the accumulator is stored into memory at the program counter;
/// the counter advances. Every byte of the payload is therefore observable in
/// the accumulator, and two payloads that differ always produce different
/// states. kind 1 (`Reset`) reloads the accumulator from the folded
/// payload. kind 2 is a no-op.
#[derive(Clone, Copy, Debug)]
pub struct RamMachine;

impl Step for RamMachine {
    type State = RamState;

    fn init(&self, seed: u64) -> RamState {
        RamState {
            ram: [0u8; 256],
            pc: 0,
            acc: seed as u32,
        }
    }

    fn step(&self, state: &mut RamState, event: &Event) -> Result<(), StepError> {
        match event.kind {
            0 => {
                if event.payload.len() < 4 {
                    return Err(StepError::new(
                        event.seq,
                        event.kind,
                        "instruction word must be at least four bytes",
                    ));
                }
                let op = event.payload[0];
                let a = event.payload[1] as u32;
                let word = u16::from_be_bytes([event.payload[2], event.payload[3]]) as u32;
                state.acc = state.acc.wrapping_add(a);
                state.acc = state.acc.wrapping_add(word);
                state.acc = state.acc.wrapping_add(((op >> 3) as u32) << 8);
                state.acc = state
                    .acc
                    .wrapping_add(((op & 7) as u32).wrapping_mul(0x9e37_79b1));
                let mut acc = state.acc;
                for byte in &event.payload[4..] {
                    acc = acc.wrapping_mul(257).wrapping_add(*byte as u32);
                }
                state.acc = acc;
                state.ram[state.pc as usize] = state.acc as u8;
                state.pc = (state.pc + 1) & 0xff;
            }
            1 => {
                if event.payload.is_empty() {
                    return Err(StepError::new(
                        event.seq,
                        event.kind,
                        "reset payload must not be empty",
                    ));
                }
                state.acc = fold(&event.payload) as u32;
            }
            _ => {}
        }
        Ok(())
    }

    fn fingerprint(state: &RamState) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(264);
        bytes.extend_from_slice(&state.ram);
        bytes.extend_from_slice(&state.pc.to_be_bytes());
        bytes.extend_from_slice(&state.acc.to_be_bytes());
        sha256(&bytes)
    }
}

//  ---------------------------------------------------------------------
// Machine 3: ordered-map writer.
//  ---------------------------------------------------------------------

/// State of the ordered-map writer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MapState {
    /// The map itself, ordered by key bytes.
    pub map: BTreeMap<Vec<u8>, u64>,
    /// How many write operations were applied.
    pub writes: u64,
}

/// An ordered-map writer.
///
/// kind 0 (`Write`) writes the payload's last eight bytes as the value
/// under the payload's leading bytes as the key; kind 1 (`Reset`) removes
/// the key named by the whole payload. kind 2 is a no-op.
#[derive(Clone, Copy, Debug)]
pub struct MapWriter;

impl Step for MapWriter {
    type State = MapState;

    fn init(&self, _seed: u64) -> MapState {
        MapState {
            map: BTreeMap::new(),
            writes: 0,
        }
    }

    fn step(&self, state: &mut MapState, event: &Event) -> Result<(), StepError> {
        match event.kind {
            0 => {
                if event.payload.len() < 8 {
                    return Err(StepError::new(
                        event.seq,
                        event.kind,
                        "put payload needs a key and eight value bytes",
                    ));
                }
                let split = event.payload.len() - 8;
                let key = event.payload[..split].to_vec();
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&event.payload[split..]);
                state.map.insert(key, u64::from_be_bytes(bytes));
                state.writes = state.writes.wrapping_add(1);
            }
            1 => {
                if event.payload.is_empty() {
                    return Err(StepError::new(
                        event.seq,
                        event.kind,
                        "delete payload must not be empty",
                    ));
                }
                state.map.remove(event.payload.as_slice());
                state.writes = state.writes.wrapping_add(1);
            }
            _ => {}
        }
        Ok(())
    }

    fn fingerprint(state: &MapState) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(16 + state.map.len() * 20);
        bytes.extend_from_slice(&state.writes.to_be_bytes());
        bytes.extend_from_slice(&(state.map.len() as u64).to_be_bytes());
        for (key, value) in &state.map {
            bytes.extend_from_slice(&(key.len() as u32).to_be_bytes());
            bytes.extend_from_slice(key);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        sha256(&bytes)
    }
}

/// A random event for the given family: a kind and a payload that all three
/// machines accept.
///
/// kind 0 carries at least nine bytes (a key and a value for the map writer,
/// an instruction for the RAM machine), kind 1 carries one to eight bytes and
/// kind 2 carries one to eight bytes that no machine acts on.
pub fn random_event_parts(family: Family, rng: &mut SplitMix64) -> (u16, Vec<u8>) {
    let kind = rng.below(3) as u16;
    let length = match kind {
        0 => 9 + rng.below(8) as usize,
        _ => 1 + rng.below(8) as usize,
    };
    let mut payload = Vec::with_capacity(length);
    for _ in 0..length {
        payload.push(rng.next_u64() as u8);
    }
    match family {
        Family::Counter => {
            // Keep the low byte of a write small so the folded value grows
            // like a counter rather than saturating.
            if kind == 0 && !payload.is_empty() {
                payload[0] &= 0x0f;
            }
        }
        Family::Ram => {
            if kind == 0 && payload.len() >= 4 {
                payload[0] &= 0x07;
                payload[1] &= 0x0f;
            }
        }
        Family::Map => {
            if kind == 0 && payload.len() > 8 {
                payload[0] = 0x00;
            }
        }
    }
    (kind, payload)
}

/// A random log of `len` events.
///
/// Sequence numbers increase by one; actors are drawn from four lanes so
/// that actor interleaving happens naturally.
pub fn random_log(family: Family, rng: &mut SplitMix64, len: usize) -> EventLog {
    let mut log = EventLog::with_capacity(len);
    for seq in 0..len as u64 {
        let (kind, payload) = random_event_parts(family, rng);
        let actor = rng.below(4) as u32;
        log.push(Event::new(seq, actor, kind, payload))
            .expect("increasing sequence");
    }
    log
}

/// Byte range of every event in the canonical encoding of `log`.
pub fn event_byte_ranges(log: &EventLog) -> Vec<(usize, usize)> {
    let mut ranges = Vec::with_capacity(log.len());
    let mut p = HEADER_LEN;
    for event in log.events() {
        let end = p + event.body_len();
        ranges.push((p, end));
        p = end;
    }
    ranges
}

/// Byte range of every event's *payload* in the canonical encoding of `log`.
pub fn payload_byte_ranges(log: &EventLog) -> Vec<(usize, usize)> {
    let mut ranges = Vec::with_capacity(log.len());
    let mut p = HEADER_LEN;
    for event in log.events() {
        let start = p + 22;
        let end = start + event.payload.len();
        ranges.push((start, end));
        p = end;
    }
    ranges
}

//  ---------------------------------------------------------------------
// Test-side fault injectors.
//  ---------------------------------------------------------------------

/// Flip the low bit of the byte at `offset`.
///
/// Returns `false` (and changes nothing) if `offset` is out of range.
/// This is the crate's `mutation::inject_mutation`, mirrored here so the
/// fault-injection suite runs under the default feature set.
pub fn inject_mutation(bytes: &mut [u8], offset: usize) -> bool {
    match bytes.get_mut(offset) {
        Some(byte) => {
            *byte ^= 0x01;
            true
        }
        None => false,
    }
}

/// Flip the low bit of one byte of a state fingerprint.
///
/// This is the "state callback" fault: the log is untouched, but the value
/// the machine reports for its state changes.
pub fn inject_state_mutation(fingerprint: &mut [u8; 32]) -> bool {
    fingerprint[0] ^= 0x01;
    true
}
