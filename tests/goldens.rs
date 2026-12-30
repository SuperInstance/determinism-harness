//! Pinned golden fixtures: canonical log bytes and the final digest of each
//! demo machine.
//!
//! Eight scenarios are pinned across the three machines:
//!
//! 1. an empty log,
//! 2. a single event,
//! 3. a log whose canonical encoding is at least 64 KiB,
//! 4. actor-interleaved events,
//! 5. duplicate events (the same event delivered twice),
//! 6. the maximum sequence number,
//! 7. non-ASCII (UTF-8) payload bytes,
//! 8. a log with one corrupted payload byte, with the expected localization.
//!
//! The same log drives all three machines, so each fixture pins one set of
//! canonical bytes and three final digests.

mod common;

use common::{hex, hex32, payload_byte_ranges, CounterLattice, MapWriter, RamMachine, SplitMix64};
use determinism_harness::{replay_compare, Event, EventLog, Harness, HEADER_LEN};

/// The seed every golden replay starts from.
const RUN_SEED: u64 = 0x00c0_ffee_1234_5678;

/// The seed the bulk fixture is generated from.
const BULK_SEED: u64 = 0x00b0_0c00_0000_0001;

/// A pinned fixture.
struct Golden {
    /// Scenario name.
    name: &'static str,
    /// The canonical bytes, in hex. Empty for the bulk fixture, whose bytes
    /// are pinned by length and digest instead.
    log_bytes_hex: &'static str,
    /// Length of the canonical encoding.
    log_bytes_len: usize,
    /// SHA-256 of the canonical bytes.
    log_digest: &'static str,
    /// Final digest of the counter lattice.
    counter_final: &'static str,
    /// Final digest of the RAM machine.
    ram_final: &'static str,
    /// Final digest of the map writer.
    map_final: &'static str,
}

/// The pinned golden table.
const PINNED: &[Golden] = &[
    Golden {
        name: "empty",
        log_bytes_hex: "5744544801000000000000000000",
        log_bytes_len: 14,
        log_digest: "37be667c15d6066cf121626cc13b3d76b0fc7ca0d32ff054b558b6772ca0ddc9",
        counter_final: "b2a111db0444ade79d858c1f85021b1f1df3f2236b190cc31aabb9179c72d447",
        ram_final: "e59f1915f2d35146dad1ef203646541256c690464eabd9561b625ff24f06c67d",
        map_final: "374708fff7719dd5979ec875d56cd2286f6d3cf7ec317a3b25632aab28ec37bb",
    },
    Golden {
        name: "single",
        log_bytes_hex: "5744544801000000000000000001000000000000000000000007000000000000000000097265706c61792d6d65",
        log_bytes_len: 45,
        log_digest: "6e4c3c57bb34ed073cef5a07d0119523e4de265cda7b9db4807df42de5b40cf9",
        counter_final: "33810e149084f305064ed531cd4e636ffe0cc5e344ce66e3c2e446abb7533e4e",
        ram_final: "060c7057c24d02ce1a4a7aec44bc7e0e536e9ae8c6b1aeb2c94ea438325bbaed",
        map_final: "c4393f67f66e82dadc243614a98a71733fff0a939dcc365304f1b752e4bf2cd6",
    },
    Golden {
        name: "bulk",
        log_bytes_hex: "",
        log_bytes_len: 68014,
        log_digest: "60a2d4994e14b9ff6e8bd13b0566422833d99b85315cc0bb6bc1d628fdfde309",
        counter_final: "f8bc38ad6d82ab62c8b3f64406c71118dd51080051c01a1b7967e1b1de806214",
        ram_final: "185286603268309273029d4cbdbe00ef0bef799a59eb1deedee187a5621315b3",
        map_final: "ed46dd59300a006a8bfd957a3236325139156951c5fed059f36ec16d415168ea",
    },
    Golden {
        name: "interleaved",
        log_bytes_hex: "574454480100000000000000000c000000000000000000000000000000000000000000090000000000000000000000000000000001000000010001000000000000000901000000000000000300000000000000020000000200020000000000000009020000000000000006000000000000000300000003000000000000000000090300000000000000090000000000000004000000000001000000000000000904000000000000000c0000000000000005000000010002000000000000000905000000000000000f0000000000000006000000020000000000000000000906000000000000001200000000000000070000000300010000000000000009070000000000000015000000000000000800000000000200000000000000090800000000000000180000000000000009000000010000000000000000000909000000000000001b000000000000000a00000002000100000000000000090a000000000000001e000000000000000b00000003000200000000000000090b0000000000000021",
        log_bytes_len: 386,
        log_digest: "5f8c9bf849dc1e7be3b0c196b64cc8e05424642f63a8199e0b5059c1f1377f01",
        counter_final: "be55d38317b09cda66e8db84863673fc4f87e6a4e39cdcc090478536da4efc42",
        ram_final: "315dae2538b31e0e938e5595373001c39c7e42bd06f138045ba2053cac54020b",
        map_final: "345f5fc9303313f4e470b46249a5a7b274e6b57afdeb1d27e5fe4f0c789fef7d",
    },
    Golden {
        name: "duplicate",
        log_bytes_hex: "57445448010000000000000000030000000000000000000000030000000000000000000a64656c697665722d74770000000000000001000000030000000000000000000a64656c697665722d74770000000000000002000000040000000000000000000a64656c697665722d7477",
        log_bytes_len: 110,
        log_digest: "10f2ea18e2954664f26242ce868af0ff378e80b6f2af3c124dc99dfd337c2806",
        counter_final: "efa3295d9a3516175ab534382f24f4ee1a4ee32d8fa200335bac1b7859a32b87",
        ram_final: "a226665feb24f2cacae95051cd8d8ca0c4fb92982730e41ba221be4d4700129c",
        map_final: "dbca10ee2f8788c096bec7b1fe6c8c0a1473cc4c7215e0331ee9abc1cfc49105",
    },
    Golden {
        name: "max_seq",
        log_bytes_hex: "57445448010000000000000000020000000000000000000000010000000000000000000a66697273742d68616c66ffffffffffffffff00000001000000000000000000096c6173742d68616c66",
        log_bytes_len: 77,
        log_digest: "91e70346d2b2ba3f7941d44c018333188f3d3d725120e8b95f293cbbde8c2a74",
        counter_final: "a1e1dc648e65fc795da0437f4b3c19121afbfc0597c73e0de53865a57a80325e",
        ram_final: "42c03ffd75bf1fc9bee11490f72d6b1b0b34df01e62338029c24218b8b86e2a2",
        map_final: "1f780b8b33fe9dea08ab5d28cdad54ec4890395ef02123ceed96f0ec4adf7e0e",
    },
    Golden {
        name: "unicode",
        log_bytes_hex: "57445448010000000000000000020000000000000000000000020000000000000000000f68c3a96c6c6fe28692e4b896e7958c00000000000000010000000200010000000000000005cebbe28692",
        log_bytes_len: 78,
        log_digest: "8c06a5afa27f73bc098a709dd427e7b85912cc11a8352f5de0ba6bcc65dbfca6",
        counter_final: "c1494d0471af218821b7188853a8080466cbb39c6bddfa6857290b9ed8a3ea27",
        ram_final: "d162e132447987c3c18d11ad7f217b487c115bdd3b42736b04c03731443fff98",
        map_final: "1d779c8480799a937107450ca4931bec540a2f73b3455971b21192a13c35ec01",
    },
    Golden {
        name: "mutated",
        log_bytes_hex: "57445448010000000000000000080000000000000000000000000000000000000000000a000000000000000000000000000000000001000000010000000000000000000a010000000000000000070000000000000002000000020000000000000000000a0200000000000000000e0000000000000003000000000000000000000000000a030000000000000000150000000000000004000000010000000000000000000a0400000000000000001c0000000000000005000000020000000000000000000a050000000000000000230000000000000006000000000000000000000000000a0600000000000000002a0000000000000007000000010000000000000000000a07000000000000000031",
        log_bytes_len: 270,
        log_digest: "3ab460017e0390a6da30ab1e7bae105c82e55c4f206f194e36457bc098de3c38",
        counter_final: "1122c297e36416bc835ea89029e2cdc135d94b5f6564ca031be4c89fd15ca185",
        ram_final: "d68f23783fce00fe1f9e2570d52127fce329e49cc5c79cfc3279ec9678d7db3e",
        map_final: "87ec79b5045e950151774a78e0f7a96804260f10d95b38cdf18524bc9d23bb49",
    },
];
fn fixture_empty() -> EventLog {
    EventLog::new()
}

fn fixture_single() -> EventLog {
    let mut log = EventLog::new();
    log.push(Event::new(0, 7, 0, b"replay-me".to_vec()))
        .unwrap();
    log
}

fn fixture_bulk() -> EventLog {
    let mut rng = SplitMix64::new(BULK_SEED);
    let mut log = EventLog::with_capacity(2000);
    for seq in 0..2000u64 {
        let mut payload = Vec::with_capacity(12);
        for _ in 0..12 {
            payload.push(rng.next_u64() as u8);
        }
        payload[0] = (seq & 0xff) as u8;
        let actor = (seq % 4) as u32;
        let kind = (seq % 3) as u16;
        log.push(Event::new(seq, actor, kind, payload)).unwrap();
    }
    log
}

fn fixture_interleaved() -> EventLog {
    let mut log = EventLog::new();
    for i in 0..12u64 {
        let mut payload = vec![0u8; 9];
        payload[0] = i as u8;
        payload[8] = (i as u8).wrapping_mul(3);
        log.push(Event::new(i, (i % 4) as u32, (i % 3) as u16, payload))
            .unwrap();
    }
    log
}

fn fixture_duplicate() -> EventLog {
    let payload = b"deliver-tw".to_vec();
    let mut log = EventLog::new();
    log.push(Event::new(0, 3, 0, payload.clone())).unwrap();
    log.push(Event::new(1, 3, 0, payload.clone())).unwrap();
    log.push(Event::new(2, 4, 0, payload)).unwrap();
    log
}

fn fixture_max_seq() -> EventLog {
    let mut log = EventLog::new();
    log.push(Event::new(0, 1, 0, b"first-half".to_vec()))
        .unwrap();
    log.push(Event::new(u64::MAX, 1, 0, b"last-half".to_vec()))
        .unwrap();
    log
}

fn fixture_unicode() -> EventLog {
    let mut log = EventLog::new();
    log.push(Event::new(0, 2, 0, "héllo→世界".as_bytes().to_vec()))
        .unwrap();
    log.push(Event::new(1, 2, 1, "λ→".as_bytes().to_vec()))
        .unwrap();
    log
}

/// The mutated fixture: the base log and the byte offset of the corrupted
/// payload byte.
fn fixture_mutated() -> (EventLog, usize) {
    let mut log = EventLog::new();
    for i in 0..8u64 {
        let mut payload = vec![0u8; 10];
        payload[0] = i as u8;
        payload[9] = (i as u8).wrapping_mul(7);
        log.push(Event::new(i, (i % 3) as u32, 0, payload)).unwrap();
    }
    let ranges = payload_byte_ranges(&log);
    // The third event (index 2), first payload byte.
    let offset = ranges[2].0;
    (log, offset)
}

/// Every fixture, in the order of the pinned table.
fn fixtures() -> Vec<(&'static str, EventLog)> {
    vec![
        ("empty", fixture_empty()),
        ("single", fixture_single()),
        ("bulk", fixture_bulk()),
        ("interleaved", fixture_interleaved()),
        ("duplicate", fixture_duplicate()),
        ("max_seq", fixture_max_seq()),
        ("unicode", fixture_unicode()),
        ("mutated", fixture_mutated().0),
    ]
}

/// Final digests of the three machines for one log.
fn finals(log: &EventLog) -> (String, String, String) {
    let counter = Harness::new(CounterLattice);
    let ram = Harness::new(RamMachine);
    let map = Harness::new(MapWriter);
    (
        hex32(&counter.run(RUN_SEED, log).unwrap().final_fp),
        hex32(&ram.run(RUN_SEED, log).unwrap().final_fp),
        hex32(&map.run(RUN_SEED, log).unwrap().final_fp),
    )
}

/// Print the values that must be pinned.
#[test]
fn print_pinned_values() {
    for (name, log) in fixtures() {
        let bytes = log.to_bytes();
        let (counter, ram, map) = finals(&log);
        let shown = if bytes.len() <= 512 {
            hex(&bytes)
        } else {
            "<large>".to_string()
        };
        println!(
            "GOLDEN {name} len={} bytes_hex={} digest={} counter={counter} ram={ram} map={map}",
            bytes.len(),
            shown,
            hex32(&log.digest()),
        );
    }
}

/// The pinned table must match the fixtures exactly.
#[test]
fn pinned_fixtures_match() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), PINNED.len());
    for (golden, (name, log)) in PINNED.iter().zip(fixtures.iter()) {
        assert_eq!(golden.name, *name);
        let bytes = log.to_bytes();
        assert_eq!(golden.log_bytes_len, bytes.len(), "{}", golden.name);
        if !golden.log_bytes_hex.is_empty() {
            assert_eq!(golden.log_bytes_hex, hex(&bytes), "{}", golden.name);
        }
        assert_eq!(golden.log_digest, hex32(&log.digest()), "{}", golden.name);
        let (counter, ram, map) = finals(log);
        assert_eq!(golden.counter_final, counter, "{}", golden.name);
        assert_eq!(golden.ram_final, ram, "{}", golden.name);
        assert_eq!(golden.map_final, map, "{}", golden.name);
    }
}

/// The bulk fixture is at least 64 KiB of canonical bytes.
#[test]
fn bulk_fixture_is_at_least_64_kib() {
    let log = fixture_bulk();
    assert!(log.to_bytes().len() >= 65_536);
}

/// The mutated fixture must be localized at the step that owns the corrupted
/// byte.
#[test]
fn mutated_fixture_localizes() {
    let (log, offset) = fixture_mutated();
    let mut bytes = log.to_bytes();
    bytes[offset] ^= 0x01;
    let mutated = EventLog::from_bytes(&bytes).expect("the mutated log still decodes");
    assert!(offset >= HEADER_LEN);

    let counter = Harness::new(CounterLattice);
    let base = counter.run(RUN_SEED, &log).unwrap();
    let other = counter.run(RUN_SEED, &mutated).unwrap();
    let drift = replay_compare(&base, &other).expect_err("the corrupted byte must drift");
    assert_eq!(drift.step_index, 2);
}
