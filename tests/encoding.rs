//! The canonical encoding discipline: one valid byte string per event
//! sequence, and any single-byte change is visible.

mod common;

use common::SplitMix64;
use determinism_harness::{DecodeError, Event, EventLog, LogError, HEADER_LEN};

fn sample_log() -> EventLog {
    let mut log = EventLog::new();
    log.push(Event::new(0, 1, 0, b"alpha".to_vec())).unwrap();
    log.push(Event::new(7, 2, 1, b"beta!".to_vec())).unwrap();
    log.push(Event::new(9, 3, 2, vec![0xde, 0xad, 0xbe, 0xef]))
        .unwrap();
    log
}

#[test]
fn roundtrip_is_byte_identical() {
    let log = sample_log();
    let bytes = log.to_bytes();
    let back = EventLog::from_bytes(&bytes).unwrap();
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.digest(), log.digest());
    assert_eq!(back.len(), 3);
}

#[test]
fn the_same_events_always_produce_the_same_bytes() {
    let mut first = EventLog::new();
    let mut second = EventLog::new();
    let mut rng = SplitMix64::new(99);
    for seq in 0..8u64 {
        let event = Event::new(
            seq,
            rng.below(3) as u32,
            rng.below(3) as u16,
            vec![rng.next_u64() as u8; 5],
        );
        first.push(event.clone()).unwrap();
        second.push(event).unwrap();
    }
    assert_eq!(first.to_bytes(), second.to_bytes());
    assert_eq!(first.digest(), second.digest());
}

#[test]
fn rejects_non_canonical_bytes() {
    let bytes = sample_log().to_bytes();

    let mut bad = bytes.clone();
    bad[0] = b'X';
    assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::BadMagic));

    let mut bad = bytes.clone();
    bad[4] = 9;
    assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::BadVersion));

    let mut bad = bytes.clone();
    bad[5] = 1;
    assert_eq!(
        EventLog::from_bytes(&bad),
        Err(DecodeError::ReservedNotZero)
    );

    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::TrailingBytes));

    let mut bad = bytes.clone();
    bad[6] = 200;
    assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::ShortBody));

    let mut bad = bytes.clone();
    bad.truncate(HEADER_LEN + 4);
    assert!(EventLog::from_bytes(&bad).is_err());

    assert!(EventLog::from_bytes(&[]).is_err());
}

#[test]
fn sequence_numbers_must_strictly_increase() {
    let mut log = EventLog::new();
    log.push(Event::new(4, 0, 0, Vec::new())).unwrap();
    assert_eq!(
        log.push(Event::new(4, 0, 0, Vec::new())),
        Err(LogError::SeqNotIncreasing { last: 4, new: 4 })
    );
    assert_eq!(
        log.push(Event::new(3, 0, 0, Vec::new())),
        Err(LogError::SeqNotIncreasing { last: 4, new: 3 })
    );
    log.push(Event::new(5, 0, 0, Vec::new())).unwrap();
}

#[test]
fn every_single_byte_change_is_visible() {
    let log = sample_log();
    let bytes = log.to_bytes();
    let digest = log.digest();
    for offset in 0..bytes.len() {
        let mut mutated = bytes.clone();
        mutated[offset] ^= 0x01;
        match EventLog::from_bytes(&mutated) {
            // Rejected outright: visible.
            Err(_) => {}
            // Accepted: the bytes must still differ, and so must the digest.
            Ok(decoded) => {
                assert_ne!(decoded.to_bytes(), bytes, "byte {offset} was swallowed");
                assert_ne!(decoded.digest(), digest, "byte {offset} kept the digest");
            }
        }
    }
}

#[test]
fn the_empty_log_is_a_header() {
    let log = EventLog::new();
    let bytes = log.to_bytes();
    assert_eq!(bytes.len(), HEADER_LEN);
    assert_eq!(&bytes[..4], b"WDTH");
    assert_eq!(bytes[4], 1);
    assert_eq!(bytes[5], 0);
    assert_eq!(&bytes[6..14], &0u64.to_be_bytes());
}
