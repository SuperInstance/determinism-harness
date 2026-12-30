//! The optional hash-chain wrapper: a chained log verifies, and a tampered
//! chain is reported at the exact index of the first broken link.

#![cfg(feature = "chain")]

mod common;

use common::SplitMix64;
use determinism_harness::chain::{ChainError, ChainedLog, CHAIN_MAGIC};
use determinism_harness::{Event, EventLog};

fn sample_log() -> EventLog {
    let mut rng = SplitMix64::new(7);
    let mut log = EventLog::new();
    for seq in 0..6u64 {
        let payload: Vec<u8> = (0..4).map(|_| rng.next_u64() as u8).collect();
        log.push(Event::new(
            seq,
            rng.below(3) as u32,
            rng.below(3) as u16,
            payload,
        ))
        .unwrap();
    }
    log
}

#[test]
fn a_fresh_chain_verifies() {
    let log = sample_log();
    let chained = ChainedLog::new(log.clone());
    assert!(chained.verify_chain().is_ok());
    assert_eq!(chained.log(), &log);
    assert_eq!(chained.links().len(), log.len());
}

#[test]
fn a_chained_log_round_trips() {
    let chained = ChainedLog::new(sample_log());
    let bytes = chained.to_bytes();
    assert_eq!(&bytes[..4], &CHAIN_MAGIC);
    let back = ChainedLog::from_bytes(&bytes).unwrap();
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!(back.log(), chained.log());
    assert!(back.verify_chain().is_ok());
}

#[test]
fn a_tampered_body_is_reported_at_the_exact_event() {
    let chained = ChainedLog::new(sample_log());
    let bytes = chained.to_bytes();
    // The body of the third event starts after the header, the third event's
    // own body and two links.
    let header = 4 + 1 + 8;
    let event_len = 8 + 4 + 2 + 8 + 4;
    let link_len = 32;
    let third = header + 2 * (event_len + link_len);
    // The sequence number is checked before the chain: a broken order is
    // rejected as a non-canonical log.
    let mut mutated = bytes.clone();
    mutated[third] ^= 0x01;
    assert!(matches!(
        ChainedLog::from_bytes(&mutated),
        Err(ChainError::Log(_))
    ));
    // The payload length is checked while parsing: a wrong length is
    // rejected before the chain is consulted.
    let mut mutated = bytes.clone();
    mutated[third + 14] ^= 0x01;
    assert!(matches!(
        ChainedLog::from_bytes(&mutated),
        Err(ChainError::ShortBody) | Err(ChainError::Log(_))
    ));
    // Every other body byte breaks this event's link, and only this one.
    for offset in [third + 8, third + 12, third + 22] {
        let mut mutated = bytes.clone();
        mutated[offset] ^= 0x01;
        match ChainedLog::from_bytes(&mutated) {
            Err(ChainError::Broken { index }) => assert_eq!(index, 2, "byte {offset}"),
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("byte {offset} was swallowed"),
        }
    }
}

#[test]
fn a_tampered_link_is_reported_at_the_exact_event() {
    let chained = ChainedLog::new(sample_log());
    let bytes = chained.to_bytes();
    let header = 4 + 1 + 8;
    let event_len = 8 + 4 + 2 + 8 + 4;
    let link_len = 32;
    let second_link = header + event_len + (event_len + link_len);
    let mut mutated = bytes.clone();
    mutated[second_link] ^= 0x01;
    match ChainedLog::from_bytes(&mutated) {
        Err(ChainError::Broken { index }) => assert_eq!(index, 1),
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("the tampered link was swallowed"),
    }
}

#[test]
fn a_non_canonical_chained_log_is_rejected() {
    let bytes = ChainedLog::new(sample_log()).to_bytes();
    let mut bad = bytes.clone();
    bad[0] = b'X';
    assert_eq!(ChainedLog::from_bytes(&bad), Err(ChainError::BadMagic));
    let mut bad = bytes.clone();
    bad[4] = 7;
    assert_eq!(ChainedLog::from_bytes(&bad), Err(ChainError::BadVersion));
    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(ChainedLog::from_bytes(&bad), Err(ChainError::TrailingBytes));
}
