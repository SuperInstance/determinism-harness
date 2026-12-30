//! Test-side helpers for injecting single-byte faults.
//!
//! These exist so that a test can ask a precise question: *if one byte of
//! the log (or one byte of a state fingerprint) changes, where does the
//! harness notice?* The helpers flip the low bit of exactly one byte, so the
//! fault is a single-byte mutation and nothing else.

use crate::event::EventLog;

/// Flip the low bit of the byte at `offset`.
///
/// Returns `false` (and changes nothing) if `offset` is out of range.
pub fn inject_mutation(bytes: &mut [u8], offset: usize) -> bool {
    match bytes.get_mut(offset) {
        Some(byte) => {
            *byte ^= 0x01;
            true
        }
        None => false,
    }
}

/// Flip the low bit of one byte of a fingerprint.
///
/// This is the "state callback" fault: the log is untouched, but the value
/// the machine reports for its state changes.
pub fn inject_state_mutation(fingerprint: &mut [u8; 32]) -> bool {
    fingerprint[0] ^= 0x01;
    true
}

/// Corrupt one byte of a log's canonical encoding and return the mutated log.
///
/// Returns `None` when the mutated bytes no longer decode - which is a
/// legitimate outcome for a fault in the header or in a length field.
pub fn inject_log_mutation(log: &EventLog, offset: usize) -> Option<EventLog> {
    let mut bytes = log.to_bytes();
    if !inject_mutation(&mut bytes, offset) {
        return None;
    }
    EventLog::from_bytes(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::{inject_log_mutation, inject_mutation, inject_state_mutation};
    use crate::event::{Event, EventLog};

    #[test]
    fn flips_exactly_one_byte() {
        let mut bytes = [1u8, 2, 3, 4];
        assert!(inject_mutation(&mut bytes, 2));
        assert_eq!(bytes, [1, 2, 2, 4]);
    }

    #[test]
    fn an_out_of_range_offset_changes_nothing() {
        let mut bytes = [1u8, 2, 3, 4];
        assert!(!inject_mutation(&mut bytes, 9));
        assert_eq!(bytes, [1, 2, 3, 4]);
    }

    #[test]
    fn flips_exactly_one_fingerprint_byte() {
        let mut digest = [0u8; 32];
        assert!(inject_state_mutation(&mut digest));
        assert_eq!(digest[0], 1);
        assert_eq!(digest[1], 0);
    }

    #[test]
    fn a_mutated_log_may_fail_to_decode() {
        let mut log = EventLog::new();
        log.push(Event::new(0, 1, 0, b"payload".to_vec())).unwrap();
        // The magic bytes are the first four: corrupting them breaks the
        // encoding outright.
        assert!(inject_log_mutation(&log, 0).is_none());
        // A payload byte keeps the log canonical.
        let mutated = inject_log_mutation(&log, 20).expect("payload byte stays canonical");
        assert_eq!(mutated.len(), log.len());
        assert_ne!(mutated.digest(), log.digest());
    }
}
