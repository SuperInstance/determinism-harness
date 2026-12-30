//! Canonical event log: typed events and their canonical byte encoding.
//!
//! The encoding is canonical: the same event sequence always produces the
//! same bytes, and exactly one byte string is valid for a given event
//! sequence. Layout (all integers big-endian):
//!
//! text
//! header: magic\[4\] = b"WDTH" | version u8 = 1 | reserved u8 = 0 | count u64
//! event:  seq u64 | actor u32 | kind u16 | payload_len u64 | payload bytes
//!
//! The reserved byte must be zero, the event count must match the body, and
//! event sequence numbers must be strictly increasing, so there is exactly one
//! valid byte string per log. The SHA-256 of the canonical bytes is the
//! *log digest*: it is always available, with no feature flag and no extra
//! state. The optional hash chain lives in the `chain` module as a wrapper
//! around this format.

use alloc::vec::Vec;

use crate::sha256::sha256;

/// Magic bytes at the start of every canonical event log.
pub const MAGIC: [u8; 4] = *b"WDTH";

/// Encoding version this crate writes and reads.
pub const VERSION: u8 = 1;

/// Size of the encoded log header in bytes.
pub const HEADER_LEN: usize = 4 + 1 + 1 + 8;

/// Size of an encoded event header in bytes.
pub const EVENT_HEADER_LEN: usize = 8 + 4 + 2 + 8;

/// A typed event: a sequence number, an actor, a machine-defined kind and an
/// opaque payload.
///
/// The harness never interprets `kind` or `payload`; they are the caller's
/// vocabulary. `seq` orders the log and must strictly increase.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Event {
    /// Strictly increasing sequence number.
    pub seq: u64,
    /// The actor that produced the event.
    pub actor: u32,
    /// Machine-defined event kind.
    pub kind: u16,
    /// Opaque payload bytes.
    pub payload: Vec<u8>,
}

impl Event {
    /// Build an event.
    pub fn new(seq: u64, actor: u32, kind: u16, payload: Vec<u8>) -> Self {
        Self {
            seq,
            actor,
            kind,
            payload,
        }
    }

    /// Number of bytes this event occupies in the canonical encoding.
    pub fn body_len(&self) -> usize {
        EVENT_HEADER_LEN + self.payload.len()
    }

    /// Append this event's canonical body bytes to `out`.
    pub fn write_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.actor.to_be_bytes());
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    /// SHA-256 of this event's canonical body bytes.
    ///
    /// `scratch` is cleared and reused, so a caller stepping through a log
    /// does not allocate per event.
    pub fn digest_with(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        self.write_body(scratch);
        sha256(scratch)
    }
}

/// Errors from [`EventLog::push`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LogError {
    /// The new event's sequence number is not strictly greater than the last
    /// event's.
    SeqNotIncreasing {
        /// Sequence number of the last accepted event.
        last: u64,
        /// Sequence number that was rejected.
        new: u64,
    },
}

impl core::fmt::Display for LogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LogError::SeqNotIncreasing { last, new } => {
                write!(f, "event sequence {new} does not follow {last}")
            }
        }
    }
}

/// Errors from [`EventLog::from_bytes`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// Input shorter than the header.
    ShortHeader,
    /// Magic bytes mismatch.
    BadMagic,
    /// Unsupported version byte.
    BadVersion,
    /// The reserved header byte is not zero.
    ReservedNotZero,
    /// The declared count cannot fit in the input.
    ShortBody,
    /// An event's payload length runs past the end of the input.
    PayloadLenTooLarge,
    /// Bytes remain after the declared number of events.
    TrailingBytes,
    /// Event sequence numbers are not strictly increasing.
    SeqNotIncreasing {
        /// Index of the offending event.
        index: usize,
    },
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::ShortHeader => write!(f, "input shorter than the log header"),
            DecodeError::BadMagic => write!(f, "bad magic bytes"),
            DecodeError::BadVersion => write!(f, "unsupported log version"),
            DecodeError::ReservedNotZero => write!(f, "reserved header byte is not zero"),
            DecodeError::ShortBody => write!(f, "declared event count does not fit the input"),
            DecodeError::PayloadLenTooLarge => {
                write!(f, "payload length runs past the end of input")
            }
            DecodeError::TrailingBytes => write!(f, "trailing bytes after the last event"),
            DecodeError::SeqNotIncreasing { index } => {
                write!(
                    f,
                    "event {index} does not have a strictly increasing sequence number"
                )
            }
        }
    }
}

/// An ordered, canonical log of events.
///
/// The log is the unit of replay: given the same log and the same seed, a
/// deterministic machine must reach the same state. The log's SHA-256
/// (`EventLog::digest`) identifies the exact bytes that were replayed.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct EventLog {
    events: Vec<Event>,
}

impl EventLog {
    /// An empty log.
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// An empty log with room for `capacity` events.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            events: Vec::with_capacity(capacity),
        }
    }

    /// Append an event.
    ///
    /// Fails if the event's sequence number is not strictly greater than the
    /// last event's, which keeps every log in canonical order.
    pub fn push(&mut self, event: Event) -> Result<(), LogError> {
        if let Some(last) = self.events.last() {
            if event.seq <= last.seq {
                return Err(LogError::SeqNotIncreasing {
                    last: last.seq,
                    new: event.seq,
                });
            }
        }
        self.events.push(event);
        Ok(())
    }

    /// Number of events in the log.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether the log has no events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The events, in canonical order.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// The event at `index`, if any.
    pub fn get(&self, index: usize) -> Option<&Event> {
        self.events.get(index)
    }

    /// Number of bytes the canonical encoding of this log occupies.
    pub fn byte_len(&self) -> usize {
        HEADER_LEN + self.events.iter().map(|e| e.body_len()).sum::<usize>()
    }

    /// The canonical encoding of this log.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(0);
        out.extend_from_slice(&(self.events.len() as u64).to_be_bytes());
        for event in &self.events {
            event.write_body(&mut out);
        }
        out
    }

    /// SHA-256 of the canonical encoding of this log: the *log digest*.
    ///
    /// Always available, no feature flag: it is the identity of the exact
    /// bytes that were replayed.
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.to_bytes())
    }

    /// Decode a canonical log.
    ///
    /// Rejects bad magic, bad version, a non-zero reserved byte, a declared
    /// count that does not match the body, trailing bytes, payload lengths
    /// that run past the end of the input and non-increasing sequence
    /// numbers.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::ShortHeader);
        }
        if bytes[..4] != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if bytes[4] != VERSION {
            return Err(DecodeError::BadVersion);
        }
        if bytes[5] != 0 {
            return Err(DecodeError::ReservedNotZero);
        }
        let count = u64::from_be_bytes(bytes[6..14].try_into().expect("8 bytes"));
        let body = bytes.len() - HEADER_LEN;
        if count > (body / EVENT_HEADER_LEN) as u64 {
            return Err(DecodeError::ShortBody);
        }
        let mut events = Vec::with_capacity(count as usize);
        let mut p = HEADER_LEN;
        let mut last_seq: Option<u64> = None;
        for index in 0..count as usize {
            if bytes.len() - p < EVENT_HEADER_LEN {
                return Err(DecodeError::ShortBody);
            }
            let seq = u64::from_be_bytes(bytes[p..p + 8].try_into().expect("8 bytes"));
            let actor = u32::from_be_bytes(bytes[p + 8..p + 12].try_into().expect("4 bytes"));
            let kind = u16::from_be_bytes(bytes[p + 12..p + 14].try_into().expect("2 bytes"));
            let len = u64::from_be_bytes(bytes[p + 14..p + 22].try_into().expect("8 bytes"));
            let payload_start = p + EVENT_HEADER_LEN;
            let len = usize::try_from(len).map_err(|_| DecodeError::PayloadLenTooLarge)?;
            if bytes.len() - payload_start < len {
                return Err(DecodeError::PayloadLenTooLarge);
            }
            if let Some(last) = last_seq {
                if seq <= last {
                    return Err(DecodeError::SeqNotIncreasing { index });
                }
            }
            last_seq = Some(seq);
            events.push(Event::new(
                seq,
                actor,
                kind,
                Vec::from(&bytes[payload_start..payload_start + len]),
            ));
            p = payload_start + len;
        }
        if p != bytes.len() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(Self { events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> EventLog {
        let mut l = EventLog::new();
        l.push(Event::new(0, 1, 7, Vec::from(&b"hi"[..]))).unwrap();
        l.push(Event::new(4, 2, 9, Vec::new())).unwrap();
        l
    }

    #[test]
    fn roundtrip_is_byte_identical() {
        let l = log();
        let bytes = l.to_bytes();
        let back = EventLog::from_bytes(&bytes).unwrap();
        assert_eq!(back.to_bytes(), bytes);
        assert_eq!(back.digest(), l.digest());
    }

    #[test]
    fn empty_log_encodes_to_header_only() {
        let l = EventLog::new();
        let bytes = l.to_bytes();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(&bytes[..4], &MAGIC);
        assert_eq!(bytes[4], VERSION);
        assert_eq!(bytes[5], 0);
    }

    #[test]
    fn rejects_non_canonical_bytes() {
        let bytes = log().to_bytes();
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::BadMagic));
        let mut bad = bytes.clone();
        bad[4] = 2;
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
        bad[6] = 9;
        assert_eq!(EventLog::from_bytes(&bad), Err(DecodeError::ShortBody));
    }

    #[test]
    fn rejects_non_increasing_sequence_numbers() {
        let mut two = EventLog::new();
        two.push(Event::new(9, 1, 0, Vec::new())).unwrap();
        two.push(Event::new(10, 1, 0, Vec::new())).unwrap();
        let mut bad = two.to_bytes();
        bad[HEADER_LEN + EVENT_HEADER_LEN..HEADER_LEN + EVENT_HEADER_LEN + 8]
            .copy_from_slice(&9u64.to_be_bytes());
        assert_eq!(
            EventLog::from_bytes(&bad),
            Err(DecodeError::SeqNotIncreasing { index: 1 })
        );
        let mut l = EventLog::new();
        l.push(Event::new(5, 1, 0, Vec::new())).unwrap();
        assert_eq!(
            l.push(Event::new(5, 1, 0, Vec::new())),
            Err(LogError::SeqNotIncreasing { last: 5, new: 5 })
        );
    }

    #[test]
    fn max_sequence_number_is_accepted() {
        let mut l = EventLog::new();
        l.push(Event::new(u64::MAX, 1, 0, Vec::new())).unwrap();
        let bytes = l.to_bytes();
        assert_eq!(EventLog::from_bytes(&bytes).unwrap(), l);
    }
}
