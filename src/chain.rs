//! Optional hash chain over a canonical event log.
//!
//! The core of this crate is cheap on purpose: a canonical log and its
//! SHA-256 *log digest* are always available, with no extra state. The hash
//! chain is a wrapper around that format, behind the `chain` feature (on by
//! default), for the case where you want to detect a log that was edited in
//! the middle rather than truncated or extended.
//!
//! The chain links each event to its predecessor:
//!
//! text
//! link\[0\] = SHA-256(GENESIS || body\[0\])
//! link\[i\] = SHA-256(link\[i-1\] || body\[i\])
//!
//! where `body[i]` is the canonical body of event `i`. Verification
//! recomputes the links and reports the **exact index** of the first link that
//! does not match.

use alloc::vec::Vec;

use crate::event::{DecodeError, EventLog};

/// Magic bytes at the start of every chained log.
pub const CHAIN_MAGIC: [u8; 4] = *b"WDHC";

/// Version of the chained encoding this crate writes and reads.
pub const CHAIN_VERSION: u8 = 1;

/// Size of the chained header in bytes.
pub const CHAIN_HEADER_LEN: usize = 4 + 1 + 8;

/// The chain's genesis link value.
pub const GENESIS: [u8; 32] = [0u8; 32];

/// Errors from the chain wrapper.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ChainError {
    /// The stored link at this index does not match the recomputed link.
    Broken {
        /// Index of the first broken link.
        index: usize,
    },
    /// Input shorter than the header.
    ShortHeader,
    /// Magic bytes mismatch.
    BadMagic,
    /// Unsupported version byte.
    BadVersion,
    /// The declared count cannot fit in the input.
    ShortBody,
    /// Bytes remain after the declared number of events.
    TrailingBytes,
    /// The embedded log could not be decoded.
    Log(DecodeError),
}

impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ChainError::Broken { index } => write!(f, "hash chain broken at event {index}"),
            ChainError::ShortHeader => write!(f, "input shorter than the chain header"),
            ChainError::BadMagic => write!(f, "bad chained-log magic bytes"),
            ChainError::BadVersion => write!(f, "unsupported chained-log version"),
            ChainError::ShortBody => write!(f, "declared event count does not fit the input"),
            ChainError::TrailingBytes => write!(f, "trailing bytes after the last event"),
            ChainError::Log(e) => write!(f, "embedded log is not canonical: {e}"),
        }
    }
}

/// A canonical log plus its hash chain.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChainedLog {
    log: EventLog,
    links: Vec<[u8; 32]>,
}

impl ChainedLog {
    /// Wrap a log and compute its chain.
    pub fn new(log: EventLog) -> Self {
        let links = compute_links(&log);
        Self { log, links }
    }

    /// The wrapped log.
    pub fn log(&self) -> &EventLog {
        &self.log
    }

    /// The chain links, one per event.
    pub fn links(&self) -> &[[u8; 32]] {
        &self.links
    }

    /// The head link: the value that commits to the whole log.
    pub fn head(&self) -> [u8; 32] {
        self.links.last().copied().unwrap_or(GENESIS)
    }

    /// Verify the chain, reporting the exact index of the first broken link.
    pub fn verify_chain(&self) -> Result<(), ChainError> {
        let expected = compute_links(&self.log);
        for (index, (stored, want)) in self.links.iter().zip(expected.iter()).enumerate() {
            if stored != want {
                return Err(ChainError::Broken { index });
            }
        }
        if self.links.len() != expected.len() {
            return Err(ChainError::Broken {
                index: self.links.len().min(expected.len()),
            });
        }
        Ok(())
    }

    /// The canonical chained encoding.
    ///
    /// Layout: magic | version | count, then per event the canonical body
    /// followed by that event's 32-byte link.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&CHAIN_MAGIC);
        out.push(CHAIN_VERSION);
        out.extend_from_slice(&(self.log.len() as u64).to_be_bytes());
        for (index, event) in self.log.events().iter().enumerate() {
            event.write_body(&mut out);
            out.extend_from_slice(&self.links[index]);
        }
        out
    }

    /// Decode a chained log and verify its chain.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChainError> {
        if bytes.len() < CHAIN_HEADER_LEN {
            return Err(ChainError::ShortHeader);
        }
        if bytes[..4] != CHAIN_MAGIC {
            return Err(ChainError::BadMagic);
        }
        if bytes[4] != CHAIN_VERSION {
            return Err(ChainError::BadVersion);
        }
        let count = u64::from_be_bytes(bytes[5..13].try_into().expect("8 bytes"));
        let mut plain = Vec::new();
        plain.extend_from_slice(&crate::event::MAGIC);
        plain.push(crate::event::VERSION);
        plain.push(0);
        plain.extend_from_slice(&count.to_be_bytes());
        let mut links = Vec::with_capacity(count as usize);
        let mut p = CHAIN_HEADER_LEN;
        for _ in 0..count {
            if bytes.len() - p < crate::event::EVENT_HEADER_LEN + 32 {
                return Err(ChainError::ShortBody);
            }
            let body_end = {
                let len = u64::from_be_bytes(bytes[p + 14..p + 22].try_into().expect("8 bytes"));
                let len = usize::try_from(len).map_err(|_| ChainError::ShortBody)?;
                p + crate::event::EVENT_HEADER_LEN + len
            };
            if bytes.len() < body_end + 32 {
                return Err(ChainError::ShortBody);
            }
            plain.extend_from_slice(&bytes[p..body_end]);
            let mut link = [0u8; 32];
            link.copy_from_slice(&bytes[body_end..body_end + 32]);
            links.push(link);
            p = body_end + 32;
        }
        if p != bytes.len() {
            return Err(ChainError::TrailingBytes);
        }
        let log = EventLog::from_bytes(&plain).map_err(ChainError::Log)?;
        let chained = Self { log, links };
        chained.verify_chain()?;
        Ok(chained)
    }
}

/// Compute the chain links of a log.
fn compute_links(log: &EventLog) -> Vec<[u8; 32]> {
    let mut links = Vec::with_capacity(log.len());
    let mut scratch = Vec::new();
    let mut prev = GENESIS;
    for event in log.events() {
        event.write_body(&mut scratch);
        let mut hasher = crate::sha256::Sha256::new();
        hasher.update(&prev);
        hasher.update(&scratch);
        let link = hasher.finish();
        links.push(link);
        prev = link;
    }
    links
}
