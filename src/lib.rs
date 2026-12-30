//! `determinism-harness`: prove your replay is a replay.
//!
//! An event-driven system is only reproducible if you can replay it. This
//! crate gives you the three pieces that make that claim checkable:
//!
//! - a **canonical event log** (`event`): typed events
//!   (`seq`, `actor`, `kind`, `payload`) with exactly one valid byte
//!   encoding per event sequence, and a SHA-256 *log digest* that identifies
//!   the bytes you replayed;
//! - a **replay harness** (`harness`): you supply a deterministic machine
//!   (the `Step` trait); the harness feeds it the log and records a
//!   fingerprint of the machine's state after every step;
//! - a **first-divergence comparison** (`harness::replay_compare`): point it
//!   at two traces and it tells you the exact step at which they parted, not
//!   merely that they differ.
//!
//! # Example
//!
//! ```
//! use determinism_harness::{replay_compare, Event, EventLog, Harness, Step, StepError};
//!
//! /// A counter: kind 0 adds the payload's eight bytes to the state.
//! struct Counter;
//!
//! impl Step for Counter {
//!     type State = u64;
//!
//!     fn init(&self, seed: u64) -> u64 {
//!         seed
//!     }
//!
//!     fn step(&self, state: &mut u64, event: &Event) -> Result<(), StepError> {
//!         if event.kind != 0 || event.payload.len() != 8 {
//!             return Err(StepError::new(event.seq, event.kind, "not an add"));
//!         }
//!         let mut bytes = [0u8; 8];
//!         bytes.copy_from_slice(&event.payload);
//!         *state = state.wrapping_add(u64::from_be_bytes(bytes));
//!         Ok(())
//!     }
//!
//!     fn fingerprint(state: &u64) -> [u8; 32] {
//!         determinism_harness::sha256::sha256(&state.to_be_bytes())
//!     }
//! }
//!
//! let mut log = EventLog::new();
//! log.push(Event::new(0, 1, 0, vec![0, 0, 0, 0, 0, 0, 0, 7])).unwrap();
//!
//! let harness = Harness::new(Counter);
//! let first = harness.run(42, &log).unwrap();
//! let second = harness.run(42, &log).unwrap();
//!
//! assert!(replay_compare(&first, &second).is_ok());
//! assert_eq!(first.final_fp, second.final_fp);
//! ```
//!
//! # Feature layout
//!
//! - The core is always `no_std` and needs only `alloc`. It has zero
//!   external dependencies and `#![forbid(unsafe_code)]`.
//! - `std` (default on) adds `std::error::Error` implementations.
//! - `chain` (default on) adds the optional hash-chain wrapper over a log
//!   (`chain::ChainedLog`). The core log digest is always available without
//!   it.
//! - `test-util` (default off) adds single-byte fault injectors
//!   (`mutation`).
//!
//! # What this crate does not do
//!
//! It does not run your system, schedule your events, parallelize anything or
//! store your logs. It replays a log you already have, through a machine you
//! already wrote, and tells you where two replays disagree.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod event;
pub mod harness;
pub mod sha256;

#[cfg(feature = "chain")]
pub mod chain;

#[cfg(any(test, feature = "test-util"))]
pub mod mutation;

pub use event::{
    DecodeError, Event, EventLog, LogError, EVENT_HEADER_LEN, HEADER_LEN, MAGIC, VERSION,
};
pub use harness::{
    replay_compare, Drift, DriftCause, Harness, ReplayError, Step, StepError, StepTrace,
    TraceDigests,
};

#[cfg(feature = "chain")]
pub use chain::{ChainError, ChainedLog, CHAIN_MAGIC, CHAIN_VERSION, GENESIS};

#[cfg(feature = "std")]
impl std::error::Error for LogError {}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}

#[cfg(feature = "std")]
impl std::error::Error for StepError {}

#[cfg(feature = "std")]
impl std::error::Error for ReplayError {}

#[cfg(feature = "chain")]
#[cfg(feature = "std")]
impl std::error::Error for ChainError {}
