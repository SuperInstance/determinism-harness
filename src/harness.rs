//! The replay harness: a step machine, a trace of per-step fingerprints, and
//! first-divergence comparison between two replays.
//!
//! The harness is deliberately small. It does not know what your system does;
//! it knows how to (a) feed a machine a canonical log of events, (b) record a
//! fingerprint of the machine's state after every step, and (c) tell you the
//! **first** step at which two replays disagree. Everything else - the
//! machine, the event vocabulary, the meaning of a fingerprint - is yours.

use alloc::vec::Vec;

use crate::event::{DecodeError, Event, EventLog};

/// A step machine refused an event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StepError {
    /// Sequence number of the refused event.
    pub seq: u64,
    /// Kind of the refused event.
    pub kind: u16,
    /// Why the event was refused.
    pub reason: &'static str,
}

impl StepError {
    /// Build a refusal.
    pub fn new(seq: u64, kind: u16, reason: &'static str) -> Self {
        Self { seq, kind, reason }
    }
}

impl core::fmt::Display for StepError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "step refused event seq={} kind={}: {}",
            self.seq, self.kind, self.reason
        )
    }
}

/// A deterministic event-driven machine.
///
/// The trait is generic over the state type rather than object-safe on
/// purpose: a machine's state is usually a concrete struct, and the
/// associated function [`Step::fingerprint`] reads it without borrowing the
/// machine.
///
/// # Contract
///
/// - [`Step::init`] must be a pure function of the seed.
/// - [`Step::step`] must be a pure function of (state, event).
/// - [`Step::fingerprint`] must be a pure function of the state and must
///   distinguish states that differ.
///
/// Given those three, replaying the same log twice on the same build yields
/// the same trace, and the harness reports the first step at which two
/// replays diverge.
pub trait Step {
    /// The machine's state type.
    type State;

    /// Build the initial state for a run with the given seed.
    fn init(&self, seed: u64) -> Self::State;

    /// Apply one event to the state.
    fn step(&self, state: &mut Self::State, event: &Event) -> Result<(), StepError>;

    /// Fingerprint of a state.
    ///
    /// The fingerprint must be a deterministic function of the state alone:
    /// two states with different fingerprints are considered different.
    fn fingerprint(state: &Self::State) -> [u8; 32];
}

/// One step of a replay trace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StepTrace {
    /// Fingerprint of the state after this step.
    pub state_fp: [u8; 32],
    /// SHA-256 of the canonical bytes of the event consumed by this step.
    pub event_fp: [u8; 32],
}

/// The result of one replay: one fingerprint per step, plus the final state
/// fingerprint and the digest of the log that was replayed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TraceDigests {
    /// The seed the run was started with.
    pub seed: u64,
    /// One trace entry per step, in order.
    pub steps: Vec<StepTrace>,
    /// Fingerprint of the final state.
    pub final_fp: [u8; 32],
    /// SHA-256 of the canonical log bytes that were replayed.
    pub log_digest: [u8; 32],
}

impl TraceDigests {
    /// Number of steps in the trace.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Whether the trace has no steps.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The state fingerprint after step `index`.
    pub fn state_fp(&self, index: usize) -> Option<[u8; 32]> {
        self.steps.get(index).map(|s| s.state_fp)
    }
}

/// What diverged between two replays.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriftCause {
    /// The two runs used different seeds.
    Seed,
    /// The state fingerprints of the two runs differ.
    State,
    /// The events consumed at this step differ, but the state fingerprints
    /// happen to agree.
    Event,
    /// The two traces have different lengths.
    Length,
    /// Every step agrees but the final fingerprints differ.
    Final,
}

impl core::fmt::Display for DriftCause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            DriftCause::Seed => "seed",
            DriftCause::State => "state fingerprint",
            DriftCause::Event => "event",
            DriftCause::Length => "trace length",
            DriftCause::Final => "final fingerprint",
        };
        f.write_str(s)
    }
}

/// The first divergence between two replays.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Drift {
    /// Index of the first step at which the two replays disagree.
    pub step_index: usize,
    /// The fingerprint the first replay had at that step: the state
    /// fingerprint, or the event fingerprint when the cause is
    /// DriftCause::Event.
    pub expected_fp: [u8; 32],
    /// The fingerprint the second replay had at that step, of the same kind
    /// as Drift::expected_fp.
    pub got_fp: [u8; 32],
    /// What diverged.
    pub cause: DriftCause,
}

impl core::fmt::Display for Drift {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "drift at step {} ({})", self.step_index, self.cause)
    }
}

/// Compare two replays and report the **first** divergence.
///
/// Returns `Ok(())` when the two runs are equivalent and `Err(Drift)`
/// otherwise. The comparison walks the traces in order and stops at the first
/// difference:
///
/// 1. different seeds,
/// 2. a differing state fingerprint,
/// 3. a differing event fingerprint (the runs consumed different bytes at
///    this step even though their states happen to agree),
/// 4. traces of different lengths,
/// 5. differing final fingerprints.
///
/// When the traces have different lengths the missing side contributes an
/// all-zero fingerprint, so the reported pair is never ambiguous about which
/// side ran out of steps.
pub fn replay_compare(run1: &TraceDigests, run2: &TraceDigests) -> Result<(), Drift> {
    if run1.seed != run2.seed {
        return Err(Drift {
            step_index: 0,
            expected_fp: run1.final_fp,
            got_fp: run2.final_fp,
            cause: DriftCause::Seed,
        });
    }
    let shared = run1.steps.len().min(run2.steps.len());
    for index in 0..shared {
        let a = run1.steps[index];
        let b = run2.steps[index];
        if a.state_fp != b.state_fp {
            return Err(Drift {
                step_index: index,
                expected_fp: a.state_fp,
                got_fp: b.state_fp,
                cause: DriftCause::State,
            });
        }
        if a.event_fp != b.event_fp {
            return Err(Drift {
                step_index: index,
                expected_fp: a.event_fp,
                got_fp: b.event_fp,
                cause: DriftCause::Event,
            });
        }
    }
    if run1.steps.len() != run2.steps.len() {
        let expected_fp = run1.steps.get(shared).map_or([0u8; 32], |s| s.state_fp);
        let got_fp = run2.steps.get(shared).map_or([0u8; 32], |s| s.state_fp);
        return Err(Drift {
            step_index: shared,
            expected_fp,
            got_fp,
            cause: DriftCause::Length,
        });
    }
    if run1.final_fp != run2.final_fp {
        return Err(Drift {
            step_index: shared,
            expected_fp: run1.final_fp,
            got_fp: run2.final_fp,
            cause: DriftCause::Final,
        });
    }
    Ok(())
}

/// Errors from [`Harness::run_bytes`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ReplayError {
    /// The canonical log bytes could not be decoded.
    Decode(DecodeError),
    /// The machine refused an event.
    Step(StepError),
}

impl core::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReplayError::Decode(e) => write!(f, "cannot decode log: {e}"),
            ReplayError::Step(e) => write!(f, "{e}"),
        }
    }
}

/// The replay harness: a step machine plus the run/compare operations.
///
/// `Harness` is a thin wrapper around a [`Step`] implementation. It holds
/// no state of its own, so two harnesses wrapping the same machine behave
/// identically.
pub struct Harness<S: Step> {
    step: S,
}

impl<S: Step> Harness<S> {
    /// Wrap a step machine.
    pub fn new(step: S) -> Self {
        Self { step }
    }

    /// The wrapped machine.
    pub fn machine(&self) -> &S {
        &self.step
    }

    /// Replay a log and return the trace of per-step fingerprints.
    ///
    /// The run is deterministic: the same machine, the same seed and the same
    /// log always produce the same trace.
    pub fn run(&self, seed: u64, log: &EventLog) -> Result<TraceDigests, StepError> {
        let mut state = self.step.init(seed);
        let mut steps = Vec::with_capacity(log.len());
        let mut scratch = Vec::new();
        for event in log.events() {
            self.step.step(&mut state, event)?;
            let event_fp = event.digest_with(&mut scratch);
            steps.push(StepTrace {
                state_fp: S::fingerprint(&state),
                event_fp,
            });
        }
        Ok(TraceDigests {
            seed,
            steps,
            final_fp: S::fingerprint(&state),
            log_digest: log.digest(),
        })
    }

    /// Decode canonical log bytes and replay them.
    pub fn run_bytes(&self, seed: u64, bytes: &[u8]) -> Result<TraceDigests, ReplayError> {
        let log = EventLog::from_bytes(bytes).map_err(ReplayError::Decode)?;
        self.run(seed, &log).map_err(ReplayError::Step)
    }
}
