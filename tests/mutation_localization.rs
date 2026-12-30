//! The falsifiable MVP, part two: a single-byte fault must be *localized*.
//!
//! Three fault families are exercised on each of the three demo machines:
//!
//! 1. **payload mutations** - one byte of an event's payload is flipped. The
//!    mutated log still decodes; the two replays must be reported as
//!    diverging at exactly the step that owns the corrupted byte.
//! 2. **whole-log mutations** - one byte anywhere in the canonical encoding
//!    is flipped. The log is either rejected (at decode, or by the machine
//!    refusing the damaged event), or the two replays must be reported as
//!    diverging at the step that owns the byte.
//! 3. **state-callback mutations** - the fingerprint a run reports for one
//!    step is corrupted. The comparison must blame exactly that step.

mod common;

use common::{
    event_byte_ranges, inject_mutation, inject_state_mutation, payload_byte_ranges, random_log,
    CounterLattice, Family, MapWriter, RamMachine, SplitMix64,
};
use determinism_harness::{replay_compare, DriftCause, EventLog, Harness, StepError, TraceDigests};

/// The seed every replay in this file starts from.
const RUN_SEED: u64 = 0x00c0_ffee_1234_5678;

/// The seed the log generator starts from.
const LOG_SEED: u64 = 0x5eed_1234_5678_9abc;

/// How many single-byte payload mutations each machine is given.
const PAYLOAD_MUTATIONS: usize = 10_000;

/// How many single-byte whole-log mutations each machine is given.
const LOG_MUTATIONS: usize = 2_000;

/// How many state-callback mutations each machine is given.
const STATE_MUTATIONS: usize = 1_000;

/// The lower bound the localization rate must reach.
const REQUIRED_RATE: f64 = 0.999;

/// The tally of one fault family.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Tally {
    /// The replays diverged at exactly the step that owns the fault.
    localized: usize,
    /// ...and the state fingerprints themselves differed there.
    localized_by_state: usize,
    /// ...and only the event bytes differed there: the state happened to be
    /// the same on both sides.
    localized_by_event: usize,
    /// The mutated log was rejected while decoding.
    rejected_decode: usize,
    /// The mutated log decoded but the machine refused the damaged event.
    rejected_replay: usize,
    /// The replays diverged, but at the wrong step.
    mislocalized: usize,
    /// The replays did not diverge at all.
    undetected: usize,
}

impl Tally {
    /// Number of faults that were detected in any way.
    fn detected(&self) -> usize {
        self.localized + self.rejected_decode + self.rejected_replay
    }

    /// Number of faults injected.
    fn total(&self) -> usize {
        self.detected() + self.mislocalized + self.undetected
    }

    /// Share of faults that were pinned to the right step.
    fn rate(&self) -> f64 {
        if self.total() == 0 {
            return 1.0;
        }
        self.localized as f64 / self.total() as f64
    }
}

/// Run the payload-mutation family for one machine.
fn payload_family(
    family: Family,
    run: impl Fn(&EventLog) -> Result<TraceDigests, StepError>,
) -> Tally {
    let mut rng = SplitMix64::new(LOG_SEED);
    let mut tally = Tally::default();

    for _ in 0..PAYLOAD_MUTATIONS {
        let len = 4 + (rng.below(12) as usize);
        let log = random_log(family, &mut rng, len);
        let ranges = payload_byte_ranges(&log);
        let pick = rng.below(ranges.len() as u64) as usize;
        let (start, end) = ranges[pick];
        if start == end {
            // This event carries no payload; nothing to corrupt.
            continue;
        }
        let offset = start + (rng.below((end - start) as u64) as usize);

        let mut bytes = log.to_bytes();
        assert!(inject_mutation(&mut bytes, offset), "offset in range");
        let mutated = match EventLog::from_bytes(&bytes) {
            Ok(m) => m,
            Err(_) => {
                tally.rejected_decode += 1;
                continue;
            }
        };

        let base = match run(&log) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        let other = match run(&mutated) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        match replay_compare(&base, &other) {
            Err(drift) if drift.step_index == pick => {
                tally.localized += 1;
                match drift.cause {
                    DriftCause::State => tally.localized_by_state += 1,
                    DriftCause::Event => tally.localized_by_event += 1,
                    other => panic!("unexpected drift cause: {other:?}"),
                }
            }
            Err(_) => tally.mislocalized += 1,
            Ok(()) => tally.undetected += 1,
        }
    }
    tally
}

/// Run the whole-log mutation family for one machine.
fn log_family(family: Family, run: impl Fn(&EventLog) -> Result<TraceDigests, StepError>) -> Tally {
    let mut rng = SplitMix64::new(LOG_SEED);
    let mut tally = Tally::default();

    for _ in 0..LOG_MUTATIONS {
        let len = 4 + (rng.below(12) as usize);
        let log = random_log(family, &mut rng, len);
        let bytes = log.to_bytes();
        let offset = rng.below(bytes.len() as u64) as usize;
        let ranges = event_byte_ranges(&log);
        let owner = ranges
            .iter()
            .position(|(start, end)| offset >= *start && offset < *end);

        let mut mutated_bytes = bytes.clone();
        assert!(
            inject_mutation(&mut mutated_bytes, offset),
            "offset in range"
        );
        let mutated = match EventLog::from_bytes(&mutated_bytes) {
            Ok(m) => m,
            Err(_) => {
                tally.rejected_decode += 1;
                continue;
            }
        };

        let base = match run(&log) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        let other = match run(&mutated) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        match replay_compare(&base, &other) {
            Err(drift) => match owner {
                Some(index) if drift.step_index == index => tally.localized += 1,
                _ => tally.mislocalized += 1,
            },
            Ok(()) => tally.undetected += 1,
        }
    }
    tally
}

/// Run the state-callback family for one machine.
fn state_family(
    family: Family,
    run: impl Fn(&EventLog) -> Result<TraceDigests, StepError>,
) -> Tally {
    let mut rng = SplitMix64::new(LOG_SEED);
    let mut tally = Tally::default();

    for _ in 0..STATE_MUTATIONS {
        let len = 4 + (rng.below(12) as usize);
        let log = random_log(family, &mut rng, len);
        let mut base = match run(&log) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        let other = match run(&log) {
            Ok(t) => t,
            Err(_) => {
                tally.rejected_replay += 1;
                continue;
            }
        };
        let index = rng.below(base.len() as u64) as usize;
        assert!(inject_state_mutation(&mut base.steps[index].state_fp));
        match replay_compare(&base, &other) {
            Err(drift) if drift.step_index == index => tally.localized += 1,
            Err(_) => tally.mislocalized += 1,
            Ok(()) => tally.undetected += 1,
        }
    }
    tally
}

/// The payload-mutation gate for one machine.
macro_rules! payload_gate {
    ($family:expr, $machine:expr, $test_name:ident) => {
        #[test]
        fn $test_name() {
            let harness = Harness::new($machine);
            let run = |log: &EventLog| harness.run(RUN_SEED, log);
            let tally = payload_family($family, run);
            println!(
                "{}: payload mutations {}/{} localized ({:.6}) [state {} / event {}], rejected at decode {}, \
                 refused by the machine {}, mis-localized {}, undetected {}",
                $family.name(),
                tally.localized,
                tally.total(),
                tally.rate(),
                tally.localized_by_state,
                tally.localized_by_event,
                tally.rejected_decode,
                tally.rejected_replay,
                tally.mislocalized,
                tally.undetected
            );
            assert!(
                tally.rate() >= REQUIRED_RATE,
                "{}: localization rate {:.6} below the required {REQUIRED_RATE}",
                $family.name(),
                tally.rate()
            );
            assert_eq!(tally.mislocalized, 0, "a fault must never be blamed on the wrong step");
            assert_eq!(tally.undetected, 0, "every fault must be detected");
        }
    };
}

/// The whole-log mutation gate for one machine.
macro_rules! log_gate {
    ($family:expr, $machine:expr, $test_name:ident) => {
        #[test]
        fn $test_name() {
            let harness = Harness::new($machine);
            let run = |log: &EventLog| harness.run(RUN_SEED, log);
            let tally = log_family($family, run);
            println!(
                "{}: whole-log mutations {}/{} localized, rejected at decode {}, \
                 refused by the machine {}, mis-localized {}, undetected {}",
                $family.name(),
                tally.localized,
                tally.total(),
                tally.rejected_decode,
                tally.rejected_replay,
                tally.mislocalized,
                tally.undetected
            );
            assert_eq!(
                tally.mislocalized, 0,
                "a fault must never be blamed on the wrong step"
            );
            assert_eq!(
                tally.undetected, 0,
                "every fault must be detected or rejected"
            );
        }
    };
}

payload_gate!(
    Family::Counter,
    CounterLattice,
    counter_payload_mutations_localize
);
payload_gate!(Family::Ram, RamMachine, ram_payload_mutations_localize);
payload_gate!(Family::Map, MapWriter, map_payload_mutations_localize);

log_gate!(
    Family::Counter,
    CounterLattice,
    counter_log_mutations_localize
);
log_gate!(Family::Ram, RamMachine, ram_log_mutations_localize);
log_gate!(Family::Map, MapWriter, map_log_mutations_localize);

/// A corrupted state fingerprint must be blamed on exactly its own step.
#[test]
fn state_callback_mutations_localize() {
    let harness = Harness::new(CounterLattice);
    let run = |log: &EventLog| harness.run(RUN_SEED, log);
    let tally = state_family(Family::Counter, run);
    println!(
        "state-callback mutations {}/{} localized, mis-localized {}, undetected {}",
        tally.localized,
        tally.total(),
        tally.mislocalized,
        tally.undetected
    );
    assert_eq!(tally.undetected, 0);
    assert_eq!(tally.mislocalized, 0);
    assert!(tally.rate() >= REQUIRED_RATE);
}

/// A corrupted state fingerprint is reported as a state drift, not an event
/// drift: the log was identical.
#[test]
fn state_mutation_is_reported_as_a_state_drift() {
    let mut rng = SplitMix64::new(LOG_SEED);
    let log = random_log(Family::Counter, &mut rng, 10);
    let harness = Harness::new(CounterLattice);
    let base = harness.run(RUN_SEED, &log).unwrap();
    let mut corrupted = base.clone();
    assert!(inject_state_mutation(&mut corrupted.steps[3].state_fp));
    let drift = replay_compare(&base, &corrupted).expect_err("the corrupted step must drift");
    assert_eq!(drift.step_index, 3);
    assert_eq!(drift.cause, DriftCause::State);
}
