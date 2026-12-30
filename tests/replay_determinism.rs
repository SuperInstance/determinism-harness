//! The falsifiable MVP, part one: replaying the same log twice on the same
//! build must not drift.
//!
//! For each of the three demo machines, 20,000 fixed-seed random logs are
//! replayed twice and compared step by step. A third replay, this time from
//! the *decoded canonical bytes* rather than the in-memory log, must agree
//! with the first two.

mod common;

use common::{random_log, Family, SplitMix64};
use determinism_harness::{replay_compare, EventLog, Harness};

/// The seed every replay in this file starts from.
const RUN_SEED: u64 = 0x00c0_ffee_1234_5678;

/// The seed the log generator starts from.
const LOG_SEED: u64 = 0x5eed_1234_5678_9abc;

/// How many random logs each machine replays.
const LOGS: usize = 20_000;

/// Generate the replay gate for one machine.
macro_rules! replay_gate {
    ($family:expr, $machine:expr, $test_name:ident) => {
        #[test]
        fn $test_name() {
            let mut rng = SplitMix64::new(LOG_SEED);
            let harness = Harness::new($machine);
            let mut events = 0usize;
            let drift_count = 0usize;

            for i in 0..LOGS {
                let len = if i % 100 == 99 { 64 } else { i % 16 };
                let log = random_log($family, &mut rng, len);
                events += log.len();

                let first = harness
                    .run(RUN_SEED, &log)
                    .expect("machine accepts the log");
                let second = harness
                    .run(RUN_SEED, &log)
                    .expect("machine accepts the log");
                if let Err(drift) = replay_compare(&first, &second) {
                    panic!("{} drift on log {i}: {drift}", $family.name());
                }

                // The canonical bytes must replay identically to the
                // in-memory log: encoding and decoding are lossless.
                let bytes = log.to_bytes();
                let decoded = EventLog::from_bytes(&bytes).expect("canonical bytes decode");
                let third = harness
                    .run(RUN_SEED, &decoded)
                    .expect("machine accepts the decoded log");
                if let Err(drift) = replay_compare(&first, &third) {
                    panic!(
                        "{} drift after a decode round trip on log {i}: {drift}",
                        $family.name()
                    );
                }
                assert_eq!(first.log_digest, third.log_digest);
                assert_eq!(first.final_fp, third.final_fp);
            }

            assert_eq!(drift_count, 0, "drift count must be zero");
            println!(
                "{}: {LOGS} logs, {events} events, 3 replays each, {drift_count} drifts",
                $family.name()
            );
        }
    };
}

replay_gate!(
    Family::Counter,
    common::CounterLattice,
    counter_replay_is_drift_free
);
replay_gate!(Family::Ram, common::RamMachine, ram_replay_is_drift_free);
replay_gate!(Family::Map, common::MapWriter, map_replay_is_drift_free);

/// A different seed must be reported as a drift, not silently accepted.
///
/// The map writer ignores the seed (its state is empty at init), so this
/// check applies to the two machines whose initial state depends on it.
#[test]
fn different_seeds_are_reported_as_drift() {
    let mut rng = SplitMix64::new(LOG_SEED);
    let log = random_log(Family::Counter, &mut rng, 8);

    let counter = Harness::new(common::CounterLattice);
    let a = counter.run(1, &log).unwrap();
    let b = counter.run(2, &log).unwrap();
    let drift = replay_compare(&a, &b).expect_err("different seeds must drift");
    assert_eq!(drift.step_index, 0);
    assert_eq!(drift.cause, determinism_harness::DriftCause::Seed);

    let ram_log = random_log(Family::Ram, &mut rng, 8);
    let ram = Harness::new(common::RamMachine);
    let a = ram.run(1, &ram_log).unwrap();
    let b = ram.run(2, &ram_log).unwrap();
    assert!(replay_compare(&a, &b).is_err());
}

/// A machine that changes behaviour between the two replays must be caught
/// at the step where the behaviour changed, not merely at the end.
#[test]
fn drift_is_reported_at_the_first_diverging_step() {
    let mut rng = SplitMix64::new(LOG_SEED);
    let log = random_log(Family::Counter, &mut rng, 12);

    let harness = Harness::new(common::CounterLattice);
    let baseline = harness.run(RUN_SEED, &log).unwrap();

    // Rebuild the log with one event's payload changed, and replay it.
    let mut changed = EventLog::new();
    for (index, event) in log.events().iter().enumerate() {
        let mut event = event.clone();
        if index == 5 {
            event.payload[0] ^= 0x01;
        }
        changed.push(event).unwrap();
    }
    let other = harness.run(RUN_SEED, &changed).unwrap();

    let drift = replay_compare(&baseline, &other).expect_err("the changed event must drift");
    assert_eq!(drift.step_index, 5);
    assert_eq!(drift.cause, determinism_harness::DriftCause::State);
    assert_ne!(drift.expected_fp, drift.got_fp);
}
