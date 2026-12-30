# Changelog

All notable changes to this project will be documented in this file.

## 0.1.0 — 2026-12-30

### Added

- `event`: `Event` (`seq`, `actor`, `kind`, `payload`) and `EventLog` with a
  canonical byte encoding (magic `WDTH`, version 1, big-endian, one valid byte
  string per event sequence) and the always-available SHA-256 log digest.
- `harness`: the `Step` trait (`init`, `step`, `fingerprint`),
  `Harness::run(seed, log) -> TraceDigests` with one fingerprint per step
  plus the final one, and `replay_compare(run1, run2)` returning the first
  `Drift { step_index, expected_fp, got_fp, cause }`.
- `chain` (feature `chain`, default on): `ChainedLog`, a hash-chain wrapper
  over a log whose `verify_chain` reports the exact index of the first broken
  link.
- `sha256`: streaming SHA-256 from FIPS 180-4, no heap; pinned test vectors.
- `mutation` (feature `test-util`, default off): single-byte fault injectors
  for the log, the log digest and the state fingerprint.
- Test suite: three demo machines (integer counter lattice, 256-byte RAM
  machine, ordered-map writer); 20,000 fixed-seed random logs per machine
  replayed three times each; 10,000 single-byte payload mutations and 2,000
  whole-log mutations per machine; 1,000 state-callback mutations; eight
  pinned golden fixtures; canonical-encoding and hash-chain suites.

### Notes

- MSRV 1.70, verified on installed toolchains (see `RESULTS.md`).
- Zero dependencies; `#![forbid(unsafe_code)]`; the core is `no_std` plus
  `alloc`.
