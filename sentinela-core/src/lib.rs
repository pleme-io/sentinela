//! sentinela-core — the injectable, testable algebra of `sentinela`, the
//! Darwin GitOps node-sync daemon (the Mac peer of NixOS `comin`).
//!
//! A single long-running daemon keeps this Mac's darwin system equal to
//! one repo's branch HEAD: it probes HEAD over the git protocol
//! (rate-limit-immune), builds it rev-pinned, re-checks freshness, and
//! activates — attesting each deploy to an append-only BLAKE3 chain.
//!
//! This crate is **pure over a [`GitopsEnv`]**: it decides *what* to do;
//! the env *does* it (ls-remote / build / switch / clock / receipt-store).
//! Every transition and invariant is provable against [`MockEnv`] — no
//! network, no build, no clock. The real env (git + darwin-rebuild + a
//! file-backed chain) lives in the `sentinela` binary.
//!
//! The five guards that made the v1.5 shell loop rollback-proof survive
//! as *structure* here (see [`fsm`]): fail-closed, skip-if-unchanged,
//! rev-pinned build, post-build no-downgrade re-check, receipt-before-idle
//! — plus single-flight, which is now structural (one daemon, one loop).

#![forbid(unsafe_code)]

mod busy;
mod checks;
mod deploy_path;
mod env;
mod fsm;
mod inert;
mod probation;
mod quiet;
mod receipt;
mod rev;
mod switch_units;

pub use busy::{BusyDeferral, BusyGate, BusyOverride, BusyReading, ProbeReading};
pub use checks::{
    CheckResult, CheckState, ChecksVerdict, GreenPolicy, RevisionPolicy, verdict as checks_verdict,
};
pub use deploy_path::{
    Armed, PathRefusal, StorePath, armed_for, armed_of, nixos_toplevel_of, path_for as deploy_path_for,
};
pub use env::{BuildProgress, EnvError, GitopsEnv, Heartbeat, Interruption, LoopConfig, Phase, PlanOutcome, PlanVerdict, RebuildDriver};
pub use inert::{InertPath, only_inert};
pub use fsm::{Sentinela, State, TickOutcome};
pub use probation::{HealthProbe, ProbeCheck, ProbeFailure, ProbeFault, Probation, RollbackPolicy};
pub use receipt::{
    ChainError, DeployReceipt, GENESIS_HASH, Generation, Health, MAX_ERROR_BYTES, Outcome,
    ReceiptChain, bound_text,
};
pub use quiet::QuietWindow;
pub use rev::{Rev, RevError};
pub use switch_units::only_ignored_units_failed;

#[cfg(any(test, feature = "mock"))]
pub use env::MockEnv;
