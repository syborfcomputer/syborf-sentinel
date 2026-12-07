//! Core orchestration, clean-file caching, process-tree correlation, and
//! sandboxed worker management for Syborf Sentinel™ (Milestone 1.2).

pub mod broker;
pub mod bundle_verify;
pub mod cache;
pub mod correlator;
pub mod engine;
pub mod etw_consumer;
pub mod live_sensor;
pub mod sensor;
