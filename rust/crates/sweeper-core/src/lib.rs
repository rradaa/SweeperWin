//! Core domain engine for SweeperWin.
//!
//! Contains all pure business logic, security confinement checks, streaming
//! filesystem scanning, multi-pass secure shredding, scheduling, atomic state
//! persistence, GitHub Releases auto-updating, safe system bridge execution,
//! and CLI parsing.

pub mod background;
pub mod backup;
pub mod bridge;
pub mod cli_parser;
pub mod error;
pub mod icons;
pub mod leftovers;
pub mod programs;
pub mod reports;
pub mod sandbox;
pub mod scanner;
pub mod dashboard;
pub mod schedule;
pub mod security;
pub mod settings;
pub mod shredder;
pub mod store;
pub mod telemetry;
pub mod tools;
pub mod types;
pub mod updater;
pub mod windows_system;

pub use error::{Result, SweeperError};
pub use security::{active_critical_ops_count, has_active_critical_ops, CriticalOpGuard};
