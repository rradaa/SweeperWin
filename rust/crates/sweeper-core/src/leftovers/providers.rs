//! Read-only provider abstractions for deterministic testing and Windows discovery.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    Coverage, Issue, LeftoverItem, LeftoverScanRequest, Provider, ProviderResult, Target,
};
use crate::programs::InstalledProgram;

/// Envelope pairing observed items with provider coverage & diagnostics.
#[derive(Debug, Clone)]
pub struct ProviderRead<T> {
    pub items: T,
    pub result: ProviderResult,
}

impl<T> ProviderRead<T> {
    pub fn complete(provider: Provider, items: T, visited: u64) -> Self {
        Self {
            items,
            result: ProviderResult {
                provider,
                coverage: Coverage::Complete,
                visited,
                issues: Vec::new(),
            },
        }
    }

    pub fn unavailable(provider: Provider, items: T, issue: Issue) -> Self {
        Self {
            items,
            result: ProviderResult {
                provider,
                coverage: Coverage::Unavailable,
                visited: 0,
                issues: vec![issue],
            },
        }
    }
}

/// Abstract clock for deterministic TTL and future-timestamp testing.
pub trait Clock: Send + Sync {
    fn unix_now(&self) -> i64;
}

/// Real system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Read-only inventory provider returning active installed programs and coverage.
pub trait InventoryProvider: Send + Sync {
    fn list_active(&self) -> ProviderRead<Vec<InstalledProgram>>;
}

/// Read-only association provider (`RegisteredApplications` -> `Capabilities` -> `ProgID`).
pub trait AssociationProvider: Send + Sync {
    fn scan(
        &self,
        req: &LeftoverScanRequest,
        executables: &[String],
        job: &super::jobs::Job,
    ) -> ProviderRead<Vec<LeftoverItem>>;
}

/// Read-only firewall rule provider matching exact product executable paths.
pub trait FirewallProvider: Send + Sync {
    fn scan(
        &self,
        executables: &[String],
        job: &super::jobs::Job,
    ) -> ProviderRead<Vec<LeftoverItem>>;
}

/// Abstraction over destructive writes so tests can assert zero writes on blocked scenarios.
pub trait CleanerBackend: Send + Sync {
    fn delete_fs(&self, path: &PathBuf, permanent: bool) -> std::io::Result<()>;
    fn delete_reg_value(&self, target: &Target, expected_digest: [u8; 32]) -> bool;
    fn delete_task(&self, name: &str) -> bool;
    fn delete_service(&self, name: &str) -> bool;
    fn update_user_path(&self, segment: &str, expected_digest: [u8; 32]) -> bool;
}
