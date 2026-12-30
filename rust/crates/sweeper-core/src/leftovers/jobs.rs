use std::collections::{BTreeMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use super::registry::RegistryProgressTracker;
use super::{Coverage, Issue, LeftoverScanLevel, Provider, ProviderResult};

#[derive(Clone, Debug)]
pub struct Job(Arc<State>);

impl Default for Job {
    fn default() -> Self {
        Self::for_level(LeftoverScanLevel::Advanced)
    }
}

#[derive(Debug)]
struct State {
    stop: Arc<AtomicBool>,
    cancel_notify: Arc<tokio::sync::Notify>,
    visited: AtomicUsize,
    budget: usize,
    started: Instant,
    timeout: Duration,
    issues: Mutex<Vec<String>>,
    phase: Mutex<&'static str>,
    providers: Mutex<BTreeMap<Provider, ProviderResult>>,
    workers: Arc<tokio::sync::Semaphore>,
    registry_tracker: RegistryProgressTracker,
}

impl Job {
    /// Creates a scan job with SPEC §4 limits for the requested level.
    /// - Safe: 15s, 25,000 visited
    /// - Moderate: 30s, 75,000 visited
    /// - Advanced: 60s, 150,000 visited (non-registry providers only; deep Registry uses its own tracker)
    pub fn for_level(level: LeftoverScanLevel) -> Self {
        let (timeout, budget) = match level {
            LeftoverScanLevel::Safe => (Duration::from_secs(15), 25_000),
            LeftoverScanLevel::Moderate => (Duration::from_secs(30), 75_000),
            LeftoverScanLevel::Advanced => (Duration::from_secs(60), 150_000),
        };
        Self::with_limits(timeout, budget)
    }

    /// Creates a job with explicit timeout and visit budget (for deterministic tests).
    pub fn with_limits(timeout: Duration, budget: usize) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(tokio::sync::Notify::new());
        let registry_tracker = RegistryProgressTracker::new("", Arc::clone(&stop));
        Self(Arc::new(State {
            stop,
            cancel_notify,
            visited: AtomicUsize::new(0),
            budget,
            started: Instant::now(),
            timeout,
            issues: Mutex::new(Vec::new()),
            phase: Mutex::new(""),
            providers: Mutex::new(BTreeMap::new()),
            workers: Arc::new(tokio::sync::Semaphore::new(4)),
            registry_tracker,
        }))
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0.stop)
    }

    pub async fn cancelled_signal(&self) {
        if self.cancelled() {
            return;
        }
        let notified = self.0.cancel_notify.notified();
        if self.cancelled() {
            return;
        }
        notified.await;
    }

    pub fn registry_tracker(&self) -> RegistryProgressTracker {
        self.0.registry_tracker.clone()
    }

    pub fn cancel(&self) {
        self.0.stop.store(true, Ordering::Release);
        self.0.registry_tracker.cancel();
        self.0.cancel_notify.notify_waiters();
    }

    pub fn cancelled(&self) -> bool {
        self.0.stop.load(Ordering::Acquire)
    }

    pub fn timed_out(&self) -> bool {
        self.0.started.elapsed() >= self.0.timeout
    }

    pub fn budget_exhausted(&self) -> bool {
        self.0.visited.load(Ordering::Relaxed) >= self.0.budget
    }

    pub fn visited(&self) -> u64 {
        self.0.visited.load(Ordering::Relaxed) as u64
    }

    pub fn step(&self) -> bool {
        if self.cancelled() || self.timed_out() {
            return false;
        }
        let prev = self.0.visited.fetch_add(1, Ordering::Relaxed);
        prev < self.0.budget
    }

    /// Advances the shared atomic budget and updates per-provider coverage on stop/limit/timeout.
    pub fn step_for(&self, provider: Provider) -> bool {
        if self.cancelled() {
            self.mark_provider_issue(provider, Coverage::Cancelled, Issue::Cancelled);
            return false;
        }
        if self.timed_out() {
            self.issue("Tarama süre sınırına ulaştı");
            self.mark_provider_issue(provider, Coverage::Partial, Issue::Timeout);
            return false;
        }
        let prev = self.0.visited.fetch_add(1, Ordering::Relaxed);
        if prev >= self.0.budget {
            self.issue("Tarama ziyaret sınırına ulaştı");
            self.mark_provider_issue(provider, Coverage::Partial, Issue::Limit);
            return false;
        }
        if let Ok(mut map) = self.0.providers.lock() {
            let entry = map.entry(provider).or_insert_with(|| ProviderResult {
                provider,
                coverage: Coverage::Complete,
                visited: 0,
                issues: Vec::new(),
            });
            entry.visited = entry.visited.saturating_add(1);
        }
        true
    }

    pub fn record_provider(&self, result: ProviderResult) {
        if let Ok(mut map) = self.0.providers.lock() {
            map.insert(result.provider, result);
        }
    }

    pub fn mark_provider_issue(&self, provider: Provider, coverage: Coverage, issue: Issue) {
        if let Ok(mut map) = self.0.providers.lock() {
            let entry = map.entry(provider).or_insert_with(|| ProviderResult {
                provider,
                coverage,
                visited: 0,
                issues: Vec::new(),
            });
            entry.coverage = match (entry.coverage, coverage) {
                (Coverage::Cancelled, _) | (_, Coverage::Cancelled) => Coverage::Cancelled,
                (Coverage::Unavailable, _) | (_, Coverage::Unavailable) => Coverage::Unavailable,
                (Coverage::Partial, _) | (_, Coverage::Partial) => Coverage::Partial,
                _ => Coverage::Complete,
            };
            if !entry.issues.contains(&issue) {
                entry.issues.push(issue);
            }
        }
    }

    pub fn mark_provider_complete(&self, provider: Provider) {
        if let Ok(mut map) = self.0.providers.lock() {
            map.entry(provider).or_insert_with(|| ProviderResult {
                provider,
                coverage: Coverage::Complete,
                visited: 0,
                issues: Vec::new(),
            });
        }
    }

    pub fn coverage(&self) -> Vec<ProviderResult> {
        self.0
            .providers
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Semaphore limiting concurrency to at most 4 workers per scan.
    pub fn workers(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.0.workers)
    }

    pub fn phase(&self, name: &'static str) {
        if let Ok(mut p) = self.0.phase.lock() {
            *p = name;
        }
    }

    pub fn progress(&self) -> (&'static str, usize) {
        (
            self.0.phase.lock().map(|p| *p).unwrap_or_default(),
            self.0.visited.load(Ordering::Relaxed),
        )
    }

    pub fn issue(&self, msg: &str) {
        if let Ok(mut v) = self.0.issues.lock() {
            if v.len() < 12 && !v.iter().any(|s| s == msg) {
                v.push(msg.into());
            }
        }
    }

    pub fn issues(&self) -> Vec<String> {
        self.0
            .issues
            .lock()
            .map(|v| v.clone())
            .unwrap_or_else(|_| vec!["İş durumu okunamadı".into()])
    }

    pub(super) fn io(&self, err: &std::io::Error) {
        match err.kind() {
            std::io::ErrorKind::NotFound => (),
            std::io::ErrorKind::PermissionDenied => self.issue("Erişim reddedildi"),
            _ => self.issue("Bazı girdiler okunamadı"),
        }
    }

    #[allow(dead_code)]
    pub(super) fn io_for(&self, provider: Provider, err: &std::io::Error) {
        match err.kind() {
            std::io::ErrorKind::NotFound => (),
            std::io::ErrorKind::PermissionDenied => {
                self.issue("Erişim reddedildi");
                self.mark_provider_issue(provider, Coverage::Partial, Issue::Denied);
            }
            _ => {
                self.issue("Bazı girdiler okunamadı");
                self.mark_provider_issue(provider, Coverage::Partial, Issue::Io);
            }
        }
    }

    /// Used by tests to verify zero stale jobs remain.
    #[allow(dead_code)]
    pub fn elapsed(&self) -> Duration {
        self.0.started.elapsed()
    }
}

/// Process-wide scan concurrency limit: max 2 concurrent scans (SPEC §4).
pub(super) static SCANS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// Per-target cleanup guard ensuring at most 1 concurrent cleanup per target key (SPEC §4).
static ACTIVE_CLEANS: std::sync::LazyLock<Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);
static CLEAN_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct TargetCleanGuard {
    key: String,
    _seq: u64,
}

impl TargetCleanGuard {
    pub fn try_acquire(target_key: &str) -> Option<Self> {
        let key = target_key.trim().to_ascii_lowercase();
        let mut set = ACTIVE_CLEANS.lock().ok()?;
        if !set.insert(key.clone()) {
            return None;
        }
        Some(Self {
            key,
            _seq: CLEAN_SEQ.fetch_add(1, Ordering::Relaxed),
        })
    }
}

impl Drop for TargetCleanGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = ACTIVE_CLEANS.lock() {
            set.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolated_cancel() {
        let a = Job::default();
        let b = Job::default();
        a.clone().cancel();
        assert!(!a.step());
        assert!(b.step());
        b.io(&std::io::ErrorKind::PermissionDenied.into());
        assert_eq!(b.issues().len(), 1);
        assert!(a.issues().is_empty());
    }

    #[test]
    fn budget_and_timeout_mark_provider_partial() {
        let j = Job::with_limits(Duration::from_secs(5), 2);
        assert!(j.step_for(Provider::Files));
        assert!(j.step_for(Provider::Files));
        assert!(!j.step_for(Provider::Files));
        let cov = j.coverage();
        assert_eq!(cov.len(), 1);
        assert_eq!(cov[0].provider, Provider::Files);
        assert_eq!(cov[0].coverage, Coverage::Partial);
        assert!(cov[0].issues.contains(&Issue::Limit));
    }
}
