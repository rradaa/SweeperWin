//! Compare cached settings reads with and without cloning the last scan.
//! cargo run --manifest-path rust/Cargo.toml -p sweeper-core --example state_reads
use std::{hint::black_box, time::Instant};
use sweeper_core::{store::AppStore, types::*};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = AppStore::new(dir.path().join("benchmark.json"));
    let files: Vec<_> = (0..2000)
        .map(|i| ScannedFileRecord {
            id: i.to_string(),
            category_id: JunkCategoryId::UserTemp,
            file_name: format!("{i}.tmp"),
            display_path: format!(r"C:\Temp\{i}.tmp"),
            relative_path: format!("Temp/{i}.tmp"),
            size_bytes: 1,
            modified_at: "2026-01-01T00:00:00Z".into(),
            age_days: 1,
        })
        .collect();
    store
        .save_last_scan_snapshot(Some(DeepScanResult {
            scan_id: "benchmark".into(),
            mode: ScanMode::Manual,
            started_at: "2026-01-02T00:00:00Z".into(),
            completed_at: "2026-01-02T00:00:01Z".into(),
            environment_mode: EnvironmentMode::WindowsSandbox,
            total_bytes: files.len() as u64,
            total_files: files.len(),
            categories: vec![],
            metrics: ScanMetrics {
                duration_ms: 1000,
                peak_rss_mb: 0.0,
                heap_delta_kb: 0,
                directories_traversed: 1,
                files_evaluated: files.len(),
                concurrency_limit: 1,
            },
            files,
            truncated: false,
        }))
        .await?;
    for shared in [false, true] {
        let mut times = Vec::new();
        for _ in 0..101 {
            let start = Instant::now();
            let days = if shared {
                store.shared_state().await?.engine.min_file_age_days
            } else {
                store.load_state().await?.engine.min_file_age_days
            };
            black_box(days);
            times.push(start.elapsed());
        }
        times.sort_unstable();
        println!("shared={shared} median={:?}", times[50]);
    }
    Ok(())
}
