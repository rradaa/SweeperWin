#![cfg(windows)]
#![allow(clippy::unwrap_used)]
use std::fs;
use sweeper_core::dashboard::Preview;
use sweeper_core::scanner::DeepScanParams;
use sweeper_core::types::{JunkCategoryId, ScanMode};

// This integration executable has its own process-local TEMP. No real cleanup roots.
#[test]
fn preview_is_complete_and_only_unchanged_selected_files_are_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::env::set_var("SWEEPER_NATIVE_WINDOWS", "true");
    std::env::set_var("TEMP", root);
    for i in 0..260 {
        fs::write(root.join(format!("sample{i}.tmp")), b"test").unwrap();
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let preview = runtime
        .block_on(Preview::create(DeepScanParams {
            mode: ScanMode::Manual,
            category_ids: Some(vec![JunkCategoryId::UserTemp]),
            min_file_age_days: 0,
            concurrency_limit: 1,
            low_priority_yield: false,
            unbounded_collection: false,
        }))
        .unwrap();
    assert_eq!(preview.files.len(), 260);
    assert!(!preview.accepts("wrong", &[0]));
    assert!(!preview.accepts(&preview.scan_id, &[]));
    assert!(!preview.accepts(&preview.scan_id, &[0, 0]));
    assert!(!preview.accepts(&preview.scan_id, &[260]));
    let files: Vec<_> = preview
        .files
        .iter()
        .map(|f| root.join(&f.file_name))
        .collect();
    fs::write(&files[1], b"changed").unwrap();
    fs::rename(&files[2], root.join("old.tmp")).unwrap();
    fs::write(&files[2], b"test").unwrap();
    fs::write(root.join("new.tmp"), b"new").unwrap();
    let outcome = runtime.block_on(preview.delete(&[0, 1, 2])).unwrap();
    assert_eq!(outcome.total_files_removed, 1);
    assert_eq!(outcome.errors_count, 2);
    assert!(!files[0].exists());
    assert!(files[1..].iter().all(|f| f.exists()));
    assert!(root.join("new.tmp").exists());
}
