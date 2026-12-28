#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use sweeper_core::scanner::{execute_cleanup, CleanupParams, UserApprovedFiles};
use sweeper_core::types::JunkCategoryId;

// Separate test executable so the simulated Windows profile is process-local.
#[test]
fn explicit_browser_cleanup_rejects_profile_files_and_nested_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path().join(r"Google\Chrome\User Data\Default");
    std::env::set_var("SWEEPER_NATIVE_WINDOWS", "true");
    std::env::set_var("LOCALAPPDATA", tmp.path());
    std::env::set_var("APPDATA", tmp.path().join("Roaming"));
    let paths: Vec<_> = [
        r"Extensions\abc\manifest.json",
        r"Local Extension Settings\abc\000001.log",
        r"Network\Cookies",
        r"Cache\Cache_Data\notes.txt",
        r"Cache\Cache_Data\nested\f_000123",
        r"Cache\Cache_Data\Bookmarks",
    ]
    .iter()
    .map(|rel| {
        let path = profile.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"keep").unwrap();
        path
    })
    .collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cache_entry = profile.join(r"Cache\Cache_Data\f_000123");
    std::fs::write(&cache_entry, b"temporary").unwrap();
    assert_eq!(
        runtime.block_on(sweeper_core::tools::scan_browser_traces_bytes()),
        9
    );
    for category_ids in [None, Some(vec![JunkCategoryId::BrowserCache])] {
        let result = runtime.block_on(execute_cleanup(
            CleanupParams {
                category_ids,
                relative_paths: Some(
                    paths
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                ),
                min_file_age_days: 0,
            },
            &UserApprovedFiles::new(),
        ));
        assert_eq!(result.total_files_removed, 0);
        assert_eq!(result.errors_count, paths.len());
        for path in &paths {
            assert_eq!(std::fs::read(path).unwrap(), b"keep");
        }
    }
}
