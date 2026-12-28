//! Safe native Windows system bridge (allowlisted executable runner & filesystem helpers).

use std::path::{Component, Path};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Result, SweeperError};
#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;
use crate::windows_system::{
    detect_windows_elevation, has_reparse_ancestor_or_file, is_unc_or_network_path,
    resolve_system32_binary, run_elevated_process, ElevatedLaunchError,
};

pub const ALLOWED_BRIDGE_EXECUTABLES: &[&str] = &[
    "powershell.exe",
    "reg.exe",
    "taskkill.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandDescriptor {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub requires_elevation: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandExecutionOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub command: CommandDescriptor,
    pub duration_ms: u64,
}

pub fn is_allowed_bridge_executable(executable: &str) -> bool {
    let trimmed = executable.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    ALLOWED_BRIDGE_EXECUTABLES.contains(&lower.as_str())
}

pub async fn exec_allowlisted_command(descriptor: CommandDescriptor) -> Result<CommandExecutionOutput> {
    if !cfg!(windows) {
        return Err(SweeperError::InvalidInput(
            "Yerel Windows sistem köprüsü yalnızca Windows üzerinde kullanılabilir.".into(),
        ));
    }

    let executable = descriptor.executable.trim();
    if !is_allowed_bridge_executable(executable) {
        return Err(SweeperError::SecurityViolation(format!(
            "Sistem köprüsü bu çalıştırılabilir dosyaya izin vermiyor: {executable}"
        )));
    }

    let resolved_exe = resolve_system32_binary(executable);
    if !resolved_exe.is_absolute()
        || !resolved_exe.is_file()
        || has_reparse_ancestor_or_file(&resolved_exe)
    {
        return Err(SweeperError::SecurityViolation(format!(
            "İzin verilen sistem ikilisi doğrulanamadı: {}",
            resolved_exe.display()
        )));
    }

    let start = Instant::now();

    if descriptor.requires_elevation && !detect_windows_elevation().await {
        let exe_clone = resolved_exe.clone();
        let args_clone = descriptor.args.clone();
        let res = tokio::task::spawn_blocking(move || {
            run_elevated_process(&exe_clone, &args_clone, None, 60_000)
        })
        .await;

        return match res {
            Ok(Ok(exit_code)) => Ok(CommandExecutionOutput {
                exit_code,
                stdout: String::new(),
                stderr: String::new(),
                command: descriptor,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
            Ok(Err(ElevatedLaunchError::Cancelled)) => Ok(CommandExecutionOutput {
                exit_code: 1223,
                stdout: String::new(),
                stderr: ElevatedLaunchError::Cancelled.to_string(),
                command: descriptor,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
            Ok(Err(err)) => Ok(CommandExecutionOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: err.to_string(),
                command: descriptor,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
            Err(join_err) => Ok(CommandExecutionOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: join_err.to_string(),
                command: descriptor,
                duration_ms: start.elapsed().as_millis() as u64,
            }),
        };
    }

    let mut cmd = tokio::process::Command::new(&resolved_exe);
    cmd.args(&descriptor.args).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    match tokio::time::timeout(Duration::from_secs(60), cmd.output()).await {
        Ok(Ok(output)) => Ok(CommandExecutionOutput {
            exit_code: output.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            command: descriptor,
            duration_ms: start.elapsed().as_millis() as u64,
        }),
        Ok(Err(err)) => Ok(CommandExecutionOutput {
            exit_code: err.raw_os_error().unwrap_or(1),
            stdout: String::new(),
            stderr: err.to_string(),
            command: descriptor,
            duration_ms: start.elapsed().as_millis() as u64,
        }),
        Err(_) => Ok(CommandExecutionOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "Komut yürütme zaman aşımına uğradı.".into(),
            command: descriptor,
            duration_ms: start.elapsed().as_millis() as u64,
        }),
    }
}

pub fn validate_bridge_path(target_path: &str) -> Result<&str> {
    let trimmed = target_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(SweeperError::InvalidInput("Geçersiz dosya yolu.".into()));
    }

    if trimmed.split(['\\', '/']).any(|seg| seg == "..")
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SweeperError::SecurityViolation(
            "Yol içinde üst dizin geçişi (..) yasaktır.".into(),
        ));
    }

    if trimmed.starts_with(r"\\.\")
        || trimmed.starts_with("//./")
        || trimmed.starts_with("//")
        || (trimmed.starts_with(r"\\") && !trimmed.starts_with(r"\\?\"))
        || is_unc_or_network_path(Path::new(trimmed))
    {
        return Err(SweeperError::SecurityViolation(
            "UNC veya ağ yollarına köprü üzerinden izin verilmez.".into(),
        ));
    }

    if let Some(after_verbatim) = trimmed.strip_prefix(r"\\?\") {
        let bytes = after_verbatim.as_bytes();
        let valid_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if !valid_drive {
            return Err(SweeperError::SecurityViolation(
                "Geçersiz verbatim sürücü yolu.".into(),
            ));
        }
    } else if !Path::new(trimmed).is_absolute() {
        return Err(SweeperError::InvalidInput(
            "Göreli yollar kabul edilmez; mutlak yol gereklidir.".into(),
        ));
    }

    Ok(trimmed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_rejects_paths_and_disallowed_binaries() {
        assert!(is_allowed_bridge_executable("powershell.exe"));
        assert!(is_allowed_bridge_executable("REG.EXE"));
        assert!(is_allowed_bridge_executable(" taskkill.exe "));

        assert!(!is_allowed_bridge_executable(r"C:\Temp\powershell.exe"));
        assert!(!is_allowed_bridge_executable(r"C:\Windows\System32\powershell.exe"));
        assert!(!is_allowed_bridge_executable("./reg.exe"));
        assert!(!is_allowed_bridge_executable("../taskkill.exe"));
        assert!(!is_allowed_bridge_executable("cmd.exe"));
        assert!(!is_allowed_bridge_executable("vssadmin.exe"));
        assert!(!is_allowed_bridge_executable("powershell.exe\0"));
        assert!(!is_allowed_bridge_executable(""));
    }

    #[test]
    fn bridge_path_validation_blocks_traversal_unc_relative_and_null() {
        assert!(validate_bridge_path("").is_err());
        assert!(validate_bridge_path("   ").is_err());
        assert!(validate_bridge_path("C:\\Temp\\bad\0path").is_err());
        assert!(validate_bridge_path(r"C:\Temp\..\Windows\win.ini").is_err());
        assert!(validate_bridge_path("C:/Temp/../Windows/win.ini").is_err());
        assert!(validate_bridge_path(r"\\server\share\file.txt").is_err());
        assert!(validate_bridge_path(r"\\?\UNC\server\share\file.txt").is_err());
        assert!(validate_bridge_path("//server/share/file.txt").is_err());
        assert!(validate_bridge_path(r"\\.\PhysicalDrive0").is_err());
        assert!(validate_bridge_path(r"relative\file.txt").is_err());
        assert!(validate_bridge_path(r"\root_relative.txt").is_err());
        assert!(validate_bridge_path("C:drive_relative.txt").is_err());

        #[cfg(windows)]
        {
            assert!(validate_bridge_path(r"C:\Users\Test\file.txt").is_ok());
            assert!(validate_bridge_path(r"\\?\C:\Users\Test\file.txt").is_ok());
        }
    }
}
