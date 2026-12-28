use thiserror::Error;

/// Domain error type shared across the SweeperWin core engine.
#[derive(Debug, Error)]
pub enum SweeperError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Security violation: {0}")]
    SecurityViolation(String),

    #[error("Protected browser login or session data cannot be modified: {0}")]
    ProtectedBrowserData(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Update failed: {0}")]
    UpdateFailed(String),

    #[error("Command failed: {0}")]
    CommandFailed(String),
}

pub type Result<T> = std::result::Result<T, SweeperError>;
