use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("lock error: {0}")]
    Lock(String),
    #[error("authentication failure: {0}")]
    Auth(String),
    #[error("defender API error: {0}")]
    Defender(String),
    #[error("defectdojo API forbidden: {0}")]
    Forbidden(String),
    #[error("DefectDojo Product name already exists")]
    ProductNameConflict,
    #[error("defectdojo API error: {0}")]
    DefectDojo(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("transient failure: {0}")]
    Transient(String),
    #[error("run aborted: {0}")]
    Abort(String),
    #[error("corrupt state data: {0}")]
    Data(String),
    #[error("HTTP transport error: {0}")]
    Http(#[source] reqwest::Error),
    #[error("state database error: {0}")]
    State(#[from] rusqlite::Error),
    #[error("state file error: {0}")]
    StateFile(String),
}

impl From<reqwest::Error> for SyncError {
    fn from(error: reqwest::Error) -> Self {
        Self::Http(error.without_url())
    }
}

pub type Result<T> = std::result::Result<T, SyncError>;

/// Log/metric-safe error classification. Never includes payloads or secrets.
pub fn safe_code(e: &SyncError) -> &'static str {
    match e {
        SyncError::Config(_) => "config",
        SyncError::Lock(_) => "lock",
        SyncError::Auth(_) => "auth",
        SyncError::Defender(_) => "defender_api",
        SyncError::Forbidden(_) => "defectdojo_forbidden",
        SyncError::ProductNameConflict => "product_name_conflict",
        SyncError::DefectDojo(_) => "defectdojo_api",
        SyncError::Protocol(_) => "protocol",
        SyncError::NotFound(_) => "not_found",
        SyncError::Transient(_) => "transient",
        SyncError::Abort(_) => "abort",
        SyncError::Data(_) => "corrupt_state",
        SyncError::Http(_) => "http_transport",
        SyncError::State(_) | SyncError::StateFile(_) => "state_db",
    }
}
