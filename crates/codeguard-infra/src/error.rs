use std::path::{Path, PathBuf};
use thiserror::Error;

/// Typed infrastructure errors returned by `codeguard-infra`.
#[derive(Debug, Error)]
pub enum InfraError {
    #[error("File not found: {0}")]
    FileNotFound(String),

    #[error("Access denied: path `{0}` is outside repository root.")]
    PathOutsideRoot(String),

    #[error("Failed to read {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to write {path}: {source}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse {path}: {source}")]
    YamlParse {
        path: PathBuf,
        #[source]
        source: yaml_serde::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("YAML error: {0}")]
    Yaml(#[from] yaml_serde::Error),
}

pub type Result<T> = std::result::Result<T, InfraError>;

pub(crate) fn write_file_with_context(path: &Path, content: impl AsRef<[u8]>) -> Result<()> {
    std::fs::write(path, content).map_err(|source| InfraError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

pub(crate) fn create_dir_with_context(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|source| InfraError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}
