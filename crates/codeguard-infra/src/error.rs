use std::path::PathBuf;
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
