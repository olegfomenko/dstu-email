//! The server's configuration: the TOML file, loaded with the `config` crate and overridable from
//! the environment (`mail-server.example.toml` in the crate root shows every field), and the
//! protocol constants the server applies.
//!
//! ```toml
//! listen = "127.0.0.1:8443"
//! server_id = "mail.example"
//! t_session_secs = 3600
//!
//! [tls]
//! cert_pem = "tls-cert.pem"
//! key_pem = "tls-key.pem"
//!
//! [ca]
//! root_der = "ca_root.der"
//!
//! [store]
//! url = "postgres://..."
//! ```
//!
//! Every field can be overridden by an environment variable `MAIL__<SECTION>__<FIELD>`, for
//! example `MAIL__STORE__URL`, so a database password need not sit in the file.

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on, `host:port`.
    pub listen: String,
    /// `serverId` of the challenge: the server's DNS name (5.5).
    pub server_id: String,
    /// `T_session`, the session token lifetime in seconds.
    #[serde(default = "default_t_session")]
    pub t_session_secs: u64,
    pub tls: Tls,
    pub ca: Ca,
    pub store: StoreConfig,
}

fn default_t_session() -> u64 {
    3600
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// PEM file with the server's ECDSA P-384 certificate chain.
    pub cert_pem: PathBuf,
    /// PEM file with its private key.
    pub key_pem: PathBuf,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ca {
    /// DER file with `CA_root`.
    pub root_der: PathBuf,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    /// Postgres URL.
    pub url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config: {0}")]
    Load(#[from] ::config::ConfigError),
}

impl Config {
    /// Reads `path`, then applies `MAIL__*` environment overrides.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let config: Config = ::config::Config::builder()
            .add_source(::config::File::from(path).format(::config::FileFormat::Toml))
            .add_source(
                ::config::Environment::with_prefix("MAIL")
                    .separator("__")
                    .try_parsing(true),
            )
            .build()?
            .try_deserialize()?;
        Ok(config)
    }

    /// Parses TOML text, without environment overrides.
    pub fn from_toml(text: &str) -> Result<Config, ConfigError> {
        let config: Config = ::config::Config::builder()
            .add_source(::config::File::from_str(text, ::config::FileFormat::Toml))
            .build()?
            .try_deserialize()?;
        Ok(config)
    }
}
