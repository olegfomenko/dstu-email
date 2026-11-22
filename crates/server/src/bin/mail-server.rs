//! `mail-server [config.toml]`, default `mail-server.toml`; see `mail-server.example.toml`.
//!
//! `K_session` is drawn at start; the Postgres migrations run at start; expired rows are swept
//! every minute.

use std::path::Path;

use der::Decode;
use protocol::pki::cert::Certificate;
use server::config::Config;
use server::{router, AppState, Store, SystemClock};
use uapkic::dstu4145::Curve257;
use zeroize::Zeroizing;

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::main]
async fn main() -> Fallible<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 2 {
        eprintln!("usage: mail-server [config.toml]");
        std::process::exit(2);
    }
    let path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("mail-server.toml");
    let config = Config::load(Path::new(path))?;
    let ca_root = Certificate::from_der(&read(&config.ca.root_der)?)?;
    ca_root
        .validate_ca(&mut Curve257::new()?, protocol::time::now())
        .map_err(|e| format!("{}: {e}", config.ca.root_der.display()))?;
    let tls = server::tls::config(&read(&config.tls.cert_pem)?, &read(&config.tls.key_pem)?)?;
    let listener = tokio::net::TcpListener::bind(&config.listen).await?;
    let store = Store::connect(&config.store.url).await?;
    let mut k_session = Zeroizing::new([0u8; 32]);
    uapkic::drbg::fill(k_session.as_mut_slice())?;
    let state = AppState::new(
        config.server_id,
        k_session,
        ca_root,
        config.t_session_secs,
        store,
        Box::new(SystemClock),
    );
    tokio::spawn(server::app::sweeper(state.clone()));
    server::tls::serve(listener, tls, router(state)).await?;
    Ok(())
}

/// Reads a configured file, naming it in the error.
fn read(path: &Path) -> Fallible<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()).into())
}
