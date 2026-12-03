//! TLS 1.3 serving (transport rules 1 and 2): rustls with the server's ECDSA P-384 certificate,
//! ALPN `h2` and `http/1.1`, no early data, and the RFC 9266 exporter value of each connection
//! attached to its requests as [`ChannelBinding`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Extension;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::http::{ChannelBinding, PeerIp};
use protocol::auth::TLS_EXPORTER_LABEL;

/// Builds the rustls configuration from PEM-encoded certificate chain and private key.
pub fn config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut &*cert_pem).collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut &*key_pem)?.ok_or("no private key in PEM")?;
    let mut cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// At most this many connections are served at once; further ones wait in the listen backlog.
const MAX_CONNECTIONS: usize = 1024;
/// The TLS handshake must finish, and each request's headers arrive, within this time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/2 streams per connection, which bounds the bodies one connection holds in memory.
const MAX_STREAMS: u32 = 16;

/// Accepts connections forever: TLS handshake, exporter value, then HTTP over the connection with
/// the router and the connection's [`ChannelBinding`]. A failed `accept` (out of descriptors, an
/// aborted connection) is skipped, never fatal; slow handshakes and slow headers are cut off.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return Ok(());
        };
        let (tcp, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                crate::log!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let (acceptor, router) = (acceptor.clone(), router.clone());
        tokio::spawn(async move {
            serve_connection(acceptor, router, tcp, peer).await;
            drop(slot);
        });
    }
}

/// One connection: TLS handshake, exporter value, then HTTP with the router and the connection's
/// [`ChannelBinding`] until the client goes away.
async fn serve_connection(acceptor: TlsAcceptor, router: Router, tcp: TcpStream, peer: SocketAddr) {
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return crate::log!("{} TLS handshake failed: {e}", peer.ip()),
        Err(_) => return crate::log!("{} TLS handshake timed out", peer.ip()),
    };
    let mut cb = [0u8; 32];
    if stream
        .get_ref()
        .1
        .export_keying_material(&mut cb, TLS_EXPORTER_LABEL.as_bytes(), None)
        .is_err()
    {
        return;
    }

    let service = router
        .layer(Extension(ChannelBinding(cb)))
        .layer(Extension(PeerIp(peer.ip())));
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_STREAMS)
        .keep_alive_interval(HANDSHAKE_TIMEOUT)
        .keep_alive_timeout(HANDSHAKE_TIMEOUT);
    let _ = builder
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(service))
        .await;
}
