//! TLS 1.3 serving (transport rules 1 and 2): rustls with the server's ECDSA P-384 certificate,
//! ALPN `h2` and `http/1.1`, no early data, and the RFC 9266 exporter value of each connection
//! attached to its requests as [`ChannelBinding`].

use std::sync::Arc;

use axum::extract::Extension;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::http::ChannelBinding;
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

/// Accepts connections forever: TLS handshake, exporter value, then HTTP over the connection with
/// the router and the connection's [`ChannelBinding`].
pub async fn serve(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(tcp).await else {
                return;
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
            let service = router.layer(Extension(ChannelBinding(cb)));
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(service))
                .await;
        });
    }
}
