//! The transport of `docs/server-api.md`: TLS 1.3 only, the server's end-entity certificate pinned
//! by its DER and nothing else trusted, no early data, HTTP/1.1 over one connection at a time, DER
//! bodies in and out, and the RFC 9266 exporter value of the live connection for the channel binding
//! of 5.5. The connection is kept between calls and reopened when it drops; the exporter value is
//! read before the request that must be bound to it, on the connection that carries it.

use std::sync::Arc;

use api::endpoint::Endpoint;
use api::ApiError;
use bytes::Bytes;
use der::{Decode, Encode};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::{Error, Result};
use protocol::auth::TLS_EXPORTER_LABEL;

/// Where the server is and what it must present: the DER of its TLS certificate, pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub pinned_cert: Vec<u8>,
}

/// Accepts exactly the pinned certificate, whatever its names, dates or issuer (transport rule 1).
#[derive(Debug)]
struct Pinned {
    cert: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.cert.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// One open connection: the HTTP/1.1 sender and the exporter value of its TLS session.
struct Conn {
    sender: SendRequest<Full<Bytes>>,
    channel_binding: [u8; 32],
}

/// The client's side of the transport. Blocking; one connection at a time.
pub struct Http {
    runtime: Runtime,
    tls: Arc<ClientConfig>,
    server: Server,
    conn: Option<Conn>,
}

fn transport<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::Transport(format!("{what}: {e}"))
}

impl Http {
    pub fn new(server: Server) -> Result<Http> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let pinned = Pinned {
            cert: CertificateDer::from(server.pinned_cert.clone()),
            provider: provider.clone(),
        };
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(transport("tls versions"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pinned))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.enable_early_data = false;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Http {
            runtime,
            tls: Arc::new(tls),
            server,
            conn: None,
        })
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    async fn connect(tls: Arc<ClientConfig>, server: &Server) -> Result<Conn> {
        let tcp = TcpStream::connect((server.host.as_str(), server.port))
            .await
            .map_err(transport("connect"))?;
        let name = ServerName::try_from(server.host.clone()).map_err(transport("server name"))?;
        let stream: TlsStream<TcpStream> = TlsConnector::from(tls)
            .connect(name, tcp)
            .await
            .map_err(transport("tls"))?;
        let mut channel_binding = [0u8; 32];
        stream
            .get_ref()
            .1
            .export_keying_material(&mut channel_binding, TLS_EXPORTER_LABEL.as_bytes(), None)
            .map_err(transport("exporter"))?;
        let (sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(transport("http"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Conn {
            sender,
            channel_binding,
        })
    }

    /// The connection to use, opened if there is none.
    fn conn(&mut self) -> Result<&mut Conn> {
        if self.conn.is_none() {
            let tls = self.tls.clone();
            let conn = self.runtime.block_on(Self::connect(tls, &self.server))?;
            self.conn = Some(conn);
        }
        Ok(self.conn.as_mut().expect("just opened"))
    }

    /// The exporter value of the connection the next request goes on (5.5 `channelBinding`).
    pub fn channel_binding(&mut self) -> Result<[u8; 32]> {
        Ok(self.conn()?.channel_binding)
    }

    /// One exchange: `method path` with `body` of `content_type`, the bearer header when given, and
    /// the response body when the status is 200, limited to `max` bytes. A connection that has gone
    /// away is reopened once, and the request is sent again. The runtime itself drives the exchange,
    /// so that the connection task spawned in [`Http::connect`] runs alongside it.
    fn exchange(
        &mut self,
        method: Method,
        path: &str,
        content_type: &'static str,
        body: Vec<u8>,
        bearer: Option<&str>,
        max: usize,
    ) -> Result<Vec<u8>> {
        let host = self.server.host.clone();
        let build = |body: &[u8]| -> Result<Request<Full<Bytes>>> {
            let mut req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(HOST, host.as_str())
                .header(CONTENT_TYPE, content_type);
            if let Some(b) = bearer {
                req = req.header(AUTHORIZATION, b);
            }
            req.body(Full::new(Bytes::copy_from_slice(body)))
                .map_err(transport("request"))
        };
        for attempt in 0..2 {
            let fresh = self.conn.is_none();
            let mut conn = match self.conn.take() {
                Some(c) => c,
                None => self
                    .runtime
                    .block_on(Self::connect(self.tls.clone(), &self.server))?,
            };
            let req = build(&body)?;
            let response = match self.runtime.block_on(conn.sender.send_request(req)) {
                Ok(r) => {
                    self.conn = Some(conn);
                    r
                }
                Err(e) => {
                    if attempt == 0 && !fresh {
                        continue;
                    }
                    return Err(Error::Transport(format!("send: {e}")));
                }
            };
            let status = response.status();
            let collected = self
                .runtime
                .block_on(Limited::new(response.into_body(), max).collect())
                .map_err(|e| Error::Transport(format!("response body: {e}")))?;
            let bytes = collected.to_bytes().to_vec();
            if status == StatusCode::OK {
                return Ok(bytes);
            }
            let error = ApiError::from_der(&bytes)
                .map_err(|_| Error::Transport(format!("status {status} without ApiError")))?;
            return Err(Error::Server {
                status: status.as_u16(),
                error,
            });
        }
        unreachable!("the loop returns on its second pass")
    }

    /// A DER request and a DER response.
    pub fn call<Req: Encode, Resp: for<'a> Decode<'a, Error = der::Error>>(
        &mut self,
        endpoint: Endpoint,
        request: &Req,
        bearer: Option<&str>,
        max_response: usize,
    ) -> Result<Resp> {
        let body = request.to_der()?;
        let bytes = self.exchange(
            Method::POST,
            endpoint.path(),
            api::DER_MEDIA_TYPE,
            body,
            bearer,
            max_response,
        )?;
        Ok(Resp::from_der(&bytes)?)
    }

    /// A DER request and a blob response (*Fetch blob*).
    pub fn fetch_blob<Req: Encode>(&mut self, request: &Req, bearer: &str) -> Result<Vec<u8>> {
        let body = request.to_der()?;
        self.exchange(
            Method::POST,
            Endpoint::FetchBlob.path(),
            api::DER_MEDIA_TYPE,
            body,
            Some(bearer),
            api::limits::MAX_BLOB,
        )
    }

    /// A blob request and a DER response (*Upload blob*).
    pub fn upload_blob<Resp: for<'a> Decode<'a, Error = der::Error>>(
        &mut self,
        path: &str,
        blob: Vec<u8>,
        bearer: &str,
    ) -> Result<Resp> {
        let bytes = self.exchange(
            Method::PUT,
            path,
            api::BLOB_MEDIA_TYPE,
            blob,
            Some(bearer),
            api::limits::MAX_DER_BODY,
        )?;
        Ok(Resp::from_der(&bytes)?)
    }
}
