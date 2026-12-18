//! Self-signed certificate, TLS endpoints and a scripted peer on a raw TLS connection.

use super::{TestResult, header, response};
use sip_core::EndpointBuilder;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector, TlsStream,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
    },
};

/// Self-signed certificate of 127.0.0.1, presented and trusted by both sides of a test
pub(crate) struct Certificate {
    der: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Certificate {
    pub(crate) fn new() -> Self {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();

        Self {
            der: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(signing_key.serialize_der()),
        }
    }

    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.der.clone()], self.key.clone_key().into())
            .unwrap();

        TlsAcceptor::from(Arc::new(config))
    }

    pub(crate) fn connector(&self) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();

        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        TlsConnector::from(Arc::new(config))
    }
}

/// Listen for TLS connections on a free port of 127.0.0.1, returns its address
pub(crate) async fn listen_tls(
    builder: &mut EndpointBuilder,
    certificate: &Certificate,
) -> TestResult<SocketAddr> {
    let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    builder
        .listen_rustls(address, certificate.acceptor())
        .await?;
    Ok(address)
}

/// Scripted UA on a raw TLS connection
pub(crate) struct TlsPeer {
    stream: TlsStream<TcpStream>,
    buffer: Vec<u8>,
}

impl TlsPeer {
    /// Accept the next connection on `listener`
    pub(crate) async fn accept(listener: &TcpListener, certificate: &Certificate) -> Self {
        let (stream, _) = listener.accept().await.unwrap();
        let stream = certificate.acceptor().accept(stream).await.unwrap();

        Self {
            stream: TlsStream::Server(stream),
            buffer: Vec::new(),
        }
    }

    /// Connect to `address`
    pub(crate) async fn connect(address: SocketAddr, certificate: &Certificate) -> Self {
        let stream = TcpStream::connect(address).await.unwrap();
        let server_name = ServerName::IpAddress(address.ip().into());
        let stream = certificate
            .connector()
            .connect(server_name, stream)
            .await
            .unwrap();

        Self {
            stream: TlsStream::Client(stream),
            buffer: Vec::new(),
        }
    }

    /// Local address of the connection
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.stream.get_ref().0.local_addr().unwrap()
    }

    pub(crate) async fn send(&mut self, message: &str) {
        self.stream.write_all(message.as_bytes()).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    /// Receive the next message
    pub(crate) async fn recv_any(&mut self) -> String {
        loop {
            // Keep-alives
            while self.buffer.starts_with(b"\r\n") {
                self.buffer.drain(..2);
            }

            if let Some(head_end) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| position + 4)
            {
                let head = std::str::from_utf8(&self.buffer[..head_end]).unwrap();
                let length: usize = header(head, "Content-Length").parse().unwrap();

                if self.buffer.len() >= head_end + length {
                    let message = self.buffer.drain(..head_end + length).collect();
                    return String::from_utf8(message).unwrap();
                }
            }

            let mut chunk = [0; 8192];
            let length = self.stream.read(&mut chunk).await.unwrap();
            assert_ne!(length, 0, "connection closed");
            self.buffer.extend_from_slice(&chunk[..length]);
        }
    }

    /// Receive the next message within `duration`
    pub(crate) async fn try_recv_any(&mut self, duration: Duration) -> Option<String> {
        timeout(duration, self.recv_any()).await.ok()
    }

    pub(crate) async fn recv(&mut self, method: &str) -> String {
        let request = self.recv_any().await;
        assert!(request.starts_with(&format!("{method} ")), "{request}");
        request
    }

    /// Respond to `request` with the additional `headers`, a `to_tag` adds the tag
    pub(crate) async fn respond_with_headers(
        &mut self,
        request: &str,
        status: &str,
        to_tag: Option<&str>,
        headers: &[(&str, &str)],
    ) {
        let response = response(request, status, to_tag, None, headers);
        self.send(&response).await;
    }
}
