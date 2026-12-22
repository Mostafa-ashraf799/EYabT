// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! QUIC transport for EYabT.
//!
//! A [`QuicLink`] carries whole frames over one bidirectional QUIC stream
//! (u32 big-endian length prefix, like the TCP adapter) and implements the
//! synchronous, poll-based [`Transport`] trait: the async runtime lives on
//! background threads owned by the [`QuicEndpoint`].
//!
//! # Security model
//!
//! **A bare `QuicLink` is not authenticated.** QUIC needs a TLS certificate, but
//! EYabT identities are Ed25519 node keys proven by `eyabt-secure` (Noise +
//! signed identity) *on top of* the link. So the client accepts any server
//! certificate and the server uses a throw-away self-signed one: the QUIC layer
//! still encrypts and protects the wire, but only the layer above says *who* is
//! on the other end. Never use a `QuicLink` without wrapping it in a `SecureLink`.
//!
//! # Hardening
//! * Servers demand a retry token from unvalidated addresses, so spoofed
//!   source addresses cannot make us hold handshake state or amplify traffic.
//! * Concurrent unfinished handshakes are capped, and each has a deadline.
//! * Frame sizes are bounded (`MAX_FRAME_LEN`); bad lengths close the link.
//! * Idle links time out and are kept alive by pings.
//!
//! # NAT traversal
//! One endpoint (one UDP socket) both accepts and connects, so two peers can
//! punch through cone NATs: each side sends packets to the other's public
//! address from the same port ([`QuicEndpoint::start_punching`] and a fixed
//! local port). Discovering the public address is out of scope here: it must
//! be learned elsewhere (a rendezvous server, a STUN-like service, or by hand).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use bytes::Bytes;
use eyabt_transport::{LinkCaps, Transport, TransportError};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::sync::Semaphore;

/// Largest frame the link accepts (same as the TCP adapter).
pub const MAX_FRAME_LEN: usize = 2 * 1024 * 1024;
const ALPN: &[u8] = b"eyabt/1";
const SERVER_NAME: &str = "eyabt";
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const ACCEPT_QUEUE: usize = 16;
const INBOX: usize = 256;
const OUTBOX: usize = 256;
/// Reject QUIC datagram-based abuse: we only use one stream, no datagrams.
const MAX_STREAMS: u32 = 1;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn other<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

// ---- TLS plumbing (see the security model above) ---------------------------

#[derive(Debug)]
struct AcceptAnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Identity is proven by eyabt-secure above this layer.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn transport_config() -> Result<Arc<TransportConfig>, io::Error> {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().map_err(other)?));
    t.keep_alive_interval(Some(KEEP_ALIVE));
    t.max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.datagram_receive_buffer_size(None);
    Ok(Arc::new(t))
}

// The ring provider is deprecated only for lacking post-quantum TLS groups; the
// QUIC layer here is not what protects EYabT secrets (Noise + e2e sessions are).
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config() -> io::Result<ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()]).map_err(other)?;
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .map_err(other)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicServerConfig::try_from(tls).map_err(other)?;
    let mut config = ServerConfig::with_crypto(Arc::new(quic));
    config.transport_config(transport_config()?);
    Ok(config)
}

fn client_config() -> io::Result<ClientConfig> {
    let p = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer(p)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicClientConfig::try_from(tls).map_err(other)?;
    let mut config = ClientConfig::new(Arc::new(quic));
    config.transport_config(transport_config()?);
    Ok(config)
}

// ---- the link ----------------------------------------------------------------

/// One QUIC connection carrying framed messages.
pub struct QuicLink {
    out_tx: mpsc::Sender<Bytes>,
    in_rx: Mutex<mpsc::Receiver<Bytes>>,
    open: Arc<AtomicBool>,
    connection: quinn::Connection,
    peer: SocketAddr,
    /// Keeps the runtime (and so the I/O tasks) alive as long as the link is.
    _runtime: Arc<Runtime>,
}

impl QuicLink {
    fn start(
        runtime: Arc<Runtime>,
        connection: quinn::Connection,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(OUTBOX);
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(INBOX);
        let open = Arc::new(AtomicBool::new(true));
        let peer = connection.remote_address();

        // Writer: length-prefixed frames, each write bounded in time.
        let (o, c) = (open.clone(), connection.clone());
        runtime.spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                let mut buf = Vec::with_capacity(4 + frame.len());
                buf.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                buf.extend_from_slice(&frame);
                let ok = matches!(
                    tokio::time::timeout(WRITE_TIMEOUT, send.write_all(&buf)).await,
                    Ok(Ok(()))
                );
                if !ok {
                    break;
                }
            }
            o.store(false, Ordering::SeqCst);
            c.close(VarInt::from_u32(0), b"done");
        });

        // Reader: bounded, validated lengths; the bounded inbox gives backpressure
        // (and QUIC flow control then slows the sender).
        let (o, c) = (open.clone(), connection.clone());
        runtime.spawn(async move {
            loop {
                let mut len_bytes = [0u8; 4];
                if recv.read_exact(&mut len_bytes).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_bytes) as usize;
                if len == 0 || len > MAX_FRAME_LEN {
                    break;
                }
                let mut data = vec![0u8; len];
                if recv.read_exact(&mut data).await.is_err() {
                    break;
                }
                if in_tx.send(Bytes::from(data)).await.is_err() {
                    break;
                }
            }
            o.store(false, Ordering::SeqCst);
            c.close(VarInt::from_u32(1), b"closed");
        });

        Self {
            out_tx,
            in_rx: Mutex::new(in_rx),
            open,
            connection,
            peer,
            _runtime: runtime,
        }
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl Drop for QuicLink {
    fn drop(&mut self) {
        self.open.store(false, Ordering::SeqCst);
        self.connection.close(VarInt::from_u32(0), b"bye");
    }
}

impl Transport for QuicLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: MAX_FRAME_LEN,
            reliable: true,
        }
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(TransportError::TooLarge {
                len: frame.len(),
                mtu: MAX_FRAME_LEN,
            });
        }
        if !self.is_open() {
            return Err(TransportError::Closed);
        }
        self.out_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => TransportError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => TransportError::Closed,
        })
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        match lock(&self.in_rx).try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(mpsc::error::TryRecvError::Empty) => {
                if self.open.load(Ordering::SeqCst) {
                    Ok(None)
                } else {
                    Err(TransportError::Closed)
                }
            }
            // Frames that arrived before the close are delivered first.
            Err(mpsc::error::TryRecvError::Disconnected) => Err(TransportError::Closed),
        }
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst) && self.connection.close_reason().is_none()
    }
}

// ---- the endpoint -----------------------------------------------------------

/// One UDP socket that can both accept and make QUIC connections.
pub struct QuicEndpoint {
    runtime: Arc<Runtime>,
    endpoint: Endpoint,
    accepted: Mutex<Receiver<(QuicLink, SocketAddr)>>,
    accepting: Arc<AtomicBool>,
}

/// Stops punching when dropped.
pub struct PunchHandle {
    stop: Arc<AtomicBool>,
}

impl Drop for PunchHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl QuicEndpoint {
    /// Bind a UDP socket and start accepting. `accepting = false` makes it
    /// refuse every incoming connection (a pure client).
    pub fn bind(addr: SocketAddr, accepting: bool) -> io::Result<Self> {
        Self::from_socket(std::net::UdpSocket::bind(addr)?, accepting)
    }

    /// Take over an existing UDP socket. NAT traversal needs this: the address
    /// learned at a rendezvous server only holds for that same socket.
    pub fn from_socket(socket: std::net::UdpSocket, accepting: bool) -> io::Result<Self> {
        socket.set_read_timeout(None)?;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("eyabt-quic")
                .enable_all()
                .build()?,
        );
        let endpoint = {
            let _guard = runtime.enter();
            Endpoint::new(
                EndpointConfig::default(),
                Some(server_config()?),
                socket,
                Arc::new(quinn::TokioRuntime),
            )?
        };
        let (tx, rx) = sync_channel(ACCEPT_QUEUE);
        let accepting = Arc::new(AtomicBool::new(accepting));
        runtime.spawn(accept_loop(
            runtime.clone(),
            endpoint.clone(),
            tx,
            accepting.clone(),
        ));
        Ok(Self {
            runtime,
            endpoint,
            accepted: Mutex::new(rx),
            accepting,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Start or stop accepting incoming connections.
    pub fn set_accepting(&self, on: bool) {
        self.accepting.store(on, Ordering::SeqCst);
    }

    /// A finished incoming link, if one is waiting.
    pub fn try_accept(&self) -> Option<(QuicLink, SocketAddr)> {
        lock(&self.accepted).try_recv().ok()
    }

    /// Connect (blocking, bounded by `timeout`).
    pub fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<QuicLink> {
        let endpoint = self.endpoint.clone();
        let runtime = self.runtime.clone();
        self.runtime.block_on(async move {
            let attempt = async {
                let connecting = endpoint
                    .connect_with(client_config()?, addr, SERVER_NAME)
                    .map_err(other)?;
                let connection = connecting.await.map_err(other)?;
                let (send, recv) = connection.open_bi().await.map_err(other)?;
                Ok::<_, io::Error>(QuicLink::start(runtime, connection, send, recv))
            };
            tokio::time::timeout(timeout, attempt)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC connect timed out"))?
        })
    }

    /// Keep sending connection attempts to `peer` from this socket, which opens
    /// a hole in our NAT for packets coming back from `peer`. The attempts are
    /// expected to be refused or time out; they only exist for the packets.
    pub fn start_punching(&self, peer: SocketAddr, every: Duration) -> PunchHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let (s, endpoint) = (stop.clone(), self.endpoint.clone());
        self.runtime.spawn(async move {
            while !s.load(Ordering::SeqCst) {
                if let Ok(config) = client_config() {
                    if let Ok(connecting) = endpoint.connect_with(config, peer, SERVER_NAME) {
                        // A short deadline: the point is the outgoing UDP packet.
                        let _ = tokio::time::timeout(every, connecting).await;
                    }
                }
                tokio::time::sleep(every).await;
            }
        });
        PunchHandle { stop }
    }
}

impl Drop for QuicEndpoint {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
    }
}

async fn accept_loop(
    runtime: Arc<Runtime>,
    endpoint: Endpoint,
    out: SyncSender<(QuicLink, SocketAddr)>,
    accepting: Arc<AtomicBool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    while let Some(incoming) = endpoint.accept().await {
        if !accepting.load(Ordering::SeqCst) {
            incoming.refuse();
            continue;
        }
        // Make unvalidated (possibly spoofed) addresses prove they receive our packets.
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let (out, runtime) = (out.clone(), runtime.clone());
        let from = incoming.remote_address();
        tokio::spawn(async move {
            let _permit = permit;
            let finish = async {
                let connection = incoming.await.ok()?;
                // The client's first frame announces the stream.
                let (send, recv) = connection.accept_bi().await.ok()?;
                Some(QuicLink::start(runtime, connection, send, recv))
            };
            if let Ok(Some(link)) = tokio::time::timeout(HANDSHAKE_DEADLINE, finish).await {
                // Queue full = we are saturated: drop the link (closes it).
                let _ = out.try_send((link, from));
            }
        });
    }
}

#[cfg(test)]
mod tests;
