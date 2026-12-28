//! Loopback TLS 1.3 & `X25519MLKEM768` hybrid PQ qualification tests (`WP-20`–`WP-26`).

#![cfg(feature = "tls-rustls")]
#![forbid(unsafe_code)]

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::Request;
use kaiwen_transport::error::TransportError;
use kaiwen_transport::tls::{
    build_loopback_tls13_client_config, LoopbackTlsAcceptor, TlsKeyExchangePolicy,
};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
#[cfg(feature = "tls-rustls-pq")]
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;

fn generate_loopback_cert(sans: Vec<String>) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(sans).expect("rcgen cert generation must succeed");
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    (cert_der, key_der)
}

#[tokio::test]
async fn tls13_classical_loopback_handshake_and_wss_upgrade_succeed() {
    let (cert_der, key_der) = generate_loopback_cert(vec!["localhost".to_owned()]);
    let acceptor = LoopbackTlsAcceptor::new(
        vec![cert_der.clone()],
        key_der,
        TlsKeyExchangePolicy::ClassicalTls13Only,
        Duration::from_secs(2),
    )
    .expect("server TLS 1.3 acceptor must initialize");

    let client_cfg = build_loopback_tls13_client_config(
        vec![cert_der],
        TlsKeyExchangePolicy::ClassicalTls13Only,
    )
    .expect("client TLS 1.3 config must initialize");
    let connector = TlsConnector::from(client_cfg);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let addr = listener.local_addr().expect("local addr");

    // Verify real WebSocket-over-TLS 1.3 (WSS) echo roundtrip
    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let (tls, summary) = acceptor.accept(tcp).await.expect("TLS 1.3 accept");
        let mut ws = tokio_tungstenite::accept_async(tls)
            .await
            .expect("WSS server accept");
        let msg = ws.next().await.expect("frame").expect("valid ws frame");
        assert_eq!(msg, Message::Text("hello-wss-tls13".into()));
        ws.send(Message::Text("ack-wss-tls13".into()))
            .await
            .expect("send ack");
        let _ = ws.close(None).await;
        summary
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let server_name = ServerName::try_from("localhost").expect("valid server name");
    let client_tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 client connect");
    let req = Request::builder()
        .uri(format!("wss://localhost:{}/ws/synthetic/v1", addr.port()))
        .header("Host", format!("localhost:{}", addr.port()))
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .expect("ws req");
    let (mut client_ws, _) = tokio_tungstenite::client_async(req, client_tls)
        .await
        .expect("WSS client handshake");
    client_ws
        .send(Message::Text("hello-wss-tls13".into()))
        .await
        .expect("send");
    let reply = client_ws.next().await.expect("reply").expect("valid reply");
    assert_eq!(reply, Message::Text("ack-wss-tls13".into()));
    let _ = client_ws.close(None).await;

    let summary = srv.await.expect("server task join");
    assert_eq!(summary.protocol_version, "TLSv1_3");
    assert_ne!(summary.cipher_suite, "");
    assert!(!summary.pq_hybrid_negotiated);
}

#[tokio::test]
async fn tls13_client_rejects_untrusted_certificate_and_san_mismatch() {
    let (srv_cert, srv_key) = generate_loopback_cert(vec!["localhost".to_owned()]);
    let (other_ca_cert, _) = generate_loopback_cert(vec!["other-ca".to_owned()]);

    let acceptor = LoopbackTlsAcceptor::new(
        vec![srv_cert.clone()],
        srv_key,
        TlsKeyExchangePolicy::ClassicalTls13Only,
        Duration::from_secs(2),
    )
    .expect("acceptor");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let acc1 = acceptor.clone();
    let srv1 = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let _ = acc1.accept(tcp).await;
        listener
    });
    let untrusted_client = build_loopback_tls13_client_config(
        vec![other_ca_cert],
        TlsKeyExchangePolicy::ClassicalTls13Only,
    )
    .expect("client cfg");
    let tcp1 = TcpStream::connect(addr).await.expect("tcp1");
    let res1 = TlsConnector::from(untrusted_client)
        .connect(ServerName::try_from("localhost").expect("name"), tcp1)
        .await;
    assert!(res1.is_err(), "untrusted server cert must be rejected");
    let listener = srv1.await.expect("srv1");

    let acc2 = acceptor.clone();
    let srv2 = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let _ = acc2.accept(tcp).await;
    });
    let trusted_client = build_loopback_tls13_client_config(
        vec![srv_cert],
        TlsKeyExchangePolicy::ClassicalTls13Only,
    )
    .expect("client cfg");
    let tcp2 = TcpStream::connect(addr).await.expect("tcp2");
    let res2 = TlsConnector::from(trusted_client)
        .connect(ServerName::try_from("example.com").expect("name"), tcp2)
        .await;
    assert!(res2.is_err(), "hostname SAN mismatch must be rejected");
    let _ = srv2.await;
}

#[tokio::test]
async fn tls13_stalled_handshake_times_out_saturation_bounds_and_plaintext_rejected() {
    let (cert_der, key_der) = generate_loopback_cert(vec!["localhost".to_owned()]);
    let acceptor = LoopbackTlsAcceptor::with_limits(
        vec![cert_der],
        key_der,
        TlsKeyExchangePolicy::ClassicalTls13Only,
        Duration::from_millis(80),
        1,
    )
    .expect("acceptor");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    // 1. Concurrent pending-handshake saturation (limit = 1): second fails closed immediately
    let _stall1 = TcpStream::connect(addr).await.expect("connect1");
    let (srv_tcp1, _) = listener.accept().await.expect("accept1");
    let acc_clone = acceptor.clone();
    let t1 = tokio::spawn(async move { acc_clone.accept(srv_tcp1).await });
    tokio::time::sleep(Duration::from_millis(15)).await;

    let _stall2 = TcpStream::connect(addr).await.expect("connect2");
    let (srv_tcp2, _) = listener.accept().await.expect("accept2");
    let sat_res = acceptor.accept(srv_tcp2).await;
    assert!(matches!(
        sat_res,
        Err(TransportError::ServeFailed {
            reason: "TLS pending handshake capacity saturated"
        })
    ));
    let timeout_res = t1.await.expect("t1 join");
    assert!(matches!(
        timeout_res,
        Err(TransportError::ServeFailed {
            reason: "TLS 1.3 handshake timed out"
        })
    ));
    assert_eq!(acceptor.available_handshake_permits(), 1);

    // 2. Plaintext HTTP client -> rejected cleanly
    let mut plain_client = TcpStream::connect(addr).await.expect("connect3");
    plain_client
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write");
    let (srv_tcp3, _) = listener.accept().await.expect("accept3");
    let plain_res = acceptor.accept(srv_tcp3).await;
    assert!(matches!(
        plain_res,
        Err(TransportError::ServeFailed {
            reason: "TLS 1.3 handshake failed"
        })
    ));
}

#[cfg(not(feature = "tls-rustls-pq"))]
#[tokio::test]
async fn tls13_pq_required_fails_closed_without_pq_feature() {
    let (cert_der, key_der) = generate_loopback_cert(vec!["localhost".to_owned()]);
    assert!(matches!(
        LoopbackTlsAcceptor::new(
            vec![cert_der.clone()],
            key_der,
            TlsKeyExchangePolicy::PqHybridRequired,
            Duration::from_secs(2),
        ),
        Err(TransportError::InvalidSecurityConfig { .. })
    ));
    assert!(matches!(
        build_loopback_tls13_client_config(vec![cert_der], TlsKeyExchangePolicy::PqHybridRequired),
        Err(TransportError::InvalidSecurityConfig { .. })
    ));
}

#[cfg(feature = "tls-rustls-pq")]
#[tokio::test]
async fn tls13_pq_hybrid_x25519mlkem768_negotiates_and_rejects_classical_downgrade() {
    let (cert_der, key_der) = generate_loopback_cert(vec!["localhost".to_owned()]);
    let pq_acceptor = LoopbackTlsAcceptor::new(
        vec![cert_der.clone()],
        key_der,
        TlsKeyExchangePolicy::PqHybridRequired,
        Duration::from_secs(2),
    )
    .expect("PQ server acceptor");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    // 1. Hybrid PQ client -> MUST negotiate actual X25519MLKEM768
    let acc1 = pq_acceptor.clone();
    let srv1 = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let (mut tls, summary) = acc1.accept(tcp).await.expect("PQ TLS 1.3 accept");
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"PQOK");
        tls.write_all(b"ACK!").await.expect("write");
        let _ = tls.shutdown().await;
        (listener, summary)
    });

    let pq_client_cfg = build_loopback_tls13_client_config(
        vec![cert_der.clone()],
        TlsKeyExchangePolicy::PqHybridRequired,
    )
    .expect("PQ client cfg");
    let tcp1 = TcpStream::connect(addr).await.expect("connect");
    let mut client_tls = TlsConnector::from(pq_client_cfg)
        .connect(ServerName::try_from("localhost").expect("name"), tcp1)
        .await
        .expect("PQ TLS 1.3 client connect");
    let (_, client_conn) = client_tls.get_ref();
    assert_eq!(
        client_conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name())),
        Some("X25519MLKEM768".to_owned()),
        "client must observe actual negotiated X25519MLKEM768 group"
    );
    client_tls.write_all(b"PQOK").await.expect("write");
    let mut resp = [0_u8; 4];
    client_tls.read_exact(&mut resp).await.expect("read");
    assert_eq!(&resp, b"ACK!");
    let _ = client_tls.shutdown().await;

    let (listener, summary) = srv1.await.expect("srv1 join");
    assert_eq!(summary.protocol_version, "TLSv1_3");
    assert_eq!(
        summary.key_exchange_group.as_deref(),
        Some("X25519MLKEM768")
    );
    assert!(summary.pq_hybrid_negotiated);

    // 2. Classical-only client connecting to PqHybridRequired server -> STRICTLY REJECTED (zero downgrade)
    let acc2 = pq_acceptor.clone();
    let srv2 = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept2");
        acc2.accept(tcp).await
    });

    let classical_client_cfg = build_loopback_tls13_client_config(
        vec![cert_der],
        TlsKeyExchangePolicy::ClassicalTls13Only,
    )
    .expect("classical client cfg");
    let tcp2 = TcpStream::connect(addr).await.expect("connect2");
    let client_err = TlsConnector::from(classical_client_cfg)
        .connect(ServerName::try_from("localhost").expect("name"), tcp2)
        .await;
    assert!(
        client_err.is_err(),
        "classical-only client must be rejected by PqHybridRequired server"
    );
    let srv_err = srv2.await.expect("srv2 join");
    assert!(
        srv_err.is_err(),
        "server must fail closed on classical-only peer under PqHybridRequired"
    );
}
