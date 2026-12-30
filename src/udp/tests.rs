use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[test]
fn test_socks5_udp_header_roundtrip() {
    let dst_ip = [8, 8, 8, 8];
    let dst_port = 5353u16;
    let payload = b"hello udp world";

    let mut packet = Vec::with_capacity(10 + payload.len());
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    packet.extend_from_slice(&dst_ip);
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(payload);

    assert_eq!(packet.len(), 10 + payload.len());
    assert_eq!(&packet[0..3], &[0, 0, 0]);
    assert_eq!(packet[3], 0x01);
    assert_eq!(&packet[4..8], &dst_ip);
    assert_eq!(u16::from_be_bytes([packet[8], packet[9]]), dst_port);
    assert_eq!(&packet[10..], payload);
}

#[tokio::test]
async fn test_direct_udp_loopback_echo() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = DirectUdpSession::new(0, [0, 0, 0, 0]).unwrap();
    let s_ip = match server_addr.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => unreachable!(),
    };

    client.send_packet(s_ip, server_addr.port(), b"ping").await.unwrap();

    let mut s_buf = [0u8; 64];
    let (n, peer) = server.recv_from(&mut s_buf).await.unwrap();
    assert_eq!(&s_buf[..n], b"ping");

    server.send_to(b"pong", peer).await.unwrap();

    let mut c_buf = [0u8; 64];
    let (n, r_ip, r_port) = client.recv_packet(&mut c_buf).await.unwrap();
    assert_eq!(&c_buf[..n], b"pong");
    assert_eq!(r_ip, s_ip);
    assert_eq!(r_port, server_addr.port());
}

#[test]
fn test_pack_udp_dst_and_proxy_pid_idempotency() {
    let packed = super::session::pack_udp_dst([66, 22, 240, 12], 50001);
    assert_eq!(super::session::unpack_udp_dst(packed), ([66, 22, 240, 12], 50001));

    let router = crate::router::SplitRouter::new(crate::router::SplitMode::Include, &["discord.exe"]);
    let initial_ver = router.rule_version();
    router.set_proxy_pid(4242);
    assert_eq!(router.rule_version(), initial_ver + 1);

    // Repeating same PID every 2s from watcher must NOT bump rule_version or reset UDP sessions.
    for _ in 0..10 {
        router.set_proxy_pid(4242);
    }
    assert_eq!(router.rule_version(), initial_ver + 1);

    router.set_proxy_pid(5353);
    assert_eq!(router.rule_version(), initial_ver + 2);
}

#[tokio::test]
async fn direct_udp_does_not_overtake_a_queued_packet() {
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = [127, 0, 0, 1];
    let port = remote.local_addr().unwrap().port();
    let direct = Arc::new(DirectUdpSession::new(0, destination).unwrap());

    direct.send_packet(destination, port, b"ready").await.unwrap();
    direct.try_send_packet(destination, port, b"fast path available").unwrap();

    let (sender, mut receiver) = mpsc::channel(2);
    sender.try_send((destination, port, b"older".to_vec())).unwrap();
    let entry = UdpNatEntry {
        sender,
        direct: Some(direct),
        proxy: OnceLock::new(),
        last_dst: AtomicU64::new(0),
        last_active: AtomicI64::new(0),
        closed: Arc::new(AtomicBool::new(false)),
        closed_event: Notify::new(),
        direct_pending: AtomicUsize::new(1),
        is_dns: false,
        action: RouteAction::Direct,
        rule_ver: AtomicU32::new(0),
        owner_retries: AtomicU8::new(0),
        last_owner_check_ms: AtomicI64::new(0),
    };

    entry.send_outbound(destination, port, b"newer");

    assert_eq!(receiver.try_recv().unwrap().2, b"older");
    assert_eq!(receiver.try_recv().unwrap().2, b"newer");
    assert_eq!(entry.direct_pending.load(Ordering::Acquire), 2);

    entry.close();
    tokio::time::timeout(Duration::from_secs(1), entry.closed_event.notified())
        .await
        .expect("an idle Direct receiver must be woken when the session closes");
}

fn start_test_proxy(listener: &TcpListener) -> Arc<UdpNatEntry> {
    let (sender, receiver) = mpsc::channel(2);
    let entry = Arc::new(UdpNatEntry {
        sender,
        direct: None,
        proxy: OnceLock::new(),
        last_dst: AtomicU64::new(0),
        last_active: AtomicI64::new(0),
        closed: Arc::new(AtomicBool::new(false)),
        closed_event: Notify::new(),
        direct_pending: AtomicUsize::new(0),
        is_dns: false,
        action: RouteAction::Proxy,
        rule_ver: AtomicU32::new(0),
        owner_retries: AtomicU8::new(0),
        last_owner_check_ms: AtomicI64::new(0),
    });
    entry.send_outbound([127, 0, 0, 1], 12345, b"ping");
    spawn_udp_session_worker(
        &tokio::runtime::Handle::current(),
        entry.clone(),
        receiver,
        UdpWorkerCtx {
            socks_addr: listener.local_addr().unwrap(),
            phys_if: 0,
            lan_ip: [0; 4],
            tun_ip: [198, 18, 0, 2],
            src_port: 50000,
            session_pkt: Arc::new(WintunSession::closed_for_test()),
            start_time: Instant::now(),
        },
    );
    entry
}

#[tokio::test]
async fn closing_idle_proxy_session_releases_tcp_and_udp_sockets() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port().to_be_bytes();
        let entry = start_test_proxy(&listener);
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        control.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).await.unwrap();
        assert_eq!(request[..4], [5, 3, 0, 1]);
        control
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]])
            .await
            .unwrap();

        let mut packet = [0; 64];
        let (len, client) = relay.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[10..len], b"ping");
        assert!(entry.proxy.get().and_then(std::sync::Weak::upgrade).is_some());

        // The relay sends no datagrams and keeps TCP open until the client closes it.
        entry.close();
        assert_eq!(control.read(&mut packet).await.unwrap(), 0);
        entry.sender.closed().await;
        // Keep the NAT entry alive to detect a socket retained by its fast send cache.
        assert!(entry.proxy.get().unwrap().upgrade().is_none());
        assert!(std::net::UdpSocket::bind(client).is_ok());
    })
    .await
    .expect("an expired session must close a silent SOCKS association");
}

#[tokio::test]
async fn closing_proxy_session_cancels_pending_socks_handshake() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry = start_test_proxy(&listener);
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);

        entry.close();
        assert_eq!(control.read(&mut greeting).await.unwrap(), 0);
        entry.sender.closed().await;
        assert!(entry.proxy.get().is_none());
    })
    .await
    .expect("an expired session must close TCP while waiting for the SOCKS handshake");
}

#[tokio::test]
async fn socks5_udp_associate_accepts_ipv6_reply_atyp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = UdpSocket::bind("[::1]:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port().to_be_bytes();

    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await.unwrap();
        control.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).await.unwrap();
        // ATYP=0x04 with ::1 and relay_port
        let mut reply = [0u8; 22];
        reply[..4].copy_from_slice(&[5, 0, 0, 4]);
        reply[19] = 1;
        reply[20..22].copy_from_slice(&relay_port);
        control.write_all(&reply).await.unwrap();
        let mut buf = [0u8; 64];
        let (len, _) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[10..len], b"v6-ok");
    });

    let client = Socks5UdpClient::connect(addr, 0, [0; 4]).await.unwrap();
    client.send_packet([8, 8, 8, 8], 53, b"v6-ok").await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn socks5_udp_recv_decodes_ipv4_mapped_ipv6_atyp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port().to_be_bytes();

    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await.unwrap();
        control.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).await.unwrap();
        control
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]])
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let (_, client_udp) = relay.recv_from(&mut buf).await.unwrap();
        let mut pkt = Vec::with_capacity(22 + 5);
        pkt.extend_from_slice(&[0, 0, 0, 4]);
        pkt.extend_from_slice(&std::net::Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped().octets());
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(b"reply");
        relay.send_to(&pkt, client_udp).await.unwrap();
    });

    let client = Socks5UdpClient::connect(addr, 0, [0; 4]).await.unwrap();
    client.send_packet([8, 8, 8, 8], 53, b"query").await.unwrap();
    let mut recv_buf = [0u8; 64];
    let (n, src_ip, src_port) = client.recv_packet(&mut recv_buf).await.unwrap();
    server.await.unwrap();
    assert_eq!(src_ip, [8, 8, 8, 8]);
    assert_eq!(src_port, 53);
    assert_eq!(&recv_buf[..n], b"reply");
}
