use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use tokio::net::TcpStream;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, SOCKET, SOCKET_ERROR,
};

pub const IP_UNICAST_IF: i32 = 31;
pub const IPV6_UNICAST_IF: i32 = 31;

static DIRECT_DIALED_IPS: [AtomicU32; 512] = [const { AtomicU32::new(0) }; 512];
static DIRECT_DIAL_IDX: AtomicUsize = AtomicUsize::new(0);

/// Records an IPv4 address dialed directly by this process so `sync_bypass_routes` won't mistake it for a proxy IP.
pub fn record_direct_dialed_ip(ip: [u8; 4]) {
    let packed = u32::from_ne_bytes(ip);
    if packed == 0 || DIRECT_DIALED_IPS.iter().any(|s| s.load(Ordering::Relaxed) == packed) {
        return;
    }
    let idx = DIRECT_DIAL_IDX.fetch_add(1, Ordering::Relaxed) % DIRECT_DIALED_IPS.len();
    DIRECT_DIALED_IPS[idx].store(packed, Ordering::Release);
}

/// Returns `true` if `ip` was recently dialed directly via `create_bound_tcp_socket`.
pub fn is_direct_dialed_ip(ip: [u8; 4]) -> bool {
    let packed = u32::from_ne_bytes(ip);
    packed != 0 && DIRECT_DIALED_IPS.iter().any(|s| s.load(Ordering::Acquire) == packed)
}

pub(crate) fn bind_socket_to_if(raw_sock: SOCKET, if_index: u32, ipv6: bool) -> io::Result<()> {
    if if_index == 0 {
        return Ok(());
    }

    let (level, option, index) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
    };
    let result = unsafe {
        setsockopt(raw_sock, level, option, (&index as *const u32).cast(), 4)
    };
    if result == SOCKET_ERROR {
        let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        return Err(io::Error::new(error.kind(), format!("interface bind if_index={if_index}: {error}")));
    }
    Ok(())
}

pub fn create_bound_tcp_socket(
    dest_addr: SocketAddr,
    if_index: u32,
    lan_ip: [u8; 4],
) -> std::io::Result<TcpStream> {
    create_tcp_socket(dest_addr, if_index, lan_ip, |_| Ok(()))
}

pub(crate) fn create_tcp_socket(
    dest_addr: SocketAddr,
    if_index: u32,
    lan_ip: [u8; 4],
    prepare: impl FnOnce(SOCKET) -> io::Result<()>,
) -> io::Result<TcpStream> {
    let domain = if dest_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_nodelay(true)?;
    let _ = sock.set_reuse_address(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(60))
        .with_interval(std::time::Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&keepalive);
    let _ = sock.set_recv_buffer_size(524288);
    let _ = sock.set_send_buffer_size(524288);

    if !dest_addr.ip().is_loopback() {
        if if_index == 0 && crate::config::live_config().tun_if_index() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "no physical adapter bound for direct socket",
            ));
        }
        bind_socket_to_if(sock.as_raw_socket() as _, if_index, dest_addr.is_ipv6())?;
        if lan_ip != [0, 0, 0, 0] && dest_addr.is_ipv4() {
            let local_ip = std::net::Ipv4Addr::from(lan_ip);
            let local_addr = SocketAddr::new(IpAddr::V4(local_ip), 0);
            sock.bind(&local_addr.into()).map_err(|error| {
                io::Error::new(error.kind(), format!("local address bind {local_addr}: {error}"))
            })?;
        }
    }

    if let IpAddr::V4(v4) = dest_addr.ip() {
        if !v4.is_loopback() && !v4.is_unspecified() && IpAddr::V4(v4) != crate::config::live_config().socks_addr().ip() {
            record_direct_dialed_ip(v4.octets());
        }
    }

    prepare(sock.as_raw_socket() as SOCKET)?;
    match sock.connect(&dest_addr.into()) {
        Ok(_) => {}
        Err(e) if e.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEWOULDBLOCK) => {}
        Err(e) => return Err(e),
    }

    let std_stream: std::net::TcpStream = sock.into();
    TcpStream::from_std(std_stream)
}

pub async fn dial_direct_tcp(
    dest_addr: SocketAddr,
    if_index: u32,
    lan_ip: [u8; 4],
) -> std::io::Result<TcpStream> {
    let stream = create_bound_tcp_socket(dest_addr, if_index, lan_ip)?;
    tokio::time::timeout(std::time::Duration::from_secs(8), stream.writable())
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "direct connect timeout"))??;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}
