mod policy;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, WSAIoctl, AF_INET, AF_INET6,
    SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
    SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    WSAENOBUFS,
};

use crate::config::{push_log, LOG_WARN};
use crate::relay::{
    direct::create_tcp_socket, relay_tcp_directions, socks5::socks5_connect_stream,
};

const CONTEXT_SIGNATURE: &[u8; 8] = b"ZELWFP01";
const CONTEXT_LEN: usize = 8 + 128;
const MAX_ACTIVE_PER_LISTENER: usize = 256;

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) outbound: AtomicU64,
    pub(crate) inbound: AtomicU64,
    pub(crate) dropped: AtomicU64,
    pub(crate) active: AtomicU32,
}

pub(crate) struct WfpTcpEngine {
    policy: Option<policy::Policy>,
    worker: JoinHandle<()>,
    pub(crate) stats: Arc<Stats>,
}

impl Drop for WfpTcpEngine {
    fn drop(&mut self) {
        self.policy.take();
        self.worker.abort();
    }
}

impl WfpTcpEngine {
    pub(crate) fn start(
        runtime: &tokio::runtime::Runtime,
        socks: SocketAddr,
        executable_list: &str,
    ) -> Result<Self, String> {
        let apps = parse_apps(executable_list)?;
        if socks.ip().is_unspecified() || socks.port() == 0 {
            return Err("WFP TCP requires a reachable SOCKS5 endpoint".into());
        }
        let _guard = runtime.enter();
        let ipv4 = listener(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        let ipv6 = listener(IpAddr::V6(Ipv6Addr::LOCALHOST))?;
        let ports = [&ipv4, &ipv6].map(|listener| listener.local_addr().map(|addr| addr.port()));
        let [v4, v6] = ports;
        let ports = [
            v4.map_err(|e| e.to_string())?,
            v6.map_err(|e| e.to_string())?,
        ];

        let policy = policy::Policy::install(&apps, ports)?;
        let stats = Arc::new(Stats::default());
        let worker_stats = stats.clone();
        let worker = runtime.spawn(async move {
            tokio::join!(
                serve(ipv4, socks, worker_stats.clone()),
                serve(ipv6, socks, worker_stats),
            );
        });
        Ok(Self {
            policy: Some(policy),
            worker,
            stats,
        })
    }
}

fn parse_apps(list: &str) -> Result<Vec<&Path>, String> {
    let mut apps = Vec::new();
    for entry in list
        .split([';', '\n', '\r'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let path = Path::new(entry.trim_matches('"'));
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if !path.is_absolute() || !name.to_ascii_lowercase().ends_with(".exe") {
            return Err(format!(
                "WFP requires an absolute path for each executable: {entry}"
            ));
        }
        if crate::router::is_known_proxy(name) {
            return Err(format!(
                "Keep the local proxy executable outside the WFP list: {entry}"
            ));
        }
        apps.push(path);
    }
    if apps.is_empty() {
        return Err("The WFP proxy list is empty".into());
    }
    Ok(apps)
}

fn listener(ip: IpAddr) -> Result<TcpListener, String> {
    let endpoint = SocketAddr::new(ip, 0);
    let result = (|| {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(endpoint),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        let exclusive = 1u32;
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&exclusive as *const u32).cast(),
                std::mem::size_of_val(&exclusive) as i32,
            )
        } == SOCKET_ERROR
        {
            return Err(wsa_error());
        }
        socket.set_nonblocking(true)?;
        socket.bind(&endpoint.into())?;
        socket.listen(128)?;
        TcpListener::from_std(socket.into())
    })();
    result.map_err(|error| format!("bind WFP loopback listener on {ip}: {error}"))
}

async fn serve(listener: TcpListener, socks: SocketAddr, stats: Arc<Stats>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            result = listener.accept(), if tasks.len() < MAX_ACTIVE_PER_LISTENER => {
                match result {
                    Ok((socket, _)) => {
                        let stats = stats.clone();
                        tasks.spawn(async move {
                            let _active = ActiveConnection::new(&stats.active);
                            if let Err(error) = relay(socket, socks, &stats).await {
                                stats.dropped.fetch_add(1, Relaxed);
                                if crate::config::OPTIONS.is_enabled(crate::config::OPT_TRACE_TCP_ROUTES) {
                                    push_log(LOG_WARN, format!("WFP TCP relay: {error}"));
                                }
                            }
                        });
                    }
                    Err(error) => {
                        push_log(LOG_WARN, format!("WFP TCP listener: {error}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

struct ActiveConnection<'a>(&'a AtomicU32);

impl<'a> ActiveConnection<'a> {
    fn new(counter: &'a AtomicU32) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

async fn relay(client: TcpStream, socks: SocketAddr, stats: &Stats) -> io::Result<()> {
    let raw = client.as_raw_socket() as SOCKET;
    let mut context = [0; CONTEXT_LEN];
    let len = socket_ioctl(
        raw,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
        &[],
        &mut context,
    )?;
    let destination = parse_destination(&context[..len])?;

    let mut records = vec![0; 1024];
    let length = loop {
        match socket_ioctl(
            raw,
            SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
            &[],
            &mut records,
        ) {
            Ok(length) if length > 0 => break length,
            Ok(_) => return Err(invalid_context()),
            Err(error) if error.raw_os_error() == Some(WSAENOBUFS) && records.len() < 65_536 => {
                records.resize(records.len() * 2, 0);
            }
            Err(error) => return Err(error),
        }
    };

    let upstream = tokio::time::timeout(Duration::from_secs(10), async {
        let stream = create_tcp_socket(socks, 0, [0; 4], |socket| {
            socket_ioctl(
                socket,
                SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                &records[..length],
                &mut [],
            )?;
            Ok(())
        })?;
        stream.writable().await?;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        socks5_connect_stream(stream, destination).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WFP SOCKS5 connect timed out"))??;

    relay_tcp_directions(client, upstream, &stats.outbound, &stats.inbound).await
}

fn parse_destination(context: &[u8]) -> io::Result<SocketAddr> {
    if context.len() != CONTEXT_LEN || &context[..8] != CONTEXT_SIGNATURE {
        return Err(invalid_context());
    }
    let addr = &context[8..];
    let port = u16::from_be_bytes([addr[2], addr[3]]);
    let ip = match u16::from_ne_bytes([addr[0], addr[1]]) {
        AF_INET => IpAddr::V4(Ipv4Addr::new(addr[4], addr[5], addr[6], addr[7])),
        AF_INET6 if addr[24..28] == [0; 4] => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&addr[8..24]).unwrap());
            ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
        }
        _ => return Err(invalid_context()),
    };
    if port == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err(invalid_context());
    }
    Ok(SocketAddr::new(ip, port))
}

fn invalid_context() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "missing or invalid Zeltun WFP redirect context",
    )
}

fn socket_ioctl(socket: SOCKET, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<usize> {
    let mut length = 0;
    let result = unsafe {
        WSAIoctl(
            socket,
            code,
            if input.is_empty() {
                null()
            } else {
                input.as_ptr().cast()
            },
            input.len() as u32,
            if output.is_empty() {
                null_mut()
            } else {
                output.as_mut_ptr().cast()
            },
            output.len() as u32,
            &mut length,
            null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(wsa_error());
    }
    if length as usize > output.len() {
        return Err(invalid_context());
    }
    Ok(length as usize)
}

fn wsa_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_policy_requires_explicit_proxy_executable_paths() {
        assert!(parse_apps("").is_err());
        assert!(parse_apps("chrome.exe").is_err());
        assert!(parse_apps(r"C:\proxy\sing-box.exe").is_err());
        assert_eq!(
            parse_apps(r#" "C:\Program Files\Chrome\chrome.exe";C:\Games\game.exe "#)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn wfp_context_accepts_v4_and_v6_and_rejects_unrelated_clients() {
        let mut context = [0; CONTEXT_LEN];
        assert!(parse_destination(&context).is_err());
        context[..8].copy_from_slice(CONTEXT_SIGNATURE);
        context[8..10].copy_from_slice(&AF_INET.to_ne_bytes());
        context[10..12].copy_from_slice(&443u16.to_be_bytes());
        context[12..16].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            parse_destination(&context).unwrap(),
            "203.0.113.9:443".parse().unwrap()
        );
        context[8..10].copy_from_slice(&AF_INET6.to_ne_bytes());
        context[16..32].copy_from_slice(&"2001:db8::9".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            parse_destination(&context).unwrap(),
            "[2001:db8::9]:443".parse().unwrap()
        );
        assert!(parse_destination(&context[..8]).is_err());
    }

    #[tokio::test]
    async fn relay_requires_wfp_metadata_before_dialing_the_proxy() {
        let local = listener(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
        let socks = listener(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
        let _client = TcpStream::connect(local.local_addr().unwrap())
            .await
            .unwrap();
        let (unredirected, _) = local.accept().await.unwrap();
        assert!(
            relay(unredirected, socks.local_addr().unwrap(), &Stats::default())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(25), socks.accept())
                .await
                .is_err()
        );
    }
}
