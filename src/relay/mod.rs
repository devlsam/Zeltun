pub mod direct;
pub mod pool;
pub mod socks5;
pub mod sni;

#[cfg(test)]
mod tests_stress;
#[cfg(test)]
mod tests_unit;
#[cfg(test)]
mod tests_sni;

pub use direct::*;
pub use pool::*;
pub use socks5::*;
pub use sni::*;

use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// Relays TCP streams bidirectionally without extra allocation on idle connections.
#[cfg(test)]
pub async fn relay_tcp(c1: TcpStream, c2: TcpStream) -> std::io::Result<()> {
    relay_tcp_inner(c1, c2, None, None).await
}

/// Relays TCP streams bidirectionally while crediting transferred bytes to `counter`.
pub async fn relay_tcp_counted(c1: TcpStream, c2: TcpStream, counter: &'static AtomicU64) -> std::io::Result<()> {
    relay_tcp_inner(c1, c2, Some(counter), Some(counter)).await
}

pub(crate) async fn relay_tcp_directions(
    client: TcpStream,
    upstream: TcpStream,
    outbound: &AtomicU64,
    inbound: &AtomicU64,
) -> std::io::Result<()> {
    relay_tcp_inner(client, upstream, Some(outbound), Some(inbound)).await
}

async fn relay_tcp_inner(
    c1: TcpStream,
    c2: TcpStream,
    outbound: Option<&AtomicU64>,
    inbound: Option<&AtomicU64>,
) -> std::io::Result<()> {
    let _ = c1.set_nodelay(true);
    let _ = c2.set_nodelay(true);

    let (r1, mut w1) = c1.into_split();
    let (r2, mut w2) = c2.into_split();

    let task1 = async {
        copy_stream(&r1, &mut w2, outbound).await?;
        w2.shutdown().await
    };

    let task2 = async {
        copy_stream(&r2, &mut w1, inbound).await?;
        w1.shutdown().await
    };

    const HALF_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

    // EOF closes only the corresponding write half. The peer may still send a response,
    // bounded by HALF_CLOSE_TIMEOUT so silently dropped peers cannot leak tasks forever.
    tokio::pin!(task1);
    tokio::pin!(task2);

    tokio::select! {
        res = &mut task1 => {
            res?;
            match tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut task2).await {
                Ok(res) => res?,
                Err(_) => return Ok(()),
            }
        }
        res = &mut task2 => {
            res?;
            match tokio::time::timeout(HALF_CLOSE_TIMEOUT, &mut task1).await {
                Ok(res) => res?,
                Err(_) => return Ok(()),
            }
        }
    }
    Ok(())
}

async fn copy_stream(
    reader: &OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    counter: Option<&AtomicU64>,
) -> std::io::Result<()> {
    loop {
        reader.readable().await?;
        let mut buf = BUFFER_POOL.acquire();
        loop {
            match reader.try_read(&mut buf[..]) {
                Ok(0) => {
                    BUFFER_POOL.release(buf);
                    return Ok(());
                }
                Ok(n) => {
                    let mut remaining = &buf[..n];
                    while !remaining.is_empty() {
                        match writer.write(remaining).await {
                            Ok(0) => {
                                BUFFER_POOL.release(buf);
                                return Err(std::io::ErrorKind::WriteZero.into());
                            }
                            Ok(written) => {
                                remaining = &remaining[written..];
                                if let Some(counter) = counter {
                                    counter.fetch_add(written as u64, Ordering::Relaxed);
                                }
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(error) => {
                                BUFFER_POOL.release(buf);
                                return Err(error);
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    BUFFER_POOL.release(buf);
                    return Err(e);
                }
            }
        }
        BUFFER_POOL.release(buf);
    }
}
