use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

/// Forwards connections to a server port and counts them. Delays data in both directions.
pub(crate) struct Relay {
    pub(crate) port: u16,
    pub(crate) connections: Arc<AtomicUsize>,
    _task: JoinSet<()>,
}

impl Relay {
    pub(crate) async fn start(server: u16, delay: Duration) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let mut task = JoinSet::new();
        task.spawn(async move {
            let mut relays = JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                relays.spawn(async move {
                    let server = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
                    let (client, server) = (client.into_split(), server.into_split());
                    tokio::try_join!(
                        delayed_copy(client.0, server.1, delay),
                        delayed_copy(server.0, client.1, delay),
                    )
                });
            }
        });
        Ok(Self {
            port,
            connections,
            _task: task,
        })
    }
}

async fn delayed_copy(
    mut read: OwnedReadHalf,
    mut write: OwnedWriteHalf,
    delay: Duration,
) -> io::Result<()> {
    let (send, mut receive) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(512);
    tokio::try_join!(
        async {
            loop {
                let mut data = vec![0; 16384];
                let size = read.read(&mut data).await?;
                if size == 0 {
                    break;
                }
                data.truncate(size);
                send.send((tokio::time::Instant::now() + delay, data))
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            drop(send);
            Ok::<_, io::Error>(())
        },
        async {
            while let Some((ready, data)) = receive.recv().await {
                tokio::time::sleep_until(ready).await;
                write.write_all(&data).await?;
            }
            write.shutdown().await
        }
    )?;
    Ok(())
}
