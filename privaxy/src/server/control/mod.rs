//! A private, local-only control transport shared by both daemon modes.
mod dispatch;
mod protocol;
mod socket;

pub use protocol::encode_request;
pub use socket::socket_path;

use crate::PrivaxyHandle;
use dispatch::Output;
use futures::StreamExt;
use privaxy_types::control::{Operation, Reply};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    task::JoinSet,
    time::timeout,
};

const MAX_CLIENTS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Control(socket::Socket);

impl Control {
    pub async fn open(headless: bool) -> Result<Option<Self>, String> {
        socket::Socket::open(headless)
            .await
            .map(|socket| socket.map(Self))
    }

    pub async fn run(self, handle: PrivaxyHandle) {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                finished = clients.join_next(), if !clients.is_empty() => {
                    if let Some(Err(error)) = finished {
                        log::warn!("Control task stopped: {error}");
                    }
                }
                accepted = self.0.listener.accept(), if clients.len() < MAX_CLIENTS => {
                    let (socket, _) = match accepted {
                        Ok(client) => client,
                        Err(error) => {
                            log::warn!("Control socket accept failed: {error}");
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            continue;
                        }
                    };
                    let handle = handle.clone();
                    clients.spawn(async move {
                        // Broken pipes, idle readers and early disconnects are local to this client.
                        let _ = serve(socket, &handle).await;
                    });
                }
            }
        }
    }
}

async fn send(socket: &mut UnixStream, bytes: Vec<u8>) -> io::Result<()> {
    timeout(IO_TIMEOUT, socket.write_all(&bytes)).await?
}

// A caller may shut down its write half after submitting the request and
// still be waiting for the reply. Only a full close cancels the operation.
async fn disconnected(socket: &mut UnixStream) {
    if !matches!(socket.read(&mut [0]).await, Ok(0)) {
        return;
    }
    while let Ok(ready) = socket.ready(tokio::io::Interest::WRITABLE).await {
        if ready.is_write_closed() {
            break;
        }
        // Only half-closed clients enter this loop. EOF stays readable.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn external_read<T>(
    socket: &mut UnixStream,
    task: impl std::future::Future<Output = Result<T, crate::ManagementError>>,
    deadline: Duration,
) -> Option<Result<T, crate::ManagementError>> {
    tokio::select! {
        _ = disconnected(socket) => None,
        result = timeout(deadline, task) => Some(result.unwrap_or_else(|_| {
            Err(crate::ManagementError::Upstream("External request timed out".into()))
        })),
    }
}

async fn serve(mut socket: UnixStream, handle: &PrivaxyHandle) -> io::Result<()> {
    let request = match timeout(IO_TIMEOUT, protocol::read(&mut socket)).await? {
        Ok(request) => request,
        Err(error) => return send(&mut socket, protocol::failure(error)).await,
    };
    // Only abandon read-only external operations. Cancelling a save or
    // refresh during publication could leave live and persisted state apart.
    let external = matches!(
        request.operation,
        Operation::CatalogFilters
            | Operation::CatalogFilter(_)
            | Operation::CatalogLanguages
            | Operation::CatalogLicenses
            | Operation::CatalogSyntaxes
            | Operation::CatalogTags
            | Operation::CheckUpdates
    );
    let task = dispatch::dispatch(handle, request.operation);
    let result = if external {
        let Some(result) = external_read(&mut socket, task, IO_TIMEOUT).await else {
            return Ok(());
        };
        result
    } else {
        task.await
    };
    match result {
        Err(error) => send(&mut socket, dispatch::error(error)).await,
        Ok(Output::Once(bytes)) => send(&mut socket, bytes).await,
        Ok(Output::Follow(mut events)) => {
            send(&mut socket, protocol::stream(Reply::<()>::Ready).unwrap()).await?;
            // Poll the read side even on completely quiet feeds. Dropping the
            // stream releases the subscription immediately on disconnect.
            loop {
                tokio::select! {
                    biased;
                    _ = socket.read_u8() => return Ok(()),
                    next = events.next() => match next {
                        Some(Ok(bytes)) => send(&mut socket, bytes).await?,
                        Some(Err(error)) => return send(&mut socket, protocol::failure(error)).await,
                        None => return Ok(()),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn external_reads_time_out_and_allow_half_closed_callers() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.shutdown().await.unwrap();
        let stalled = std::future::pending::<Result<(), crate::ManagementError>>();
        assert!(matches!(
            external_read(&mut server, stalled, Duration::from_millis(20)).await,
            Some(Err(crate::ManagementError::Upstream(_)))
        ));
        send(&mut server, vec![1]).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 1);
    }
}
