use super::PrivaxyHandle;
use crate::logging::LogEntry;
use crate::RequestEvent;
use futures::{stream, Stream, StreamExt};
use tokio::sync::broadcast::error::RecvError;

impl PrivaxyHandle {
    /// Preserve the existing disconnect-on-lag policy for the request feed.
    pub fn watch_requests(&self) -> impl Stream<Item = RequestEvent> + Send + 'static {
        let receiver = self.0.server.requests_broadcast_sender.subscribe();
        stream::unfold(receiver, |mut rx| async move {
            rx.recv().await.ok().map(|entry| (entry, rx))
        })
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        let log = &self.0.log_handle;
        log.backlog_snapshot()
            .into_iter()
            .filter(|entry| !log.is_excluded(entry))
            .collect()
    }

    /// Recheck exclusions at delivery time, including for previously queued records.
    pub fn watch_logs(&self) -> impl Stream<Item = LogEntry> + Send + 'static {
        let log = self.0.log_handle.clone();
        let receiver = log.sender.subscribe();
        let live = stream::unfold(receiver, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(entry) => return Some((entry, rx)),
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return None,
                }
            }
        });
        stream::iter(log.backlog_snapshot())
            .chain(live)
            .filter(move |entry| futures::future::ready(!log.is_excluded(entry)))
    }
}
