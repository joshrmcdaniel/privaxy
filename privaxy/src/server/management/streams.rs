use super::PrivaxyHandle;
use crate::logging::LogEntry;
use crate::RequestEvent;
use futures::{stream, Stream, StreamExt};
use tokio::sync::broadcast::{error::RecvError, Receiver};

/// The broadcast ring is the only queue for each live subscriber. Report how
/// many entries were overwritten and continue at the earliest available one.
fn live<T: Clone>(receiver: Receiver<T>) -> impl Stream<Item = Result<T, u64>> {
    stream::unfold(receiver, |mut rx| async move {
        let next = match rx.recv().await {
            Ok(entry) => Ok(entry),
            Err(RecvError::Lagged(count)) => Err(count),
            Err(RecvError::Closed) => return None,
        };
        Some((next, rx))
    })
}

impl PrivaxyHandle {
    pub(crate) fn request_events(
        &self,
    ) -> impl Stream<Item = Result<RequestEvent, u64>> + Send + 'static {
        live(self.0.server.requests_broadcast_sender.subscribe())
    }

    /// Preserve the existing disconnect-on-lag policy for the web request feed.
    pub fn watch_requests(&self) -> impl Stream<Item = RequestEvent> + Send + 'static {
        self.request_events()
            .take_while(|entry| futures::future::ready(entry.is_ok()))
            .filter_map(|entry| futures::future::ready(entry.ok()))
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        let log = &self.0.log_handle;
        log.backlog_snapshot()
            .into_iter()
            .filter(|entry| !log.is_excluded(entry))
            .collect()
    }

    /// Recheck exclusions at delivery time, including previously queued records.
    pub(crate) fn log_events(&self) -> impl Stream<Item = Result<LogEntry, u64>> + Send + 'static {
        let log = self.0.log_handle.clone();
        let (backlog, receiver) = log.subscribe_with_backlog();
        stream::iter(backlog.into_iter().map(Ok))
            .chain(live(receiver))
            .filter(move |entry| {
                futures::future::ready(match entry {
                    Ok(record) => !log.is_excluded(record),
                    Err(_) => true,
                })
            })
    }

    pub fn watch_logs(&self) -> impl Stream<Item = LogEntry> + Send + 'static {
        self.log_events()
            .filter_map(|entry| futures::future::ready(entry.ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lag_is_counted_and_dropping_the_feed_releases_the_receiver() {
        let (tx, rx) = tokio::sync::broadcast::channel(2);
        let mut feed = Box::pin(live(rx));
        for n in 0..6 {
            tx.send(n).unwrap();
        }
        assert_eq!(feed.next().await, Some(Err(4)));
        assert_eq!(feed.next().await, Some(Ok(4)));
        drop(feed);
        assert_eq!(tx.receiver_count(), 0);
    }
}
