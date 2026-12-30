//! Live events produced by the proxy, independent of their subscribers.
use chrono::{DateTime, Utc};
use http::Request;
use serde::Serialize;
use tokio::sync::broadcast;

#[derive(Debug, Serialize, Clone)]
pub struct RequestEvent {
    pub now: DateTime<Utc>,
    pub method: String,
    pub url: String,
    pub is_request_blocked: bool,
}

pub(crate) fn publish_request<B>(
    sender: &broadcast::Sender<RequestEvent>,
    collect: bool,
    request: &Request<B>,
    is_request_blocked: bool,
) {
    // No timestamp or String allocations for excluded requests or an idle feed.
    if collect && sender.receiver_count() > 0 {
        let _ = sender.send(RequestEvent {
            now: Utc::now(),
            method: request.method().to_string(),
            url: request.uri().to_string(),
            is_request_blocked,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_eligible_requests_reach_live_subscribers() {
        let (sender, mut events) = broadcast::channel(2);
        let request = Request::post("http://example.test/path?q=1")
            .body(())
            .unwrap();
        publish_request(&sender, false, &request, false);
        publish_request(&sender, true, &request, true);

        let event = events.try_recv().unwrap();
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({
                "now": event.now,
                "method": "POST",
                "url": "http://example.test/path?q=1",
                "is_request_blocked": true
            })
        );
        assert!(events.is_empty());
    }
}
