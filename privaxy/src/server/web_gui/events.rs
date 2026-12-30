use futures::{SinkExt, Stream, StreamExt};
use serde::Serialize;
use std::time::Duration;
use warp::ws::{Message, WebSocket};

pub(super) async fn send<T: Serialize>(socket: WebSocket, events: impl Stream<Item = T>) {
    forward(socket, events, false).await
}

pub(super) async fn send_with_pings<T: Serialize>(
    socket: WebSocket,
    events: impl Stream<Item = T>,
) {
    forward(socket, events, true).await
}

/// Poll both halves so an idle disconnect releases its subscription promptly.
async fn forward<T: Serialize>(socket: WebSocket, events: impl Stream<Item = T>, ping: bool) {
    let (mut tx, mut rx) = socket.split();
    let send = async move {
        futures::pin_mut!(events);
        let mut keepalive = tokio::time::interval(Duration::from_secs(30));
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        keepalive.tick().await;
        loop {
            let message = tokio::select! {
                event = events.next() => {
                    let Some(event) = event else { break; };
                    let Ok(json) = serde_json::to_string(&event) else { break; };
                    Message::text(json)
                }
                _ = keepalive.tick(), if ping => Message::ping(Vec::new()),
            };
            if tx.send(message).await.is_err() {
                break;
            }
        }
    };
    let receive = async move {
        while let Some(Ok(message)) = rx.next().await {
            if message.is_close() {
                break;
            }
        }
    };
    tokio::select! {
        _ = send => {},
        _ = receive => {},
    }
}
