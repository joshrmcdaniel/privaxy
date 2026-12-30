//! One bounded request per connection. The only operation after a subscription
//! handshake is reading frames. Closing even a quiet stream releases it.
use super::{output, reply, Error, Result};
use privaxy_types::control::{Operation, Reply, Request, Response, MAX_FRAME, VERSION};
use serde::Deserialize;
use serde_json::Value;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

pub struct Client {
    pub json: bool,
    pub timeout: Duration,
}

fn unavailable(err: io::Error) -> Error {
    Error::new(
        3,
        format!(
            "Control socket unavailable ({err}). Check the daemon, socket path and permissions"
        ),
    )
}

fn protocol() -> Error {
    Error::new(4, "Malformed or unexpected daemon response")
}

fn incompatible() -> Error {
    Error::new(
        4,
        format!("Incompatible daemon. This client requires control protocol {VERSION}"),
    )
}

fn failure(code: &str, message: String) -> Error {
    match code {
        "unsupported_version" => incompatible(),
        "invalid_request" | "truncated" => Error::new(
            4,
            "Control request rejected. Check client and daemon versions",
        ),
        _ => Error::new(
            1,
            format!("{}: {}", output::clean(code), output::clean(&message)),
        ),
    }
}

async fn read(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Reply<Value>> {
    let mut line = Vec::new();
    reader
        .take(MAX_FRAME as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(unavailable)?;
    if line.is_empty() {
        return Err(Error::new(3, "Daemon disconnected"));
    }
    if line.len() > MAX_FRAME || !line.ends_with(b"\n") {
        return Err(protocol());
    }
    #[derive(Deserialize)]
    struct Header {
        version: u32,
    }
    if serde_json::from_slice::<Header>(&line)
        .map_err(|_| protocol())?
        .version
        != VERSION
    {
        return Err(incompatible());
    }
    let response: Response<Value> = serde_json::from_slice(&line).map_err(|_| protocol())?;
    match response.reply {
        Reply::Error { code, message } => Err(failure(&code, message)),
        reply => Ok(reply),
    }
}

impl Client {
    async fn start(&self, operation: Operation) -> Result<(BufReader<UnixStream>, Reply<Value>)> {
        let bytes = privaxy::encode_control_request(&Request {
            version: VERSION,
            operation,
        })
        .map_err(Error::usage)?;
        timeout(self.timeout, async {
            let mut socket = UnixStream::connect(privaxy::control_socket_path())
                .await
                .map_err(unavailable)?;
            socket.write_all(&bytes).await.map_err(unavailable)?;
            let mut reader = BufReader::new(socket);
            let reply = read(&mut reader).await?;
            Ok((reader, reply))
        })
        .await
        .map_err(|_| {
            Error::new(
                5,
                "Timed out waiting for the daemon. A submitted change may still complete",
            )
        })?
    }

    pub async fn once(&self, operation: Operation) -> Result<Value> {
        let valid = reply::validator(&operation);
        match self.start(operation).await?.1 {
            Reply::Ok(data) if valid(&data) => Ok(data),
            _ => Err(protocol()),
        }
    }

    pub async fn execute(&self, operation: Operation) -> Result<()> {
        use Operation::*;
        if matches!(
            operation,
            WatchRequests | WatchLogs | WatchStatistics | WatchHistory(_)
        ) {
            let valid = reply::validator(&operation);
            let (mut reader, ready) = self.start(operation).await?;
            if !matches!(ready, Reply::Ready) {
                return Err(protocol());
            }
            output::event(&ready, self.json)?;
            loop {
                let event = read(&mut reader).await?;
                match &event {
                    Reply::Event(data) if valid(data) => {}
                    Reply::Dropped { .. } => {}
                    _ => return Err(protocol()),
                }
                output::event(&event, self.json)?;
            }
        }
        let format = output::Format::for_operation(&operation);
        let value = self.once(operation).await?;
        format.print(value, self.json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handles_null_success_and_distinguishes_transport_and_protocol_errors() {
        let mut bytes = &b"{\"version\":1,\"kind\":\"ok\",\"data\":null}\n"[..];
        assert!(matches!(read(&mut bytes).await, Ok(Reply::Ok(Value::Null))));
        for (line, code) in [
            ("", 3),
            ("{\"version\":1,\"kind\":\"ready\"}", 4),
            ("{\"version\":2,\"other\":true}\n", 4),
            ("{\"version\":1,\"kind\":\"error\",\"data\":{\"code\":\"unsupported_version\",\"message\":\"\"}}\n", 4),
            ("{\"version\":1,\"kind\":\"error\",\"data\":{\"code\":\"conflict\",\"message\":\"retry\"}}\n", 1),
        ] {
            assert_eq!(read(&mut line.as_bytes()).await.err().unwrap().code, code);
        }
    }
}
