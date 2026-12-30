use privaxy_types::control::{Reply, Request, Response, MAX_FRAME, VERSION};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Failure(pub &'static str, pub &'static str);

const TOO_LARGE: Failure = Failure("too_large", "Control frame exceeds the size limit");
const MALFORMED: Failure = Failure("invalid_request", "Invalid control request");

pub(super) async fn read(input: impl AsyncRead + Unpin) -> Result<Request, Failure> {
    read_bounded(input, MAX_FRAME).await
}

async fn read_bounded(input: impl AsyncRead + Unpin, limit: usize) -> Result<Request, Failure> {
    let mut line = Vec::new();
    BufReader::new(input.take(limit as u64 + 1))
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| MALFORMED)?;
    if line.len() > limit {
        return Err(TOO_LARGE);
    }
    if line.last() != Some(&b'\n') {
        return Err(Failure(
            "truncated",
            "Expected a newline-terminated request",
        ));
    }
    // Check version before interpreting the operation. Deserialization errors
    // can include submitted values, so do not log them or echo them back.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Header {
        version: u32,
        #[serde(default, rename = "op")]
        _op: Option<serde::de::IgnoredAny>,
        #[serde(default, rename = "args")]
        _args: Option<serde::de::IgnoredAny>,
    }
    let header: Header = serde_json::from_slice(&line).map_err(|_| MALFORMED)?;
    if header.version != VERSION {
        return Err(Failure(
            "unsupported_version",
            "Unsupported control protocol version",
        ));
    }
    serde_json::from_slice(&line).map_err(|_| MALFORMED)
}

// Limit allocation during serialization, including escaped strings and lists.
struct Frame {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("control frame too large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn frame(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut frame = Frame {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut frame, value).map_err(|_| TOO_LARGE)?;
    frame.write_all(b"\n").map_err(|_| TOO_LARGE)?;
    Ok(frame.bytes)
}

/// Apply the same allocation and wire limits to the local client's requests.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, &'static str> {
    frame(request, MAX_FRAME).map_err(|error| error.1)
}

fn encode(reply: Reply<impl Serialize>, limit: usize) -> Result<Vec<u8>, Failure> {
    frame(
        &Response {
            version: VERSION,
            reply,
        },
        limit,
    )
}

pub(super) fn error(code: &str, message: &str) -> Vec<u8> {
    let reply = Reply::<()>::Error {
        code: code.into(),
        message: message.into(),
    };
    encode(reply, MAX_FRAME).unwrap_or_else(|_| failure(TOO_LARGE))
}

pub(super) fn failure(Failure(code, message): Failure) -> Vec<u8> {
    error(code, message)
}

pub(super) fn success(data: impl Serialize) -> Vec<u8> {
    encode(Reply::Ok(data), MAX_FRAME).unwrap_or_else(failure)
}

pub(super) fn stream(reply: Reply<impl Serialize>) -> Result<Vec<u8>, Failure> {
    encode(reply, MAX_FRAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use privaxy_types::control::Operation;

    #[tokio::test]
    async fn requests_are_bounded_versioned_and_terminated() {
        let valid = &b"{\"version\":1,\"op\":\"status\"}\n"[..];
        assert!(matches!(
            read_bounded(valid, valid.len()).await.unwrap().operation,
            Operation::Status
        ));
        assert_eq!(
            read_bounded(valid, valid.len() - 1).await.err(),
            Some(TOO_LARGE)
        );
        assert_eq!(
            read(&valid[..valid.len() - 1]).await.err().unwrap().0,
            "truncated"
        );
        assert_eq!(
            read(&b"{\"version\":2,\"op\":\"future\"}\n"[..])
                .await
                .err()
                .unwrap()
                .0,
            "unsupported_version"
        );
        for bad in [
            "{}",
            "{",
            r#"{"version":1,"op":"misspelled"}"#,
            r#"{"version":1,"op":"status","extra":true}"#,
            r#"{"version":1,"op":"set_blocking_enabled","args":"secret"}"#,
        ] {
            let bytes = format!("{bad}\n");
            assert_eq!(read(bytes.as_bytes()).await.err(), Some(MALFORMED));
        }
    }

    #[test]
    fn bound_replies_after_escaping_and_include_delimiter() {
        let bytes = success("\n\\\"");
        assert!(bytes.ends_with(b"\n"));
        assert_eq!(
            encode(Reply::Ok("\n\\\""), bytes.len() - 1).unwrap_err(),
            TOO_LARGE
        );
        let decoded: Response<String> = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(decoded.reply, Reply::Ok(value) if value == "\n\\\""));
    }
}
