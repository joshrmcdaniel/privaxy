//! Response policy and bounded buffering. Until a complete transformation
//! succeeds, retain the original wire representation, including its headers.
use crate::response_filter::{Candidates, MAX_INPUT};
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder};
use bytes::Bytes;
use futures::{
    stream::{self, BoxStream},
    StreamExt, TryStreamExt,
};
use http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt},
    sync::Semaphore,
    time::{timeout, timeout_at, Instant},
};
use tokio_util::io::{ReaderStream, StreamReader};

const BUFFER_TIME: Duration = Duration::from_secs(2);
const PROCESS_TIME: Duration = Duration::from_secs(1);
static SLOTS: Semaphore = Semaphore::const_new(4);

type Body = BoxStream<'static, io::Result<Bytes>>;

pub(super) struct Prepared {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Body,
    pub html: bool,
    pub modified: bool,
}

fn no_transform(headers: &HeaderMap) -> bool {
    headers.get_all(header::CACHE_CONTROL).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
        })
    })
}

pub(super) fn eligible_request(method: &Method, headers: &HeaderMap) -> bool {
    method != Method::HEAD && !headers.contains_key(header::RANGE) && !no_transform(headers)
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Identity,
    Gzip,
    Brotli,
    Deflate,
}

impl Encoding {
    fn decoder<'a, R: AsyncBufRead + Send + Unpin + 'a>(
        self,
        reader: R,
    ) -> Box<dyn AsyncRead + Send + Unpin + 'a> {
        match self {
            Self::Identity => Box::new(reader),
            Self::Gzip => {
                let mut decoder = GzipDecoder::new(reader);
                decoder.multiple_members(true);
                Box::new(decoder)
            }
            Self::Brotli => Box::new(BrotliDecoder::new(reader)),
            Self::Deflate => Box::new(ZlibDecoder::new(reader)),
        }
    }
}

#[derive(PartialEq)]
enum Media {
    Html,
    Json,
    Text,
}

fn eligible_response(status: StatusCode, headers: &HeaderMap) -> Option<(Media, Encoding)> {
    if status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT
                | StatusCode::RESET_CONTENT
                | StatusCode::NOT_MODIFIED
                | StatusCode::PARTIAL_CONTENT
        )
        || headers.contains_key(header::CONTENT_RANGE)
        || no_transform(headers)
        || headers
            .get_all(header::CONTENT_DISPOSITION)
            .iter()
            .any(|v| {
                !v.to_str().is_ok_and(|s| {
                    s.split(';')
                        .next()
                        .unwrap()
                        .trim()
                        .eq_ignore_ascii_case("inline")
                })
            })
    {
        return None;
    }
    let mut encodings = headers.get_all(header::CONTENT_ENCODING).iter();
    let encoding = match encodings.next() {
        None => Encoding::Identity,
        Some(value) => match value.to_str().ok()?.trim().to_ascii_lowercase().as_str() {
            "identity" => Encoding::Identity,
            "gzip" => Encoding::Gzip,
            "br" => Encoding::Brotli,
            "deflate" => Encoding::Deflate,
            _ => return None,
        },
    };
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let mime = types
        .next()?
        .to_str()
        .ok()?
        .parse::<mime_guess::Mime>()
        .ok()?;
    if encodings.next().is_some()
        || types.next().is_some()
        || mime
            .params()
            .any(|(name, value)| name == "charset" && !value.as_str().eq_ignore_ascii_case("utf-8"))
    {
        return None;
    }
    let media = match mime.essence_str() {
        "text/html" => Media::Html,
        "application/json" | "text/json" => Media::Json,
        "text/plain"
        | "text/css"
        | "text/javascript"
        | "application/javascript"
        | "text/ecmascript"
        | "application/ecmascript"
        | "text/xml"
        | "application/xml" => Media::Text,
        _ if mime.type_() == "application" && mime.suffix().is_some_and(|s| s == "json") => {
            Media::Json
        }
        _ => return None,
    };
    Some((media, encoding))
}

fn changed_headers(headers: &mut HeaderMap) {
    for name in [
        "content-length",
        "content-encoding",
        "transfer-encoding",
        "trailer",
        "etag",
        "last-modified",
        "accept-ranges",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
    ] {
        headers.remove(name);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

pub(super) async fn prepare(
    mut upstream: reqwest::Response,
    allow: bool,
    mut candidates: Candidates,
) -> io::Result<Prepared> {
    let mut response = Prepared {
        status: upstream.status(),
        headers: std::mem::take(upstream.headers_mut()),
        body: upstream.bytes_stream().map_err(io::Error::other).boxed(),
        html: false,
        modified: false,
    };
    if !allow {
        return Ok(response);
    }
    let Some((media, encoding)) = eligible_response(response.status, &response.headers) else {
        return Ok(response);
    };
    response.html = media == Media::Html;
    if response.status.is_success()
        && candidates.select_media(media == Media::Json)
        && response
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .is_none_or(|len| (1..=MAX_INPUT as u64).contains(&len))
    {
        (response.body, response.modified) = rewrite(response.body, encoding, candidates).await?;
    }
    // A successful modifier already produced decoded bytes. Otherwise
    // retain the streaming decoder and backpressure for HTML injection.
    if response.html && !response.modified && encoding != Encoding::Identity {
        response.body =
            ReaderStream::new(encoding.decoder(StreamReader::new(response.body))).boxed();
    }
    if response.modified || response.html {
        changed_headers(&mut response.headers);
    }
    Ok(response)
}

fn single(bytes: Bytes) -> Body {
    stream::once(async move { Ok(bytes) }).boxed()
}

async fn rewrite(
    mut body: Body,
    encoding: Encoding,
    candidates: Candidates,
) -> io::Result<(Body, bool)> {
    let Ok(slot) = SLOTS.try_acquire() else {
        return Ok((body, false));
    };
    let deadline = Instant::now() + BUFFER_TIME;
    let mut buffer = Vec::new();
    loop {
        // A continuously ready stream can win every timeout poll.
        if Instant::now() >= deadline {
            return Ok((single(buffer.into()).chain(body).boxed(), false));
        }
        match timeout_at(deadline, body.next()).await {
            Ok(None) => break,
            Ok(Some(Err(error))) => return Err(error),
            Ok(Some(Ok(chunk))) if chunk.len() <= MAX_INPUT - buffer.len() => {
                buffer.extend_from_slice(&chunk);
            }
            Ok(Some(Ok(chunk))) => {
                return Ok((
                    single(buffer.into())
                        .chain(single(chunk))
                        .chain(body)
                        .boxed(),
                    false,
                ));
            }
            Err(_) => return Ok((single(buffer.into()).chain(body).boxed(), false)),
        }
    }

    if buffer.is_empty() {
        return Ok((stream::empty().boxed(), false));
    }
    let original = Bytes::from(buffer);
    let input = original.clone();
    let worker = tokio::task::spawn_blocking(move || {
        // Timeouts stop waiting for the worker. Retain its permit until it
        // actually exits, even if the downstream client disconnected.
        let _slot = slot;
        if encoding == Encoding::Identity {
            return candidates.apply(&input);
        }
        let mut decoded = Vec::new();
        let mut source = io::Cursor::new(input);
        // Borrow the in-memory input so a decoder stopping before EOF cannot
        // silently discard trailing bytes and commit a partial rewrite.
        futures::executor::block_on(
            encoding
                .decoder(&mut source)
                .take(MAX_INPUT as u64 + 1)
                .read_to_end(&mut decoded),
        )
        .map_err(|_| "response decoding failed")?;
        if source.position() != source.get_ref().len() as u64 {
            return Err("incomplete response decoding");
        }
        candidates.apply(&decoded)
    });
    match timeout(PROCESS_TIME, worker).await {
        Ok(Ok(Ok(Some(output)))) => return Ok((single(output.into()), true)),
        Ok(Ok(Ok(None))) => (),
        Ok(Ok(Err(reason))) => log::debug!("Skipping response modifiers: {reason}"),
        Ok(Err(_)) => log::warn!("Response modifier task failed"),
        Err(_) => log::debug!("Response modifier timeout"),
    }
    Ok((single(original), false))
}
