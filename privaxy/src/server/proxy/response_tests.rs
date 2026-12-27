//! Synthetic HTTP origins behind the same proxy service as CONNECT tests.
//! Do not auto-decode at the test client: inspect actual downstream bytes.
use super::*;
use crate::response_filter::MAX_INPUT;
use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder, ZlibEncoder};
use http::{HeaderMap, StatusCode};
use reqwest::Client;

// Each origin serves one request. The connection may never be made when the
// proxy returns a local block page or a redirect resource.
async fn exchange(
    client: &Client,
    request: &str,
    headers: &str,
    bytes: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut lines = request.lines();
    let (method, path) = lines.next().unwrap().split_once(' ').unwrap();
    let mut req = client.request(method.parse().unwrap(), format!("http://{addr}{path}"));
    for line in lines {
        let (name, value) = line.split_once(": ").unwrap();
        req = req.header(name, value);
    }
    let mut payload = format!("HTTP/1.1 {headers}\r\nConnection: close\r\n\r\n").into_bytes();
    payload.extend_from_slice(bytes);
    let _task = Task(tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        read_headers(&mut tcp).await.unwrap();
        tcp.write_all(&payload).await.unwrap();
    }));
    let response = req.send().await.unwrap();
    (
        response.status(),
        response.headers().clone(),
        response.bytes().await.unwrap().to_vec(),
    )
}

async fn encode(coding: &str, bytes: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    match coding {
        "gzip" => GzipEncoder::new(bytes).read_to_end(&mut encoded).await,
        "br" => BrotliEncoder::new(bytes).read_to_end(&mut encoded).await,
        "deflate" => ZlibEncoder::new(bytes).read_to_end(&mut encoded).await,
        _ => return bytes.into(),
    }
    .unwrap();
    encoded
}

#[tokio::test]
async fn modifiers_and_html_have_correct_payload_headers_and_order() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    let client = proxy.client();
    proxy
        .rules(
            r#"/api?$jsonprune=$..[adSlots]
/chain$jsonprune=$..[adSlots]
/chain$replace=/"slots"/"adSlots"/g
/page$replace=/before/after/
/page$replace=/privaxy proxy/broken/g
127.0.0.1###sponsored
/text$replace=/b/c/g
/text$replace=/(a)\/x\,y/b\/$1\,z/g"#,
        )
        .await;
    let input = br#"{"adSlots":[1],"data":{"adSlots":[2],"keep":true}}"#;
    for coding in ["identity", "gzip", "br", "deflate"] {
        let bytes = encode(coding, input).await;
        let headers = format!("201 Created\r\nContent-Type: application/problem+json; charset=UTF-8\r\nContent-Length: {}\r\nContent-Encoding: {coding}\r\nETag: \"old\"\r\nLast-Modified: yesterday\r\nContent-MD5: md5\r\nDigest: digest\r\nContent-Digest: old\r\nRepr-Digest: old\r\nAccept-Ranges: bytes\r\nCache-Control: max-age=99\r\nX-Keep: yes\r\nSet-Cookie: a=b", bytes.len());
        let (status, headers, body) = exchange(&client, "GET /api?q", &headers, &bytes).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body, br#"{"data":{"keep":true}}"#, "{coding}");
        for name in [
            "content-encoding",
            "etag",
            "last-modified",
            "digest",
            "content-md5",
            "content-digest",
            "repr-digest",
            "accept-ranges",
        ] {
            assert!(!headers.contains_key(name), "{name}");
        }
        if let Some(length) = headers.get("content-length") {
            assert_eq!(length, body.len().to_string().as_str());
        }
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-keep"], "yes");
        assert_eq!(headers["set-cookie"], "a=b");
    }
    // Pruning sees keys introduced by substitution, even when the prune
    // rule occurs first in the subscription.
    let (_, _, body) = exchange(
        &client,
        "GET /chain",
        "200 OK\r\nContent-Type: application/json",
        br#"{"slots":[1],"keep":{"slots":[],"x":2}}"#,
    )
    .await;
    assert_eq!(body, br#"{"keep":{"x":2}}"#);
    let (_, _, body) = exchange(
        &client,
        "GET /text",
        "200 OK\r\nContent-Type: text/plain",
        b"a/x,y a/x,y",
    )
    .await;
    assert_eq!(body, b"c/a,z c/a,z");
    let html = encode("gzip", b"<html><head></head><body>before</body></html>").await;
    for path in ["GET /page\nSec-Fetch-Dest: document", "GET /ordinary"] {
        let (_, headers, bytes) = exchange(&client, path, "200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Security-Policy: default-src 'self'\r\nETag: old", &html).await;
        let body = String::from_utf8(bytes).unwrap();
        assert!(body.contains(if path.contains("/page") {
            "<body>after"
        } else {
            "<body>before"
        }));
        assert!(body.contains("<!-- privaxy proxy -->"));
        assert!(body.contains("#sponsored"));
        assert!(headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("'nonce-"));
        assert!(!headers.contains_key("etag") && !headers.contains_key("content-encoding"));
    }
}

#[tokio::test]
async fn policy_exceptions_disabled_exclusions_reload_and_tls() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    let client = proxy.client();
    let text = "200 OK\r\nContent-Type: text/plain";
    let lines = r#"/scoped$domain=site.test,xhr,replace=/old/new/,method=POST
/allow$replace=/old/new/
@@/allow$replace
/deny$replace=/old/new/
@@/deny$replace=/old/new/
/block$replace=/old/new/
/block$other
/resource$redirect=noop.json
/alias$rewrite=noop.json
/alias$replace=/./wrong/g
/bad-ref$1p,replace=/old/first-party/
/blocked-ref$other,1p
/resource$replace=/./wrong/g
/ordinary$other
@@/ordinary$other
/ordinary$replace=/old/new/
/invalid$replace=/o/x/z,other
!#if cap_html_filtering
/conditional$replace=/old/not-supported/
!#else
/conditional$replace=/old/fallback/
!#endif"#;
    proxy.rules(lines).await;
    for (req, expected) in [
        (
            "POST /scoped\nReferer: https://site.test/\nSec-Fetch-Dest: empty",
            "new",
        ),
        (
            "GET /scoped\nReferer: https://site.test/\nSec-Fetch-Dest: empty",
            "old",
        ),
        (
            "POST /scoped\nReferer: https://site.test/\nSec-Fetch-Dest: script",
            "old",
        ),
        (
            "POST /scoped\nReferer: https://other.test/\nSec-Fetch-Dest: empty",
            "old",
        ),
        ("GET /allow", "old"),
        ("GET /deny", "old"),
        ("GET /ordinary", "new"),
        ("GET /resource", "{}"),
        ("GET /alias", "{}"),
        ("GET /bad-ref\nReferer: not a valid URL", "first-party"),
        ("GET /bad-ref\nReferer: https://other.test/", "old"),
        ("GET /invalid", "old"),
        ("GET /conditional", "fallback"),
    ] {
        let (status, _, body) = exchange(&client, req, text, b"old").await;
        assert_eq!(status, StatusCode::OK, "{req}");
        assert_eq!(body, expected.as_bytes(), "{req}");
    }
    assert_eq!(
        exchange(&client, "GET /block", text, b"old").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        exchange(
            &client,
            "GET /blocked-ref\nReferer: ://missing-host",
            text,
            b"old"
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    proxy.disabled.set(false);
    assert_eq!(
        exchange(&client, "GET /block", text, b"old").await.2,
        b"old"
    );
    assert_eq!(
        exchange(&client, "GET /ordinary", text, b"old").await.2,
        b"old"
    );
    proxy.disabled.set(true);
    proxy.rules("*$replace=/old/reloaded/").await;
    assert_eq!(
        exchange(&client, "GET /block", text, b"old").await.2,
        b"reloaded"
    );
    proxy.rules("").await;
    assert_eq!(
        exchange(&client, "GET /block", text, b"old").await.2,
        b"old"
    );

    let excluded = Proxy::start(LocalExclusionStore::new(vec!["127.0.0.1".into()])).await;
    excluded.rules("*$replace=/old/new/").await;
    assert_eq!(
        exchange(&excluded.client(), "GET /ordinary", text, b"old")
            .await
            .2,
        b"old"
    );

    let origin = Origin::start(
        vec![("one.test", origin_config("one.test", true, false))],
        Protocol::Http,
    )
    .await;
    proxy
        .rules("||one.test^$replace=/upstream/rewritten/")
        .await;
    let tls = proxy
        .connect(
            &origin.addr.to_string(),
            client_config(true, true),
            "one.test",
        )
        .await;
    assert_eq!(http_get(tls).await.1, "rewritten:one.test");
}

#[tokio::test]
async fn bypasses_keep_representation_and_conditionals() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    let client = proxy.client();
    proxy
        .rules("/edit$replace=/old/new/\n/json$jsonprune=$..ads")
        .await;
    for coding in ["gzip", "br", "deflate"] {
        let headers = format!(
            "200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: {coding}\r\nETag: original"
        );
        let encoded = encode(coding, b"unchanged").await;
        let mut malformed = encode(coding, b"old").await;
        malformed.extend_from_slice(b"trailing garbage");
        for original in [encoded, malformed] {
            let (_, headers, body) = exchange(&client, "GET /edit", &headers, &original).await;
            assert_eq!(body, original, "{coding}");
            assert_eq!(headers["content-encoding"], coding);
            assert_eq!(headers["etag"], "original");
        }
    }
    for (request, content, input) in [
        ("GET /unmatched", "text/plain", &b"old"[..]),
        ("GET /edit", "text/plain", b"no match"),
        ("GET /edit", "application/octet-stream", b"old"),
        ("GET /edit", "text/plain", b"\xffold"),
        ("GET /edit", "text/plain", b"old\0"),
        ("GET /edit", "text/plain; charset=iso-8859-1", b"old"),
        ("GET /edit", "text/html; charset=utf-16", b"old"),
        (
            "GET /edit",
            "text/plain\r\nCache-Control: private, no-transform",
            b"old",
        ),
        (
            "GET /edit\nCache-Control: no-transform",
            "text/plain",
            b"old",
        ),
        ("GET /edit\nRange: bytes=0-2", "text/html", b"old"),
        (
            "GET /edit",
            "text/html\r\nContent-Range: bytes 0-2/4",
            b"old",
        ),
        (
            "GET /edit",
            "text/html\r\nContent-Disposition: attachment; filename=test",
            b"old",
        ),
        ("GET /edit", "text/html\r\nContent-Encoding: zstd", b"old"),
        (
            "GET /edit",
            "text/plain\r\nContent-Encoding: gzip, br",
            b"old",
        ),
        (
            "GET /edit",
            "text/plain\r\nContent-Encoding: gzip\r\nContent-Encoding: br",
            b"old",
        ),
        (
            "GET /edit",
            "text/plain\r\nContent-Encoding: gzip",
            b"bad gzip old",
        ),
        ("GET /json", "application/json", br#" { "ads": 1, } "#),
        ("GET /json", "application/json", br#" { "noAds": 1 } "#),
        ("GET /json", "text/plain", br#"{"ads":1}"#),
    ] {
        let headers = format!(
            "200 OK\r\nContent-Type: {content}\r\nETag: \"v1\"\r\nContent-Length: {}",
            input.len()
        );
        let (status, headers, body) = exchange(&client, request, &headers, input).await;
        assert_eq!(status, StatusCode::OK, "{request}, {content}");
        assert_eq!(body, input, "{request}, {content}");
        assert_eq!(headers["etag"], "\"v1\"");
        assert_eq!(headers["content-length"], input.len().to_string().as_str());
        let encodings: Vec<_> = content
            .lines()
            .filter_map(|l| l.strip_prefix("Content-Encoding: "))
            .collect();
        assert_eq!(
            headers
                .get_all("content-encoding")
                .iter()
                .collect::<Vec<_>>(),
            encodings
        );
    }
    for (req, status, input) in [
        ("HEAD /edit", "200 OK", &b""[..]),
        ("GET /edit", "204 No Content", b""),
        ("GET /edit", "205 Reset Content", b""),
        ("GET /edit\nIf-None-Match: \"v1\"", "304 Not Modified", b""),
        ("GET /edit", "206 Partial Content", b"old"),
    ] {
        let headers = format!(
            "{status}\r\nContent-Type: text/html\r\nETag: \"v1\"\r\nContent-Encoding: gzip"
        );
        let (code, headers, body) = exchange(&client, req, &headers, input).await;
        assert_eq!(code.as_str(), &status[..3]);
        assert_eq!(headers["etag"], "\"v1\"");
        assert_eq!(headers["content-encoding"], "gzip");
        assert_eq!(body, input);
    }
    for status in ["302 Found", "404 Not Found", "502 Bad Gateway"] {
        let (code, headers, body) = exchange(
            &client,
            "GET /edit",
            &format!("{status}\r\nContent-Type: text/plain\r\nETag: original"),
            b"old",
        )
        .await;
        assert_eq!(code.as_str(), &status[..3]);
        assert_eq!(headers["etag"], "original");
        assert_eq!(body, b"old");
    }
}

#[tokio::test]
async fn size_limits_streaming_replay_and_upstream_errors() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    let client = proxy.client();
    proxy
        .rules("/edit$replace=/old/new/\n/expand$replace=/old/new/\n/expand$replace=/x.*/$&$&$&/")
        .await;
    let text = "200 OK\r\nContent-Type: text/plain\r\nETag: original";
    let mut large = vec![b'x'; MAX_INPUT + 137];
    large[..3].copy_from_slice(b"old");

    // Unknown length crosses the limit in a later chunk. The prefix and
    // crossing chunk must both precede any further bytes.
    let (_, headers, bytes) = exchange(&client, "GET /edit", text, &large).await;
    assert_eq!(bytes, large);
    assert_eq!(headers["etag"], "original");
    let gzip = encode("gzip", &large).await;
    let (_, headers, bytes) = exchange(
        &client,
        "GET /edit",
        &format!("{text}\r\nContent-Encoding: gzip"),
        &gzip,
    )
    .await;
    assert_eq!(headers["content-encoding"], "gzip");
    assert_eq!(bytes, gzip);
    let smaller = &large[..MAX_INPUT - 1];
    let (_, headers, bytes) = exchange(&client, "GET /expand", text, smaller).await;
    assert_eq!(bytes, smaller);
    assert_eq!(headers["etag"], "original");
    let (status, _, body) = exchange(
        &client,
        "GET /edit",
        &format!("{text}\r\nContent-Length: 99"),
        b"old",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.is_empty());

    // The origin will not send the tail until the first bytes arrive through
    // the proxy. A whole-body collector would deadlock here.
    for (path, content, size) in [
        ("/ordinary", "text/plain", 0),
        ("/edit", "text/plain", large.len()),
        ("/edit", "application/octet-stream", 0),
        ("/edit", "text/event-stream", 0),
        ("/edit", "text/plain", 0),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let length = if size == 0 {
            String::new()
        } else {
            format!("Content-Length: {size}\r\n")
        };
        let (release, gate) = tokio::sync::oneshot::channel();
        let origin = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            read_headers(&mut tcp).await.unwrap();
            tcp.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {content}\r\n{length}Connection: close\r\n\r\nold").as_bytes()).await.unwrap();
            gate.await.unwrap();
            tcp.write_all(&vec![b'x'; MAX_INPUT + 134]).await.unwrap();
        });
        // Only the last case is eligible and length-unknown. It must fall
        // back at the buffering deadline, with the same prefix, before EOF.
        let deadline = if path == "/edit" && content == "text/plain" && size == 0 {
            4
        } else {
            1
        };
        let mut response = timeout(Duration::from_secs(deadline), async {
            let mut response = client
                .get(format!("http://{addr}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.chunk().await.unwrap().unwrap(), "old");
            response
        })
        .await
        .expect("stalled waiting for first chunk");
        release.send(()).unwrap();
        let mut result = b"old".to_vec();
        while let Some(chunk) = response.chunk().await.unwrap() {
            result.extend_from_slice(&chunk);
        }
        assert_eq!(result, large);
        origin.await.unwrap();
    }
}
