//! Observe what reaches the origin, including the original method and payload.
use super::*;
use crate::proxy::full_body;
use http::{Method, StatusCode};

#[tokio::test]
async fn removeparam_applies_once_and_preserves_request_data() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    proxy
        .rules(
            "/edit?$removeparam=track,xhr\n\
         /edit?keep=$removeparam=keep,xhr\n\
         /edit?track=$xhr,replace=/origin/edited/",
        )
        .await;
    let client = proxy.client();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", origin.local_addr().unwrap());
    let (tx, mut requests) = mpsc::unbounded_channel();
    let _origin = Task(tokio::spawn(async move {
        while let Ok((stream, _)) = origin.accept().await {
            let service = service_fn(|req: Request<hyper::body::Incoming>| async {
                let (parts, body) = req.into_parts();
                let body = body.collect().await?.to_bytes();
                tx.send((parts.method, parts.uri.to_string(), body))
                    .unwrap();
                Ok::<_, hyper::Error>(
                    http::Response::builder()
                        .header("content-type", "text/plain")
                        .body(full_body("origin"))
                        .unwrap(),
                )
            });
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    }));

    let payload = b"\x00track=in-body&keep=2\xff";
    for (method, before, after, response) in [
        (
            Method::GET,
            "/edit?track=1&keep=A%2FB+z&track=2&keep=3",
            "/edit?keep=A%2FB+z&keep=3",
            "edited",
        ),
        (Method::POST, "/edit?track=only", "/edit", "edited"),
        (
            Method::PUT,
            "/edit?flag&track=x&empty=",
            "/edit?flag&empty=",
            "origin",
        ),
        (
            Method::GET,
            "/unchanged?track=1&keep=2",
            "/unchanged?track=1&keep=2",
            "origin",
        ),
        (
            Method::POST,
            "/edit?track=&track",
            "/edit?track=&track",
            "edited",
        ),
        (Method::GET, "/edit", "/edit", "origin"),
    ] {
        let data = if method == Method::GET {
            &[][..]
        } else {
            &payload[..]
        };
        let result = client
            .request(method.clone(), format!("{base}{before}"))
            .header("sec-fetch-dest", "empty")
            .body(data)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(result.text().await.unwrap(), response, "{before}");
        let (received_method, url, body) = timeout(TEST_TIMEOUT, requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received_method, method);
        assert_eq!(url, after);
        assert_eq!(body.as_ref(), data);
    }
}

#[tokio::test]
async fn removeparam_cannot_forward_a_block_or_a_local_redirect() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    proxy
        .rules("*$removeparam=track,xhr\n/deny?track=$xhr\n/stub?track=$xhr,redirect=noop.json")
        .await;
    let client = proxy.client();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (path, status) in [("deny", StatusCode::FORBIDDEN), ("stub", StatusCode::OK)] {
        let result = client
            .get(format!(
                "http://{}/{path}?track=x",
                origin.local_addr().unwrap()
            ))
            .header("sec-fetch-dest", "empty")
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), status);
        if path == "stub" {
            assert_eq!(result.text().await.unwrap(), "{}");
        }
    }
    assert!(timeout(Duration::from_millis(100), origin.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn removeparam_preserves_connect_pin_and_tls_identity() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    proxy.rules("||pinned.test^$removeparam=track,other").await;
    let mut origin = Origin::start(
        vec![("pinned.test", origin_config("pinned.test", true, false))],
        Protocol::Http,
    )
    .await;
    let tls = proxy
        .connect(
            &origin.addr.to_string(),
            client_config(true, true),
            "pinned.test",
        )
        .await;
    let (status, body) = http_request(
        tls,
        "https://unrelated.invalid:1234/test?track=x&keep=y",
        "text/plain",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (sni, request) = origin.request().await;
    assert_eq!(sni.as_deref(), Some("pinned.test"));
    assert!(request.starts_with(b"GET /test?keep=y HTTP/1.1"));
    assert!(String::from_utf8(request)
        .unwrap()
        .contains(&format!("host: pinned.test:{}\r\n", origin.addr.port())));
}
