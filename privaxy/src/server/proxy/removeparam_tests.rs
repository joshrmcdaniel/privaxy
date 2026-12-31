//! Observe what reaches the origin, including the original method and payload.
use super::*;
use crate::proxy::full_body;
use http::{Method, StatusCode};

#[tokio::test]
async fn removeparam_applies_once_and_preserves_request_data() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let base = format!("http://{addr}");
    proxy
        .rules(&format!(
            "/edit?$removeparam=track,xhr\n\
         /edit?keep=$removeparam=keep,xhr\n\
         /edit?track=$xhr,replace=/origin/edited/\n\
         /scoped?$removeparam=key,xhr\n\
         @@/scoped?$removeparam=key,method=POST\n\
         /scoped?$removeparam=/^tag=red blue$/i,xhr\n\
         @@/scoped?keep=$removeparam\n\
         /scoped?extra=$removeparam=extra,xhr\n\
         /clear?$removeparam,xhr\n\
         @@/clear?keep=$removeparam\n\
         /unchanged?$removeparam=/track/g\n\
         /typo?$removeparam=/a**/\n\
         /ads?ids[$xhr\n\
         /login?ids[$removeparam=track\n\
         /auth?$removeparam\n\
         @@/auth?ids[$removeparam\n\
         /ads[$replace=/origin/]/\n\
         /bad[$removeparam=/]/\n\
         /allow/app.js$script\n\
         @@/allow[$removeparam=/]/\n\
         /(track$|foo,removeparam=bar)/$script\n\
         /allowed.js$script\n\
         @@/(allowed.js$)|foo,removeparam,bar/$script\n\
         /(tracker.js|foo[$]price,removeparam=bar)/$script\n\
         /safe$script\n\
         @@/(safe.js|safe[0-9$]price,removeparam,bar)/$script\n\
         /(bracket.js|item[]$]price,removeparam=bar)/$script\n\
         /cart$script\n\
         @@/(cart.js|cart[^]a$]price,removeparam,bar)/$script\n\
         /api?$removeparam=id$xhr\n\
         /other?$removeparam=id$removeparam=track\n\
         /data?$removeparam\n\
         @@/data?$removeparam=id$removeparam\n\
         /callback?$removeparam\n\
         @@/callback?code=$removeparam\n\
         /explicit?$removeparam\n\
         @@||{addr}/explicit?$removeparam,method=POST\n\
         /different?$removeparam\n\
         @@||127.0.0.1:{other_port}/different?$removeparam\n\
         @@^login?code=$removeparam=state,important\n\
         /cb*$removeparam=state,important\n\
         *$removeparam=login\n\
         /signed?$removeparam=/^at_custom=/\n\
         @@/signed?X-Amz-Signature=$removeparam\n\
         /nested?$removeparam=/referrer=appmetrica_tracking_id/\n\
         @@/nested?code=$removeparam",
            other_port = addr.port() - 1,
        ))
        .await;
    let client = proxy.client();
    let (tx, mut requests) = mpsc::unbounded_channel();
    let _origin = Task(tokio::spawn(async move {
        while let Ok((stream, _)) = origin.accept().await {
            let service = service_fn(|req: Request<hyper::body::Incoming>| async {
                let (parts, body) = req.into_parts();
                let body = body.collect().await?.to_bytes();
                tx.send((
                    parts.method,
                    parts.uri.to_string(),
                    body,
                    parts.headers[http::header::AUTHORIZATION].clone(),
                ))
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

    for (path, destination) in [
        ("/ads?ids[]=a&track=1&state=S", "empty"),
        ("/api?$removeparam=id&track=1&state=S", "empty"),
        ("/allow/app.js", "script"),
        ("/track", "script"),
        ("/foo,removeparam=bar", "script"),
        ("/foo$price,removeparam=bar", "script"),
        ("/safe-other.js", "script"),
        ("/bracket.js", "script"),
        ("/item]price,removeparam=bar", "script"),
        ("/cart$price,removeparam,bar", "script"),
        ("/cartaprice,removeparam,bar", "script"),
    ] {
        let blocked = client
            .get(format!("{base}{path}"))
            .header("sec-fetch-dest", destination)
            .header("authorization", "Bearer test-fixture")
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for path in [
        "/ads/app.js",
        "/bad/app.js",
        "/allowed.js",
        "/safe.js",
        "/safe$price,removeparam,bar",
        "/itemaprice,removeparam=bar",
        "/cart.js",
        "/cartxprice,removeparam,bar",
    ] {
        let response = client
            .get(format!("{base}{path}"))
            .header("sec-fetch-dest", "script")
            .header("authorization", "Bearer test-fixture")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.text().await.unwrap(), "origin");
        assert_eq!(requests.recv().await.unwrap().1, path);
    }
    let payload = b"\x00track=in-body&keep=2\xff";
    for (method, before, after, response) in [
        (Method::GET, "/ads[0]?track=1", "/ads[0]?track=1", "]"),
        (Method::GET, "/other?$removeparam=id&track=1&state=S", "/other?$removeparam=id&state=S", "origin"),
        (Method::POST, "/data?$removeparam=id&track=1&state=S", "/data?$removeparam=id&track=1&state=S", "origin"),
        (Method::POST, "/data?other=id&track=1&state=S", "/data", "origin"),
        (Method::GET, "/login?ids[]=a&track=1&state=S", "/login?ids[]=a&state=S", "origin"),
        (Method::POST, "/auth?ids[]=a&track=1&state=S", "/auth?ids[]=a&track=1&state=S", "origin"),
        (Method::POST, "/auth?ids=a&track=1&state=S", "/auth", "origin"),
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
        (
            Method::GET,
            "/scoped?key=a&extra=b&Key=c&tag=Red%20Blue&tag=red+blue&flag&empty=&key=d",
            "/scoped?extra=b&Key=c&tag=red+blue&flag&empty=",
            "origin",
        ),
        (
            Method::POST,
            "/scoped?key=a&TAG=red%20blue&key=b",
            "/scoped?key=a&key=b",
            "origin",
        ),
        (
            Method::GET,
            "/scoped?keep=1&key=a&tag=red%20blue",
            "/scoped?keep=1&key=a&tag=red%20blue",
            "origin",
        ),
        (Method::GET, "/scoped?tag=red%20blue", "/scoped", "origin"),
        (Method::POST, "/clear?key=a&bare&empty=", "/clear", "origin"),
        (
            Method::GET,
            "/clear?keep=1&key=a",
            "/clear?keep=1&key=a",
            "origin",
        ),
        (Method::GET,"/typo?code=K&token=S","/typo?code=K&token=S","origin"),
        (Method::GET,"/callback?code=K&state=S","/callback?code=K&state=S","origin"),
        (Method::GET,"/callback?affijet-click=2&code=K&state=S","/callback","origin"),
        (Method::POST,"/explicit?code=K&state=S","/explicit?code=K&state=S","origin"),
        (Method::GET,"/explicit?code=K&state=S","/explicit","origin"),
        (Method::POST,"/different?code=K&state=S","/different","origin"),
        (Method::POST,"/cb*login?code=K&state=S","/cb*login?code=K&state=S","origin"),
        (Method::POST,"/cb.login?code=K&state=S","/cb.login?code=K","origin"),
        (Method::GET,"/signed?X-Amz-Signature=sample&at_custom=x","/signed?X-Amz-Signature=sample&at_custom=x","origin"),
        (Method::GET,"/signed?at_custom=x&X-Amz-Signature=sample","/signed?X-Amz-Signature=sample","origin"),
        (Method::POST,"/nested?redirect_uri=https%3A%2F%2Fid.test%2F%3Freferrer%3Dappmetrica_tracking_id&state=S","/nested?state=S","origin"),
        (Method::POST,"/nested?code=K&redirect_uri=%3Freferrer%3Dappmetrica_tracking_id","/nested?code=K&redirect_uri=%3Freferrer%3Dappmetrica_tracking_id","origin"),
    ] {
        let data = if method == Method::GET {
            &[][..]
        } else {
            &payload[..]
        };
        let result = client
            .request(method.clone(), format!("{base}{before}"))
            .header("sec-fetch-dest", "empty")
            .header("authorization", "Bearer test-fixture")
            .body(data)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        assert_eq!(result.text().await.unwrap(), response, "{before}");
        let (received_method, url, body, authorization) = timeout(TEST_TIMEOUT, requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received_method, method);
        assert_eq!(url, after);
        assert_eq!(body.as_ref(), data);
        assert_eq!(authorization, "Bearer test-fixture");
    }
}

#[tokio::test]
async fn ipv6_callback_exemptions_and_domain_scopes_reach_the_origin() {
    let listener = match TcpListener::bind("[::1]:0").await {
        Ok(listener) => listener,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
            ) =>
        {
            return
        }
        Err(e) => panic!("IPv6 loopback bind failed: {e}"),
    };
    let port = listener.local_addr().unwrap().port();
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    proxy
        .rules(&format!(
            "/callback?$removeparam\n\
         @@||[::1]:{port}/callback?$removeparam,1p\n\
         /third?$removeparam,3p\n\
         /dest?$removeparam=track,to=[::1]\n\
         /source?$removeparam=track,domain=[::1]\n\
         /internal?$removeparam=track,from=store_app.test"
        ))
        .await;
    let _origin = Task(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let echo = service_fn(|req: Request<hyper::body::Incoming>| async move {
                Ok::<_, hyper::Error>(http::Response::new(full_body(req.uri().to_string())))
            });
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), echo)
                .await
                .unwrap();
        }
    }));
    let short = "[::1]";
    let long = "[0:0:0:0:0:0:0:1]";
    for (dest, source, path, expected) in [
        (short, long, "callback", "/callback?track=1&state=S"),
        (long, short, "callback", "/callback?track=1&state=S"),
        (short, "[::2]", "callback", "/callback"),
        (long, short, "third", "/third?track=1&state=S"),
        (long, "[::2]", "third", "/third"),
        (long, short, "dest", "/dest?state=S"),
        (short, long, "source", "/source?state=S"),
        (short, "Store_App.TEST", "internal", "/internal?state=S"),
    ] {
        // Send the original spelling on the wire, bypassing client URL canonicalization.
        let request = Request::builder()
            .uri(format!("http://{dest}:{port}/{path}?track=1&state=S"))
            .header("host", format!("{dest}:{port}"))
            .header("referer", format!("http://{source}:{port}/"))
            .header("sec-fetch-dest", "empty")
            .body(empty_body())
            .unwrap();
        let tcp = TcpStream::connect(proxy.addr).await.unwrap();
        let (status, target) = send_http_request(tcp, request).await;
        assert_eq!(status, StatusCode::OK, "{target}");
        assert_eq!(target, expected, "{dest} from {source}");
    }
}

#[tokio::test]
async fn removeparam_cannot_forward_a_block_or_a_local_redirect() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    for modifier in ["$removeparam=track", "$removeparam"] {
        proxy
            .rules(&format!(
                "*{modifier},xhr\n/deny?track=$xhr\n/stub?track=$xhr,redirect=noop.json"
            ))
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
}

#[tokio::test]
async fn distinct_url_tokens_cannot_bypass_a_late_script_block() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    proxy.rules("/adsensebase.js$script").await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let padding = (0..260).map(|i| format!("{i:02}*")).collect::<String>();
    let client = proxy.client();
    let send = client
        .get(format!("http://{addr}/{padding}/adsensebase.js"))
        .header("sec-fetch-dest", "script")
        .send();
    tokio::select! {
        _ = origin.accept() => panic!("blocked script reached the origin"),
        result = timeout(TEST_TIMEOUT, send) => {
            assert_eq!(result.unwrap().unwrap().status(), StatusCode::FORBIDDEN);
        }
    }
}

#[tokio::test]
async fn removeparam_preserves_connect_pin_and_tls_identity() {
    let proxy = Proxy::start(LocalExclusionStore::new(vec![])).await;
    for selector in ["track", "/^track=x$/"] {
        proxy
            .rules(&format!("||pinned.test^$removeparam={selector},other"))
            .await;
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
}
