//! Exercise the same local control and proxy contracts with and without web.
#![cfg(unix)]
#[allow(dead_code)]
mod support;

use privaxy::configuration::Configuration;
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    time::Duration,
};
use support::{proxy_client, wait_status, Fixture};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(10);

async fn request(f: &Fixture, op: &str, args: Option<Value>) -> BufReader<UnixStream> {
    let mut stream = UnixStream::connect(f.socket()).await.unwrap();
    let mut body = json!({"version":1, "op":op});
    if let Some(args) = args {
        body["args"] = args;
    }
    stream
        .write_all(format!("{body}\n").as_bytes())
        .await
        .unwrap();
    BufReader::new(stream)
}

async fn frame(stream: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    let n = timeout(WAIT, stream.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0 && line.ends_with('\n'));
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["version"], 1);
    reply
}

async fn call(f: &Fixture, op: &str, args: Option<Value>) -> Value {
    let reply = frame(&mut request(f, op, args).await).await;
    assert_eq!(
        reply["kind"], "ok",
        "{op} failed with {}",
        reply["data"]["code"]
    );
    reply["data"].clone()
}

async fn ready(f: &Fixture, port: u16, headless: bool) {
    timeout(WAIT, async {
        while UnixStream::connect(f.socket()).await.is_err() {
            sleep(Duration::from_millis(20)).await;
        }
        loop {
            let status = call(f, "status", None).await;
            assert_eq!(status["headless"], headless);
            if status["proxy_address"] == format!("127.0.0.1:{port}") {
                assert_eq!(status["proxy_ready"], true);
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("proxy never became ready");
}

async fn must_fail(f: &Fixture, argument: &str, base: &std::path::Path, code: i32) {
    let mut cmd = tokio::process::Command::from(f.command());
    cmd.env("PRIVAXY_BASE_PATH", base).arg(argument);
    let result = timeout(WAIT, cmd.kill_on_drop(true).output())
        .await
        .expect("unexpected daemon startup")
        .unwrap();
    assert_eq!(result.status.code(), Some(code));
    assert!(!result.stderr.is_empty());
}

async fn raw(port: u16, request: &str) -> u16 {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut status = [0; 12];
    timeout(WAIT, tcp.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    std::str::from_utf8(&status[9..]).unwrap().parse().unwrap()
}

async fn direct(port: u16, path: &str, status: u16) -> String {
    let response = Client::builder()
        .no_proxy()
        .timeout(WAIT)
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{port}/{path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), status, "{path}");
    if status == 200 {
        assert_eq!(
            response.headers()["content-type"],
            "application/x-ns-proxy-autoconfig"
        );
        assert_eq!(response.headers()["cache-control"], "no-cache");
    }
    response.text().await.unwrap()
}

async fn socket_checks(f: &Fixture) {
    let path = f.socket();
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    must_fail(f, "--headless", &f.home, 1).await;
    assert_eq!(fs::metadata(&path).unwrap().ino(), metadata.ino());
    for (input, code) in [
        ("{\"version\":1", "truncated"),
        (
            "{\"version\":999,\"op\":\"status\"}\n",
            "unsupported_version",
        ),
        ("{\"version\":1,\"op\":\"not_real\"}\n", "invalid_request"),
    ] {
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(input.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let response = frame(&mut BufReader::new(stream)).await;
        assert_eq!(response["data"]["code"], code);
    }
    // More quiet disconnects than available client slots. No new requests
    // should be necessary to wake these idle subscriptions.
    for _ in 0..24 {
        let mut idle = request(f, "watch_requests", None).await;
        assert_eq!(frame(&mut idle).await["kind"], "ready");
    }
    let mut stream = request(f, "watch_statistics", None).await;
    assert_eq!(frame(&mut stream).await["kind"], "ready");
    assert_eq!(frame(&mut stream).await["kind"], "event");
    assert_eq!(
        call(f, "set_blocking_enabled", Some(json!(false))).await,
        false
    );
    assert_eq!(call(f, "blocking_enabled", None).await, false);
    assert_eq!(
        call(f, "set_blocking_enabled", Some(json!(true))).await,
        true
    );
}

async fn disconnected_catalog_client(f: &Fixture, upstream: TcpListener) {
    // Hold the mock's response open until cancellation closes the upstream.
    let caller = request(f, "catalog_tags", None).await;
    let (mut upstream, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    let mut bytes = [0u8; 1024];
    assert!(
        timeout(WAIT, upstream.read(&mut bytes))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    drop(caller);
    timeout(Duration::from_secs(3), async {
        while upstream.read(&mut bytes).await.unwrap() != 0 {}
    })
    .await
    .expect("catalog call outlived its client");
    assert_eq!(call(f, "status", None).await["proxy_ready"], true);
}

async fn rebind_with_inactive_web_pac(f: &Fixture, web_port: u16) -> u16 {
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let settings = json!({
        "bind_addr":"127.0.0.1", "proxy_port":port, "web_port":web_port, "tls":true
    });
    assert_eq!(
        call(f, "set_network_settings", Some(settings)).await,
        "reload_requested"
    );
    ready(f, port, true).await;
    let status = call(f, "pac_status", None).await;
    assert_eq!(status["enabled"], true);
    assert_eq!(status["configured_mode"], "web");
    assert!(status["active_listener"].is_null() && status["error"].is_string());
    let export = frame(&mut request(f, "export_pac", None).await).await;
    assert_eq!(export["data"]["code"], "invalid");
    let mut settings = call(f, "pac_settings", None).await;
    assert_eq!(settings["pac_direct_fqdns"], json!(["invalid..test"]));
    settings["pac_serve_mode"] = json!("proxy");
    let change = frame(&mut request(f, "set_pac_settings", Some(settings)).await).await;
    assert_eq!(change["data"]["code"], "invalid");
    for path in ["proxy.pac", "wpad.dat"] {
        direct(port, path, 404).await;
    }
    call(f, "set_pac_settings", Some(json!({"pac_enabled":false}))).await;
    port
}

// Exercise an unchanged hosting mode with a new proxy port and a bad rule
// in the same reload. The old destination is no longer a usable fallback.
async fn move_proxy_with_invalid_pac(f: &Fixture, headless: bool) -> u16 {
    let mut cfg = Configuration::read_from_home().await.unwrap();
    let mut valid = call(f, "pac_settings", None).await;
    let old_port = cfg.network.proxy_port;
    assert!(call(f, "export_pac", None)
        .await
        .as_str()
        .unwrap()
        .contains(&format!("PROXY 127.0.0.1:{old_port}")));
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = next.local_addr().unwrap().port();
    cfg.network.proxy_port = port;
    cfg.network.pac_direct_fqdns = vec!["invalid..test".into()];
    cfg.save().await.unwrap();
    drop(next);
    f.signal("-HUP");
    ready(f, port, headless).await;
    let download_port = if headless { port } else { cfg.network.web_port };
    let client = Client::builder().no_proxy().build().unwrap();
    for path in ["proxy.pac", "wpad.dat"] {
        wait_status(
            &client,
            &format!("http://127.0.0.1:{download_port}/{path}"),
            404,
        )
        .await;
    }
    let status = call(f, "pac_status", None).await;
    assert!(status["error"].is_string() && status["active_listener"].is_null());
    assert!(status["advertised_proxy"].is_null());
    let export = frame(&mut request(f, "export_pac", None).await).await;
    assert_eq!(export["data"]["code"], "invalid");

    valid["expected"] = call(f, "pac_settings", None).await;
    call(f, "set_pac_settings", Some(valid)).await;
    let script = call(f, "export_pac", None).await;
    assert!(script
        .as_str()
        .unwrap()
        .contains(&format!("PROXY 127.0.0.1:{port}")));
    assert_eq!(direct(download_port, "proxy.pac", 200).await, script);
    assert_eq!(direct(download_port, "wpad.dat", 200).await, script);
    port
}

async fn pac_checks(f: &Fixture, port: u16) {
    let stats = call(f, "statistics", None).await;
    let mut events = request(f, "watch_requests", None).await;
    assert_eq!(frame(&mut events).await["kind"], "ready");
    direct(port, "wpad.dat", 404).await;
    let export = call(f, "export_pac", None).await;
    assert!(export
        .as_str()
        .unwrap()
        .contains(&format!("PROXY 127.0.0.1:{port}")));
    let before = call(f, "pac_settings", None).await;
    call(f, "set_pac_settings", Some(json!({"pac_enabled":true}))).await;
    let stale = json!({"pac_enabled":false, "expected":before});
    let conflict = frame(&mut request(f, "set_pac_settings", Some(stale)).await).await;
    assert_eq!(conflict["data"]["code"], "conflict");
    assert_eq!(call(f, "pac_settings", None).await["pac_enabled"], true);
    assert!(call(f, "pac_status", None).await["active_listener"].is_null());
    direct(port, "proxy.pac", 404).await;
    let settings = json!({"pac_enabled":true,"pac_serve_mode":"proxy","pac_host_aliases":["router.test"],
        "pac_allowed_clients":["192.0.2.0/24"]});
    call(f, "set_pac_settings", Some(settings)).await;
    direct(port, "proxy.pac", 403).await;
    call(
        f,
        "set_pac_settings",
        Some(json!({"pac_enabled":true,"pac_allowed_clients":["127.0.0.1"]})),
    )
    .await;
    for path in ["proxy.pac", "wpad.dat"] {
        assert_eq!(direct(port, path, 200).await, export);
    }
    // Rejected edits must leave both the stored settings and live policy intact.
    let saved = call(f, "pac_settings", None).await;
    for (args, code) in [
        (
            json!({"pac_enabled":true,"pac_serve_mode":"unknown"}),
            "invalid_request",
        ),
        (
            json!({"pac_enabled":true,"pac_proxy_host":"0.0.0.0:8100"}),
            "invalid",
        ),
        (
            json!({"pac_enabled":true,"pac_direct_fqdns":["*.valid.test", "*..test"]}),
            "invalid",
        ),
        (
            json!({"pac_enabled":false,"pac_direct_fqdns":["invalid..test"]}),
            "invalid",
        ),
        (
            json!({"pac_enabled":false,"pac_allowed_clients":["192.0.2.1/33"]}),
            "invalid",
        ),
    ] {
        let error = frame(&mut request(f, "set_pac_settings", Some(args)).await).await;
        assert_eq!(error["data"]["code"], code);
        assert_eq!(call(f, "pac_settings", None).await, saved);
        assert_eq!(direct(port, "proxy.pac", 200).await, export);
    }
    let ok = format!("GET /wpad.dat HTTP/1.1\r\nHost: router.test:{port}\r\n\r\n");
    assert_eq!(raw(port, &ok).await, 200);
    for header in [
        format!("Host: attacker.test:{port}"),
        format!("Host: [127.0.0.1]:{port}"),
        "Host: router.test:1".into(),
        format!("Host: attacker@router.test:{port}"),
        format!("Host: router.test:{port}\r\nHost: router.test:{port}"),
        format!("Host: router.test:{port}\r\nContent-Length: 1"),
        format!("Host: router.test:{port}\r\nTransfer-Encoding: chunked"),
    ] {
        assert_eq!(
            raw(
                port,
                &format!("GET /proxy.pac HTTP/1.1\r\n{header}\r\n\r\n")
            )
            .await,
            400
        );
    }
    for path in [
        "proxy.pac?x=1",
        "wpad.dat/",
        "api/version",
        "api/settings/ca-certificate",
        "index.html",
    ] {
        direct(port, path, 404).await;
    }
    assert_eq!(raw(port, &ok.replace("GET ", "POST ")).await, 404);
    let absolute = ok.replace("/wpad.dat", &format!("http://127.0.0.1:{port}/wpad.dat"));
    assert_eq!(raw(port, &absolute).await, 400);
    for host in ["127.0.0.1", "router.test"] {
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        assert_eq!(raw(port, &request).await, 400);
    }
    assert_eq!(call(f, "statistics", None).await, stats);
    let history = call(f, "history", Some(json!({}))).await;
    assert!(history["requests"].as_array().unwrap().is_empty());
    call(
        f,
        "set_inclusions",
        Some(json!({"inclusions":["*.test"], "include_only":true})),
    )
    .await;
    let body = direct(port, "wpad.dat", 200).await;
    assert!(body.contains("*.test"));
    call(f, "add_exclusion", Some(json!("exclude.test"))).await;
    assert!(direct(port, "wpad.dat", 200).await.contains("exclude.test"));
    call(
        f,
        "set_inclusions",
        Some(json!({"inclusions":[], "include_only":false})),
    )
    .await;

    // An absolute request to an origin with the same path stays proxy traffic.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = format!("http://{}/wpad.dat", origin.local_addr().unwrap());
    tokio::spawn(async move {
        support::reply(origin.accept().await.unwrap().0, "remote").await;
    });
    let response = proxy_client(port).get(&remote).send().await.unwrap();
    assert_eq!(response.text().await.unwrap(), "remote\n");
    let entry = frame(&mut events).await;
    assert_eq!(entry["data"]["url"], remote);
}

async fn slow_subscriber(f: &Fixture, proxy: &Client) {
    let mut stalled = request(f, "watch_requests", None).await;
    assert_eq!(frame(&mut stalled).await["kind"], "ready");
    // Leave the socket unread until its kernel buffer fills and the bounded
    // request broadcast wraps. Traffic and independent control calls continue.
    let url = format!("http://127.0.0.1:1/blocked.js?{}", "a".repeat(8192));
    timeout(WAIT, async {
        for _ in 0..192 {
            let response = proxy.get(&url).send().await.unwrap();
            assert_eq!(response.status(), 403);
        }
        assert_eq!(call(f, "blocking_enabled", None).await, true);
        for _ in 0..192 {
            let reply = frame(&mut stalled).await;
            if reply["kind"] == "dropped" {
                assert!(reply["data"]["count"].as_u64().unwrap() > 0);
                return;
            }
        }
        panic!("missing dropped-event count");
    })
    .await
    .expect("slow subscriber blocked the proxy");
}

// Install a local script, then use the capability from an actual rewritten
// page. The origin closes after one request, so the proxy must answer the
// userscript request itself, including after a listener reload.
async fn userscript_page(f: &Fixture, proxy: &Client) -> (String, Value) {
    let source = "// ==UserScript==\n// @name Test\n// @match <all_urls>\n// @grant GM_getValue\n// ==/UserScript==\nvoid 0;";
    call(f, "set_userscript_engine", Some(json!({"enabled":true}))).await;
    call(f, "add_userscript", Some(json!({"body":source}))).await;
    let scripts = call(f, "userscripts", None).await;
    let file = scripts["scripts"][0]["file_name"].as_str().unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", origin.local_addr().unwrap());
    tokio::spawn(async move {
        let connection = origin.accept().await.unwrap().0;
        support::reply_with_type(
            connection,
            "text/html",
            "<html><head></head><body></body></html>",
        )
        .await;
    });
    let page = proxy
        .get(&url)
        .header("accept", "text/html")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let (_, data) = page
        .split_once(&format!("{{\"{file}\":"))
        .expect("missing userscript token map");
    let token = serde_json::Deserializer::from_str(data)
        .into_iter::<String>()
        .next()
        .unwrap()
        .unwrap();
    (
        format!("{url}/__privaxy__/gm/read"),
        json!({"script":file,"token":token}),
    )
}

async fn check_https(port: u16, pem: &[u8]) {
    let https = Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
        .tls_certs_only([reqwest::Certificate::from_pem(pem).unwrap()])
        .timeout(WAIT)
        .build()
        .unwrap();
    assert_eq!(
        https
            .get("https://ca.example.test/blocked.js")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
}

async fn headless(f: &mut Fixture, cfg: &mut Configuration) {
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.web_port = busy.local_addr().unwrap().port();
    cfg.network.tls = true;
    cfg.network.tls_key_path = Some(f.home.join("web.key").to_str().unwrap().into());
    cfg.network.tls_cert_path = Some(f.home.join("web.crt").to_str().unwrap().into());
    cfg.network.gui_url = Some("https://admin.example.test".into());
    cfg.network.pac_enabled = true;
    cfg.network.pac_direct_fqdns = vec!["invalid..test".into()];
    cfg.statistics.enabled = true;
    cfg.custom_filters = vec!["/blocked.js".into()];
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cfg.network.proxy_port = port;
    cfg.save().await.unwrap();
    let mut command = f.command();
    let catalog = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", catalog.local_addr().unwrap());
    command.env("HTTPS_PROXY", &url).env("https_proxy", &url);
    // The default socket must be isolated to this instance's base directory.
    command.env_remove("PRIVAXY_CONTROL_SOCKET");
    if cfg!(feature = "web") {
        command.arg("--headless");
    }
    f.launch(&mut command);
    ready(f, port, true).await;
    socket_checks(f).await;
    disconnected_catalog_client(f, catalog).await;
    let port = rebind_with_inactive_web_pac(f, cfg.network.web_port).await;
    pac_checks(f, port).await;
    let pem = cfg.ca.get_ca_certificate().await.unwrap().to_pem().unwrap();
    assert_eq!(
        call(f, "ca_certificate", None)
            .await
            .as_str()
            .unwrap()
            .as_bytes(),
        pem
    );
    check_https(port, &pem).await;
    let other = f.second_ca().await;
    let replacement = other.get_ca_certificate().await.unwrap().to_pem().unwrap();
    call(f, "validate_ca", Some(json!(other))).await;
    assert_eq!(
        call(f, "ca_certificate", None)
            .await
            .as_str()
            .unwrap()
            .as_bytes(),
        pem
    );
    call(f, "replace_ca", Some(json!(other))).await;
    check_https(port, &replacement).await;
    let proxy = proxy_client(port);
    slow_subscriber(f, &proxy).await;
    let (endpoint, authorization) = userscript_page(f, &proxy).await;
    assert_eq!(
        proxy
            .post(&endpoint)
            .json(&authorization)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let error = proxy
        .get("http://127.0.0.1:1/error")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!error.contains("admin.example.test") && !error.contains("Exclude this host"));
    call(f, "set_custom_filters", Some(json!("/updated.js"))).await;
    assert_eq!(
        proxy
            .get("http://127.0.0.1:1/updated.js")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Rebind the proxy while the web port is still occupied. Then release it
    // and keep it available even when another SIGHUP restarts the proxy.
    *cfg = Configuration::read_from_home().await.unwrap();
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = next.local_addr().unwrap().port();
    cfg.custom_filters = vec!["/reloaded.js".into()];
    cfg.save().await.unwrap();
    drop(next);
    f.signal("-HUP");
    ready(f, cfg.network.proxy_port, true).await;
    drop(busy);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    let port = cfg.network.proxy_port;
    wait_status(&proxy_client(port), "http://127.0.0.1:1/reloaded.js", 403).await;
    assert_eq!(
        call(f, "ca_certificate", None)
            .await
            .as_str()
            .unwrap()
            .as_bytes(),
        replacement
    );
    assert_eq!(
        proxy_client(port)
            .post(&endpoint)
            .json(&authorization)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let last = direct(port, "proxy.pac", 200).await;
    assert!(last.contains(&format!("PROXY 127.0.0.1:{port}")));
    cfg.network.pac_proxy_host = Some("0.0.0.0:8100".into());
    cfg.save().await.unwrap();
    f.signal("-HUP");
    timeout(WAIT, async {
        while call(f, "pac_status", None).await["error"].is_null() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let direct_client = Client::builder().no_proxy().build().unwrap();
    wait_status(
        &direct_client,
        &format!("http://127.0.0.1:{port}/proxy.pac"),
        200,
    )
    .await;
    assert_eq!(direct(port, "proxy.pac", 200).await, last);
    assert!(TcpListener::bind(("127.0.0.1", cfg.network.web_port))
        .await
        .is_ok());
    assert!(!f.home.join("web.key").exists() && !f.home.join("web.crt").exists());
    // A settings form sends the rejected destination back when toggling off.
    let mut settings = call(f, "pac_settings", None).await;
    settings["pac_enabled"] = json!(false);
    call(f, "set_pac_settings", Some(settings.clone())).await;
    for path in ["proxy.pac", "wpad.dat"] {
        direct(port, path, 404).await;
    }
    let status = call(f, "pac_status", None).await;
    assert_eq!(status["enabled"], false);
    assert!(status["active_listener"].is_null() && status["error"].is_string());
    call(f, "set_pac_settings", Some(settings.clone())).await;
    assert_eq!(call(f, "pac_settings", None).await, settings);
    let export = frame(&mut request(f, "export_pac", None).await).await;
    assert_eq!(export["data"]["code"], "invalid");
    settings["pac_enabled"] = json!(true);
    let enable = frame(&mut request(f, "set_pac_settings", Some(settings)).await).await;
    assert_eq!(enable["data"]["code"], "invalid");
    direct(port, "proxy.pac", 404).await;
    // Recover, then move the proxy while an invalid edit switches PAC to web.
    call(f, "set_pac_settings", Some(json!({"pac_enabled":false}))).await;
    assert_eq!(call(f, "export_pac", None).await, last);
    call(f, "set_pac_settings", Some(json!({"pac_enabled":true}))).await;
    assert_eq!(direct(port, "proxy.pac", 200).await, last);
    move_proxy_with_invalid_pac(f, true).await;
    *cfg = Configuration::read_from_home().await.unwrap();
    cfg.network.pac_serve_mode = privaxy::configuration::PacServeMode::Web;
    cfg.network.pac_direct_fqdns = vec!["invalid..test".into()];
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = next.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    drop(next);
    f.signal("-HUP");
    ready(f, cfg.network.proxy_port, true).await;
    let status = call(f, "pac_status", None).await;
    assert_eq!(status["configured_mode"], "web");
    assert!(status["active_listener"].is_null() && status["error"].is_string());
    assert!(status["advertised_proxy"].is_null());
    direct(cfg.network.proxy_port, "proxy.pac", 404).await;
    let export = frame(&mut request(f, "export_pac", None).await).await;
    assert_eq!(export["data"]["code"], "invalid");
    // A further network edit must work even before the rule is corrected.
    let port = rebind_with_inactive_web_pac(f, cfg.network.web_port).await;
    *cfg = Configuration::read_from_home().await.unwrap();
    assert_eq!(call(f, "reload", None).await, "reload_requested");
    wait_status(&proxy_client(port), "http://127.0.0.1:1/reloaded.js", 403).await;
    assert_eq!(call(f, "status", None).await["headless"], true);
    f.stop().await;
    assert!(!f.socket().exists());
}

#[tokio::test]
async fn private_control_and_proxy_only_daemon() {
    let (mut f, mut cfg) = Fixture::new().await;
    let empty = f.home.join("empty");
    fs::create_dir(&empty).unwrap();
    for typo in ["--headles", "statuz"] {
        must_fail(&f, typo, &empty, 2).await;
    }
    must_fail(&f, "status", &empty, 3).await;
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    let socket = f.socket();
    let dir = socket.parent().unwrap();
    assert!(!dir.exists());
    fs::create_dir(dir).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    must_fail(&f, "--headless", &f.home, 1).await;
    assert!(!socket.exists());
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&socket, "preserve").unwrap();
    must_fail(&f, "--headless", &f.home, 1).await;
    assert_eq!(fs::read_to_string(&socket).unwrap(), "preserve");
    fs::remove_file(&socket).unwrap();
    std::os::unix::fs::symlink(&empty, &socket).unwrap();
    must_fail(&f, "--headless", &f.home, 1).await;
    assert!(socket.is_symlink());
    fs::remove_file(&socket).unwrap();
    // A fatal first proxy bind is visible to the service manager.
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = occupied.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    must_fail(&f, "--headless", &f.home, 1).await;
    assert!(!socket.exists());
    drop(occupied);
    // Leave a stale socket after dropping its listener.
    drop(UnixListener::bind(&socket).unwrap());
    headless(&mut f, &mut cfg).await;

    // Explicit group administration requires a matching non-writable directory.
    let gid = fs::metadata(dir).unwrap().gid();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o710)).unwrap();
    f.launch(
        f.command()
            .arg("--headless")
            .env("PRIVAXY_CONTROL_GID", gid.to_string()),
    );
    ready(&f, cfg.network.proxy_port, true).await;
    let meta = fs::metadata(&socket).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o660);
    assert_eq!(meta.gid(), gid);
    #[cfg(feature = "web")]
    {
        // A standard start without the group must still detect the collision.
        let result = timeout(
            WAIT,
            tokio::process::Command::from(f.command())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(call(&f, "status", None).await["headless"], true);
    }
    // Shutdown must leave a different file that replaced the socket intact.
    fs::remove_file(&socket).unwrap();
    fs::write(&socket, "replacement").unwrap();
    f.stop().await;
    assert_eq!(fs::read_to_string(&socket).unwrap(), "replacement");
    fs::remove_file(&socket).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();

    #[cfg(feature = "web")]
    {
        let mut cfg = Configuration::read_from_home().await.unwrap();
        cfg.network.tls = false;
        // Web hosting must preserve saved subdomain rules and the advertised endpoint.
        cfg.network.pac_enabled = true;
        cfg.network.pac_serve_mode = privaxy::configuration::PacServeMode::Web;
        cfg.network.pac_proxy_host = Some("relay.test:3128".into());
        cfg.network.pac_direct_fqdns = vec!["*.wildcard.test".into(), ".suffix.test".into()];
        f.start(&mut cfg).await;
        ready(&f, cfg.network.proxy_port, false).await;
        let script = direct(cfg.network.web_port, "proxy.pac", 200).await;
        assert!(script.contains("PROXY relay.test:3128"));
        assert_eq!(direct(cfg.network.web_port, "wpad.dat", 200).await, script);
        assert_eq!(call(&f, "export_pac", None).await, script);
        assert_eq!(
            call(&f, "pac_settings", None).await["pac_direct_fqdns"],
            json!(["*.wildcard.test", ".suffix.test"])
        );
        call(
            &f,
            "set_pac_settings",
            Some(json!({"pac_enabled":true,"pac_serve_mode":"web"})),
        )
        .await;
        let port = move_proxy_with_invalid_pac(&f, false).await;
        let proxy = proxy_client(port);
        let published = direct(cfg.network.web_port, "wpad.dat", 200).await;
        direct(port, "proxy.pac", 404).await;
        // A rejected PAC update may retain the last good script for export,
        // but must not move its public URL to a different web listener.
        cfg = Configuration::read_from_home().await.unwrap();
        cfg.network.web_port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cfg.network.pac_serve_mode = privaxy::configuration::PacServeMode::Proxy;
        cfg.network.pac_allowed_clients = vec!["invalid".into()];
        cfg.save().await.unwrap();
        f.signal("-HUP");
        let web = Client::builder().no_proxy().build().unwrap();
        wait_status(
            &web,
            &format!("http://127.0.0.1:{}/", cfg.network.web_port),
            200,
        )
        .await;
        direct(cfg.network.web_port, "wpad.dat", 404).await;
        let status = call(&f, "pac_status", None).await;
        assert!(status["active_listener"].is_null() && status["error"].is_string());
        assert_eq!(call(&f, "export_pac", None).await, published);
        call(
            &f,
            "set_pac_settings",
            Some(json!({"pac_enabled":true,"pac_serve_mode":"proxy","pac_allowed_clients":["127.0.0.1"]})),
        )
        .await;
        direct(cfg.network.web_port, "proxy.pac", 404).await;
        assert_eq!(
            direct(cfg.network.proxy_port, "proxy.pac", 200).await,
            published
        );
        call(&f, "set_custom_filters", Some(json!("/standard.js"))).await;
        wait_status(&proxy, "http://127.0.0.1:1/standard.js", 403).await;
        f.stop().await;

        // An unavailable directory is non-fatal for a web-managed daemon.
        f.launch(f.command().env(
            "PRIVAXY_CONTROL_SOCKET",
            f.home.join("missing/sub/control.sock"),
        ));
        let direct = Client::builder().no_proxy().build().unwrap();
        wait_status(
            &direct,
            &format!("http://127.0.0.1:{}/", cfg.network.web_port),
            200,
        )
        .await;
        wait_status(
            &proxy_client(cfg.network.proxy_port),
            "http://127.0.0.1:1/standard.js",
            403,
        )
        .await;
        assert!(!socket.exists());
        f.stop().await;
        assert!(fs::read_to_string(f.home.join("server.log"))
            .unwrap()
            .contains("Continuing without local control"));

        // A valid configuration directory can exceed the Unix socket path
        // limit even when the operator has not chosen a socket path.
        let long = f.home.join("x".repeat(112));
        fs::create_dir(&long).unwrap();
        fs::copy(f.home.join("config"), long.join("config")).unwrap();
        f.launch(
            f.command()
                .env("PRIVAXY_BASE_PATH", &long)
                .env_remove("PRIVAXY_CONTROL_SOCKET"),
        );
        wait_status(
            &direct,
            &format!("http://127.0.0.1:{}/", cfg.network.web_port),
            200,
        )
        .await;
        f.stop().await;
        assert!(fs::read_to_string(f.home.join("server.log"))
            .unwrap()
            .contains("PRIVAXY_CONTROL_SOCKET"));
    }
}
