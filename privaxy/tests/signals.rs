//! Check reload and shutdown through the real Unix signal handlers.
#![cfg(all(unix, feature = "web"))]

mod support;

use privaxy::statistics::history::{HistoryQuery, HistoryStore};
use std::{fs, time::Duration};
use support::{proxy_client, wait_status, Fixture};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn keep_alive(port: u16, url: &str, status: &[u8; 12]) -> TcpStream {
    let mut connection = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    connection.write_all(request.as_bytes()).await.unwrap();
    let mut response = [0; 12];
    timeout(Duration::from_secs(5), connection.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, status);
    connection
}

#[tokio::test]
async fn reload_keeps_last_good_settings_rebinds_and_flushes_on_term() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    cfg.statistics.enabled = true;
    cfg.custom_filters = vec!["/original.js".into()];
    let proxy = fixture.start(&mut cfg).await;
    let old_web = ("127.0.0.1", cfg.network.web_port);
    let old_proxy = ("127.0.0.1", cfg.network.proxy_port);
    let original = "http://127.0.0.1:1/original.js";
    wait_status(&proxy, original, 403).await;

    // A live API save can be newer than the last listener configuration.
    // A broken hand edit must not roll back the client's privacy exclusion.
    let direct = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut excluded = cfg.statistics.clone();
    excluded.excluded_clients.push("127.0.0.1".parse().unwrap());
    direct
        .put(format!(
            "http://127.0.0.1:{}/api/settings/statistics",
            old_web.1
        ))
        .header("X-Api-Key", &cfg.auth.api_key)
        .json(&excluded)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Draining both old listeners closes their keep-alive connections.
    let web = keep_alive(old_web.1, "/", b"HTTP/1.1 200").await;
    let proxy = keep_alive(old_proxy.1, original, b"HTTP/1.1 403").await;
    fs::write(fixture.home.join("config"), "[broken").unwrap();
    fixture.signal("-HUP");
    for mut connection in [web, proxy] {
        timeout(
            Duration::from_secs(10),
            connection.read_to_end(&mut Vec::new()),
        )
        .await
        .unwrap()
        .unwrap();
    }
    wait_status(&direct, &format!("http://127.0.0.1:{}/", old_web.1), 200).await;
    wait_status(&proxy_client(old_proxy.1), original, 403).await;

    let new_web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.web_port = new_web.local_addr().unwrap().port();
    cfg.network.proxy_port = new_proxy.local_addr().unwrap().port();
    cfg.network.tls = true;
    cfg.network.tls_cert_path = Some(fixture.home.join("web.crt").to_string_lossy().into_owned());
    cfg.network.tls_key_path = Some(fixture.home.join("web.key").to_string_lossy().into_owned());
    cfg.custom_filters = vec!["/reloaded.js".into()];
    cfg.save().await.unwrap();
    drop((new_web, new_proxy));
    fixture.signal("-HUP");
    let ca = cfg.ca.get_ca_certificate().await.unwrap().to_der().unwrap();
    let https = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .tls_certs_only([reqwest::Certificate::from_der(&ca).unwrap()])
        .build()
        .unwrap();
    let web = format!("https://127.0.0.1:{}/", cfg.network.web_port);
    let reloaded = "http://127.0.0.1:1/reloaded.js";
    wait_status(&https, &web, 200).await;
    wait_status(&proxy_client(cfg.network.proxy_port), reloaded, 403).await;
    assert!(TcpStream::connect(old_web).await.is_err());
    assert!(TcpStream::connect(old_proxy).await.is_err());

    // An incomplete key replacement must not take down the proxy or
    // downgrade the HTTPS listener. Rebind the proxy to observe this reload.
    fs::write(fixture.home.join("web.key"), "incomplete").unwrap();
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = next.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    drop(next);
    fixture.signal("-HUP");
    wait_status(&proxy_client(cfg.network.proxy_port), reloaded, 403).await;
    wait_status(&https, &web, 200).await;

    // No history query before shutdown. Such a query would flush the queue.
    fixture.stop().await;
    let history = HistoryStore::start(fixture.home.join("statistics.redb"), cfg.statistics).await;
    let snapshot = history.query(HistoryQuery::default()).await.unwrap();
    // Only the first request and the two after restoring the configuration.
    assert_eq!(snapshot.totals.blocked_requests, 3);
    history.shutdown().await.unwrap();
}
