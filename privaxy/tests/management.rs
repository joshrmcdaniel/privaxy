//! Real management requests, with a slow download spanning edits and a reload.
#![cfg(all(unix, feature = "web"))]
mod support;

use privaxy::configuration::Configuration;
use serde_json::{json, Value};
use std::time::Duration;
use support::{wait_status, Fixture};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[tokio::test]
async fn management_edits_survive_in_flight_downloads_and_reload() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    cfg.exclusions.clear();
    cfg.custom_filters = vec!["/blocked.js".into()];
    let proxy = fixture.start(&mut cfg).await;
    let web = format!("http://127.0.0.1:{}", cfg.network.web_port);
    let api = format!("{web}/api");
    let admin = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let key = &cfg.auth.api_key;
    let put = async |path: &str, body: Value| {
        admin
            .put(format!("{api}/{path}"))
            .header("X-Api-Key", key)
            .json(&body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
    };
    let get = async |path: &str| {
        admin
            .get(format!("{api}/{path}"))
            .header("X-Api-Key", key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let blocked = "http://127.0.0.1:1/blocked.js";
    wait_status(&proxy, blocked, 403).await;
    for enabled in [false, true] {
        assert_eq!(put("blocking-enabled", json!(enabled)).await.status(), 204);
        assert_eq!(get("blocking-enabled").await, enabled);
        assert_eq!(
            proxy.get(blocked).send().await.unwrap().status() == 403,
            enabled
        );
    }

    // An idle, reusable connection closes on a listener restart. Consume the
    // whole first response so a second response cannot be mistaken for it.
    let mut connection = BufReader::new(
        TcpStream::connect(("127.0.0.1", cfg.network.proxy_port))
            .await
            .unwrap(),
    );
    for level in ["debug", "info"] {
        connection
            .write_all(format!("GET {blocked} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        connection.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("HTTP/1.1 403"));
        let mut length = None;
        loop {
            line.clear();
            assert_ne!(connection.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = Some(n.trim().parse::<usize>().unwrap());
            }
        }
        connection
            .read_exact(&mut vec![0; length.unwrap()])
            .await
            .unwrap();
        assert_eq!(
            put("settings/debug", json!({"log_level":level}))
                .await
                .status(),
            204
        );
    }
    drop(connection);

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/list", origin.local_addr().unwrap());
    let list = json!({"enabled":true,"title":"Fixture","group":"Ads","url":url});
    let add = tokio::spawn(
        admin
            .post(format!("{api}/filters"))
            .header("X-Api-Key", key)
            .json(&list)
            .send(),
    );
    let (mut download, _) = timeout(Duration::from_secs(5), origin.accept())
        .await
        .unwrap()
        .unwrap();
    // Both POSTs pass their initial duplicate check. Only the winner may
    // publish a cached list, even when the other request completes later.
    let duplicate = tokio::spawn(
        admin
            .post(format!("{api}/filters"))
            .header("X-Api-Key", key)
            .json(&list)
            .send(),
    );
    let (mut later, _) = timeout(Duration::from_secs(5), origin.accept())
        .await
        .unwrap()
        .unwrap();

    let add_exclusion = async |host: &str| {
        let response = admin
            .post(format!("{api}/exclusions/add"))
            .header("X-Api-Key", key)
            .json(&host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.json::<Value>().await.unwrap()["added"]
            .as_bool()
            .unwrap()
    };
    let (first, second, third) = tokio::join!(
        add_exclusion("one.test"),
        add_exclusion("two.test"),
        add_exclusion(" one.test ")
    );
    assert!(second);
    assert_ne!(first, third);
    assert_eq!(get("exclusions").await, "one.test\ntwo.test");
    fixture.signal("-HUP");
    download.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n/new-rule.js\n").await.unwrap();
    download.shutdown().await.unwrap();
    assert_eq!(add.await.unwrap().unwrap().status(), 201);
    later.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n/duplicate.js\n").await.unwrap();
    later.shutdown().await.unwrap();
    assert_eq!(duplicate.await.unwrap().unwrap().status(), 409);
    wait_status(&admin, &web, 200).await;
    wait_status(&proxy, "http://127.0.0.1:1/new-rule.js", 403).await;
    let saved = Configuration::read_from_home().await.unwrap();
    assert_eq!(saved.filters.len(), 1);
    let cache = std::fs::read_to_string(
        fixture
            .home
            .join("filters")
            .join(&saved.filters[0].file_name),
    )
    .unwrap();
    assert!(cache.contains("/new-rule.js"));
    assert!(!cache.contains("/duplicate.js"));
    assert_eq!(get("exclusions").await, "one.test\ntwo.test");
    // The status batch and a concurrent, unrelated save must both persist.
    let file = &saved.filters[0].file_name;
    let (toggle, added) = tokio::join!(
        put("filters", json!([{"file_name":file,"enabled":false}])),
        add_exclusion("three.test"),
    );
    assert_eq!(toggle.status(), 202);
    assert!(added);
    let saved = Configuration::read_from_home().await.unwrap();
    assert!(!saved.filters[0].enabled);
    assert!(saved.exclusions.contains("three.test"));
    fixture.stop().await;
}
