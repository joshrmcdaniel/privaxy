//! Run the server and its real updater in isolation, including a Unix reload.
#![cfg(unix)]

use adblock::filters::response::MAX_RESPONSE_RULES;
use privaxy::configuration::{generate_random_hex, Configuration, Filter, FilterGroup};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::{sleep, timeout},
};

struct Fixture {
    home: PathBuf,
    server: Option<Child>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.server {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}

#[tokio::test]
async fn subscription_refresh_toggle_custom_filters_and_sighup() {
    // This integration test has its own process. Set the home before asking
    // Privaxy to generate the temporary CA, passwords or any configuration.
    let home = std::env::temp_dir().join(format!("privaxy-reload-{}", generate_random_hex(16)));
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let mut fixture = Fixture { home, server: None };
    std::env::set_var("PRIVAXY_BASE_PATH", &fixture.home);
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = Configuration::read_from_home().await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", origin.local_addr().unwrap());
    // A subscription can prune a key but cannot introduce a substitution.
    let (changes, current) = tokio::sync::watch::channel(
        "/api?$replace=/old/untrusted/\n/api?$jsonprune=$..ads".to_owned(),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = origin.accept().await {
            let mut stream = BufReader::new(tcp);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let (mime, body) = if line.starts_with("GET /list ") {
                ("text/plain", current.borrow().clone())
            } else {
                (
                    "application/json",
                    r#"{"ads":1,"sponsor":2,"label":"old"}"#.to_owned(),
                )
            };
            while line != "\r\n" {
                line.clear();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
            }
            let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nConnection: close\r\n\r\n{body}").as_bytes()).await;
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}/api", web.local_addr().unwrap());
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://{}", proxy.local_addr().unwrap())).unwrap())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    cfg.network.bind_addr = "127.0.0.1".into();
    cfg.network.proxy_port = proxy.local_addr().unwrap().port();
    cfg.network.web_port = web.local_addr().unwrap().port();
    cfg.auth.username = Some("fixture".into());
    cfg.auth.password_hash = Some(generate_random_hex(32));
    cfg.filters = vec![Filter {
        enabled: true,
        title: "local".into(),
        group: FilterGroup::Ads,
        file_name: "local.txt".into(),
        url: format!("{url}/list").parse().unwrap(),
    }];
    cfg.save().await.unwrap();
    drop((proxy, web));
    fixture.server = Some(
        Command::new(env!("CARGO_BIN_EXE_privaxy"))
            .env("PRIVAXY_IP_ADDRESS", "127.0.0.1")
            .env("PRIVAXY_FILTER_PATH", "filters")
            .env("PRIVAXY_USERSCRIPT_PATH", "userscripts")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .spawn()
            .unwrap(),
    );

    let check = async |expected: &str| {
        timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(response) = client.get(format!("{url}/api?q")).send().await {
                    if response.text().await.as_deref().ok() == Some(expected) {
                        return;
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("proxy never returned {expected}"));
    };
    check(r#"{"sponsor":2,"label":"old"}"#).await;
    let admin = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let status_url = format!("{api}/filters/status");
    assert_eq!(
        admin.get(&status_url).send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let check_status = async |disabled: &[&str]| {
        let response = admin
            .get(&status_url)
            .header("X-Api-Key", &cfg.auth.api_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({
                "response_rule_limit": MAX_RESPONSE_RULES,
                "disabled_response_modifiers": disabled,
            })
        );
    };
    let refresh = async |contents: String| {
        changes.send(contents).unwrap();
        admin
            .post(format!("{api}/filters/refresh"))
            .header("X-Api-Key", &cfg.auth.api_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    };
    check_status(&[]).await;
    admin
        .put(format!("{api}/custom-filters"))
        .header("X-Api-Key", &cfg.auth.api_key)
        .json("/api?$replace=/old/new/")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    check(r#"{"sponsor":2,"label":"new"}"#).await;
    // At the limit pruning works. One more exception on an unrelated site
    // disables pruning globally but leaves the custom substitution in place.
    let mut rules = String::from("/api?$jsonprune=$..sponsor");
    for i in 1..MAX_RESPONSE_RULES {
        rules.push_str(&format!("\n||unrelated{i}.test^$jsonprune=$..ads"));
    }
    refresh(rules.clone()).await;
    check(r#"{"ads":1,"label":"new"}"#).await;
    check_status(&[]).await;
    rules.push_str("\n@@||unrelated.test^$jsonprune");
    refresh(rules).await;
    check(r#"{"ads":1,"sponsor":2,"label":"new"}"#).await;
    check_status(&["$jsonprune"]).await;

    // An ordinary list can suppress the trusted custom substitution by value.
    refresh("/api?$jsonprune=$..sponsor\n@@/api?$replace=/old/new/".into()).await;
    check(r#"{"ads":1,"label":"old"}"#).await;
    check_status(&[]).await;
    admin
        .put(format!("{api}/filters"))
        .header("X-Api-Key", &cfg.auth.api_key)
        .json(&serde_json::json!([{"enabled":false, "file_name":"local.txt"}]))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    check(r#"{"ads":1,"sponsor":2,"label":"new"}"#).await;

    // Restore the enabled subscription and edit the custom filter on disk.
    cfg.custom_filters = vec!["/api?$replace=/old/reloaded/".into()];
    cfg.save().await.unwrap();
    assert!(Command::new("kill")
        .arg("-HUP")
        .arg(fixture.server.as_ref().unwrap().id().to_string())
        .status()
        .unwrap()
        .success());
    check(r#"{"ads":1,"label":"reloaded"}"#).await;
    check_status(&[]).await;
}
