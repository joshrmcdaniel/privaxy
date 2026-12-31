//! Run the server and its real updater in isolation, including a Unix reload.
#![cfg(all(unix, feature = "web"))]

mod support;

use adblock::filters::response::MAX_RESPONSE_RULES;
use privaxy::configuration::{Filter, FilterGroup};
use std::time::Duration;
use support::Fixture;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::{sleep, timeout},
};

#[tokio::test]
async fn subscription_refresh_toggle_custom_filters_and_sighup() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", origin.local_addr().unwrap());
    // A subscription can prune a key but cannot introduce a substitution.
    let (changes, current) = tokio::sync::watch::channel(
        "/api?$replace=/old/untrusted/\n/api?$jsonprune=$..ads\n/echo?$removeparam=/^tag=/,xhr"
            .to_owned(),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = origin.accept().await {
            let mut stream = BufReader::new(tcp);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let (mime, body) = if line.starts_with("GET /list ") {
                ("text/plain", current.borrow().clone())
            } else if line.starts_with("GET /echo") {
                (
                    "text/plain",
                    line.split_ascii_whitespace().nth(1).unwrap().to_owned(),
                )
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
    cfg.filters = vec![Filter {
        enabled: true,
        title: "local".into(),
        group: FilterGroup::Ads,
        file_name: "local.txt".into(),
        url: format!("{url}/list").parse().unwrap(),
    }];
    let client = fixture.start(&mut cfg).await;
    let api = format!("http://127.0.0.1:{}/api", cfg.network.web_port);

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
    let check_query = async |expected: &str| {
        let response = client
            .get(format!("{url}/echo?tag=a&keep=b"))
            .header("sec-fetch-dest", "empty")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(response.text().await.unwrap(), expected);
    };
    check(r#"{"sponsor":2,"label":"old"}"#).await;
    check_query("/echo?keep=b").await;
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
    // Fill the regex allowance so the later custom regex has to take
    // precedence over an actual subscription action on reload.
    let mut subscription = String::from(
        "/api?$jsonprune=$..sponsor\n@@/api?$replace=/old/new/\n/echo?$removeparam=/^tag=/,xhr",
    );
    for n in 0..127 {
        subscription.push_str(&format!("\n/other?$removeparam=/^remote{n}=/"));
    }
    refresh(subscription).await;
    check(r#"{"ads":1,"label":"old"}"#).await;
    check_query("/echo?keep=b").await;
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
    check_query("/echo?tag=a&keep=b").await;

    // Restore the enabled subscription and edit the custom filter on disk.
    cfg.custom_filters = vec![
        "/api?$replace=/old/reloaded/".into(),
        "/api?$urlskip=1".into(),
        "@@/echo?$removeparam=/^tag=/,xhr".into(),
        "/echo?$removeparam=/^keep=/,xhr".into(),
    ];
    cfg.save().await.unwrap();
    fixture.signal("-HUP");
    check(r#"{"ads":1,"label":"reloaded"}"#).await;
    check_query("/echo?tag=a").await;
    check_status(&[]).await;
    fixture.stop().await;
}
