//! Exercise cold and cached starts without reaching a public subscription.
#![cfg(all(unix, feature = "web"))]

mod support;

use privaxy::configuration::{Filter, FilterGroup};
use std::time::Duration;
use support::{wait_status, Fixture};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use warp::Filter as _;

#[tokio::test]
async fn web_precedes_filters_and_offline_boot_recovers() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", origin.local_addr().unwrap());
    let custom = format!("{url}/custom.js");
    let subscribed = format!("{url}/subscribed.js");
    cfg.custom_filters = vec!["/custom.js".into()];
    cfg.filters.push(Filter {
        enabled: true,
        title: "fixture".into(),
        group: FilterGroup::Ads,
        file_name: "fixture.txt".into(),
        url: format!("{url}/list").parse().unwrap(),
    });
    let proxy = fixture.start(&mut cfg).await;
    let api = format!("http://127.0.0.1:{}/api/filters", cfg.network.web_port);
    let admin = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let key = cfg.auth.api_key.clone();
    let refresh = async |api: &str| {
        let response = admin
            .post(format!("{api}/refresh"))
            .header("X-Api-Key", &key)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 202);
    };
    let failures = async |api: &str| {
        admin
            .get(format!("{api}/failures"))
            .header("X-Api-Key", &key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Vec<serde_json::Value>>()
            .await
            .unwrap()
    };

    // Hold the initial list download open. The web listener already answered
    // in start(), but no request may reach the proxy's initial empty engine.
    let (download, _) = timeout(Duration::from_secs(5), origin.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(failures(&api).await.is_empty());
    assert!(TcpStream::connect(("127.0.0.1", cfg.network.proxy_port))
        .await
        .is_err());
    drop(download);
    wait_status(&proxy, &custom, 403).await;
    let errors = failures(&api).await;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["file_name"], "fixture.txt");

    // Bring the origin online and verify the effect of a manual refresh.
    let (list, current) = tokio::sync::watch::channel(Some(
        "/subscribed.js$denyallow=assets.test\n/subscribed.js\n@@/subscribed.js$redirect-rule",
    ));
    let subscription = warp::path("list").map(move || match *current.borrow() {
        Some(rules) => warp::reply::with_status(rules, http::StatusCode::OK),
        None => warp::reply::with_status("", http::StatusCode::SERVICE_UNAVAILABLE),
    });
    let routes = subscription.or(warp::any().map(|| "ok"));
    let online = tokio::spawn(warp::serve(routes).incoming(origin).run());
    wait_status(&proxy, &subscribed, 200).await;
    refresh(&api).await;
    wait_status(&proxy, &subscribed, 403).await;
    assert!(failures(&api).await.is_empty());
    fixture.stop().await;

    // A failed update must leave cached rules active and the error visible.
    list.send(None).unwrap();
    let proxy = fixture.start(&mut cfg).await;
    let api = format!("http://127.0.0.1:{}/api/filters", cfg.network.web_port);
    wait_status(&proxy, &subscribed, 403).await;
    // Both existing rules already match before the failed refresh. A rule
    // added on disk identifies the swap and makes the next POST unambiguous.
    cfg.custom_filters.push("/after-failure.js".into());
    cfg.save().await.unwrap();
    refresh(&api).await;
    assert_eq!(failures(&api).await[0]["file_name"], "fixture.txt");
    wait_status(&proxy, &format!("{url}/after-failure.js"), 403).await;
    wait_status(&proxy, &subscribed, 403).await;
    wait_status(&proxy, &custom, 403).await;

    list.send(Some("/updated.js")).unwrap();
    refresh(&api).await;
    wait_status(&proxy, &format!("{url}/updated.js"), 403).await;
    wait_status(&proxy, &subscribed, 200).await;
    assert!(failures(&api).await.is_empty());
    fixture.stop().await;

    // Change both the web port and the interception policy while the first
    // engine is waiting on a cold list. The web rebind proves SIGHUP arrived.
    let cold = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.filters[0].url = format!("http://{}/cold", cold.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.filters[0].file_name = "cold.txt".into();
    cfg.network.pac_enabled = true;
    let proxy = fixture.start(&mut cfg).await;
    let (download, _) = timeout(Duration::from_secs(5), cold.accept())
        .await
        .unwrap()
        .unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pac = |port| format!("http://127.0.0.1:{port}/proxy.pac");
    wait_status(&admin, &pac(cfg.network.web_port), 200).await;
    cfg.network.web_port = web.local_addr().unwrap().port();
    cfg.network.pac_enabled = false;
    cfg.exclusions.insert("127.0.0.1".into());
    cfg.save().await.unwrap();
    drop(web);
    fixture.signal("-HUP");
    wait_status(
        &admin,
        &format!("http://127.0.0.1:{}/", cfg.network.web_port),
        200,
    )
    .await;
    // The web rebind must not wait for the initial filter download to
    // withdraw a public PAC script.
    assert_eq!(
        admin
            .get(pac(cfg.network.web_port))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    support::reply(download, "/cold.js").await;
    wait_status(&proxy, &custom, 200).await;

    // Even at the same address and port, an HTTPS snapshot must never
    // follow a rejected PAC edit onto a plaintext listener.
    cfg.network.tls = true;
    cfg.network.tls_cert_path = Some(fixture.home.join("web.crt").to_str().unwrap().into());
    cfg.network.tls_key_path = Some(fixture.home.join("web.key").to_str().unwrap().into());
    cfg.network.pac_enabled = true;
    cfg.save().await.unwrap();
    fixture.signal("-HUP");
    let ca = cfg.ca.get_ca_certificate().await.unwrap().to_pem().unwrap();
    let tls = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    wait_status(
        &tls,
        &format!("https://127.0.0.1:{}/proxy.pac", cfg.network.web_port),
        200,
    )
    .await;
    cfg.network.tls = false;
    cfg.network.pac_proxy_host = Some("0.0.0.0:8100".into());
    cfg.save().await.unwrap();
    fixture.signal("-HUP");
    wait_status(&admin, &pac(cfg.network.web_port), 404).await;
    fixture.stop().await;
    online.abort();
}
