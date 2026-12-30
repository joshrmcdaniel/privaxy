//! Characterize the existing CA PUT independently from the management refactor.
#![cfg(unix)]
mod support;

use privaxy::configuration::Configuration;
use std::time::Duration;
use support::{wait_status, Fixture};

#[tokio::test]
async fn ca_put_does_not_yet_replace_the_exported_or_active_certificate() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    std::fs::create_dir(fixture.home.join("second")).unwrap();
    std::env::set_var("PRIVAXY_BASE_PATH", fixture.home.join("second"));
    let other = Configuration::read_from_home().await.unwrap().ca;
    std::env::set_var("PRIVAXY_BASE_PATH", &fixture.home);
    let original = cfg.ca.get_ca_certificate().await.unwrap().to_pem().unwrap();
    assert_ne!(
        original,
        other.get_ca_certificate().await.unwrap().to_pem().unwrap()
    );
    cfg.custom_filters = vec!["/ca-check.js".into()];
    fixture.start(&mut cfg).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let endpoint = |cfg: &Configuration| {
        format!(
            "http://127.0.0.1:{}/api/settings/ca-certificate",
            cfg.network.web_port
        )
    };
    let verify = async |cfg: &Configuration| {
        let exported = client
            .get(endpoint(cfg))
            .header("X-Api-Key", &cfg.auth.api_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(exported, original);
        // Each check makes a fresh CONNECT and trusts only the original CA.
        let proxy = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::all(format!("http://127.0.0.1:{}", cfg.network.proxy_port))
                    .unwrap(),
            )
            .tls_certs_only([reqwest::Certificate::from_pem(&original).unwrap()])
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        wait_status(&proxy, "https://ca.example.test/ca-check.js", 403).await;
    };
    verify(&cfg).await;
    let response = client
        .put(endpoint(&cfg))
        .header("X-Api-Key", &cfg.auth.api_key)
        .json(&other)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    verify(&cfg).await;
    cfg = Configuration::read_from_home().await.unwrap();
    // Rebind both listeners. A successful GET on the old web port could
    // otherwise race the shutdown and leave the export request disconnected.
    let next = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = next.local_addr().unwrap().port();
    cfg.network.web_port = web.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    drop((next, web));
    fixture.signal("-HUP");
    wait_status(
        &client,
        &format!("http://127.0.0.1:{}/", cfg.network.web_port),
        200,
    )
    .await;
    verify(&cfg).await;
    fixture.stop().await;
    cfg = Configuration::read_from_home().await.unwrap();
    fixture.start(&mut cfg).await;
    verify(&cfg).await;
    fixture.stop().await;
}
