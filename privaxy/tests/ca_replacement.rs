//! Exercise CA changes through the real HTTP API, SIGHUP and fresh CONNECTs.
#![cfg(all(unix, feature = "web"))]
mod support;

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    x509::{
        extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509,
    },
};
use privaxy::configuration::{Ca, Configuration};
use reqwest::{Certificate, Client, Proxy};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};
use support::{wait_status, Fixture};
use tokio::net::TcpListener;

const BLOCKED: &str = "https://ca.example.test/ca-check.js";

fn endpoint(cfg: &Configuration) -> String {
    let scheme = if cfg.network.tls { "https" } else { "http" };
    format!(
        "{scheme}://127.0.0.1:{}/api/settings/ca-certificate",
        cfg.network.web_port
    )
}

fn client(root: &[u8]) -> Client {
    Client::builder()
        .no_proxy()
        .tls_certs_only([Certificate::from_pem(root).unwrap()])
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

fn proxied(cfg: &Configuration, root: &[u8]) -> Client {
    Client::builder()
        .no_proxy()
        .proxy(Proxy::all(format!("http://127.0.0.1:{}", cfg.network.proxy_port)).unwrap())
        .tls_certs_only([Certificate::from_pem(root).unwrap()])
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

async fn submit(admin: &Client, cfg: &Configuration, body: &Value, validate: bool, expected: u16) {
    let url = endpoint(cfg);
    let request = if validate {
        admin.post(format!("{url}/validate"))
    } else {
        admin.put(url)
    };
    let response = request
        .header("X-Api-Key", &cfg.auth.api_key)
        .json(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), expected);
    let text = response.text().await.unwrap();
    assert!(!text.contains("PRIVATE KEY") && !text.contains("secret-bad-key"));
}

async fn verify(cfg: &Configuration, expected: &[u8]) -> Vec<u8> {
    let exported = client(expected)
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
    assert_eq!(exported, expected);
    // Pin exactly one CA. Reuse the hostname, never a previous TLS session.
    let proxy = proxied(cfg, expected);
    wait_status(&proxy, BLOCKED, 403).await;
    // Inspect the actual presented chain, including the issuer. A TLS
    // verifier alone cannot distinguish two roots with the same key and name.
    tokio::time::timeout(Duration::from_secs(3), async {
        use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpStream,
        };
        let mut stream = TcpStream::connect(("127.0.0.1", cfg.network.proxy_port))
            .await
            .unwrap();
        stream
            .write_all(b"CONNECT ca.example.test:443 HTTP/1.1\r\nHost: ca.example.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await.unwrap());
        }
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        let mut roots = RootCertStore::empty();
        let der = X509::from_pem(expected).unwrap().to_der().unwrap();
        roots.add(der.clone().into()).unwrap();
        let config = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect(ServerName::try_from("ca.example.test").unwrap(), stream)
            .await
            .unwrap();
        let chain = tls.get_ref().1.peer_certificates().unwrap();
        assert_eq!(chain[1].as_ref(), der);
        chain[0].to_vec()
    })
    .await
    .unwrap()
}

async fn rebind(fixture: &Fixture, cfg: &mut Configuration, root: &[u8]) {
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = next.local_addr().unwrap().port();
    cfg.network.web_port = web.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    drop((next, web));
    fixture.signal("-HUP");
    let scheme = if cfg.network.tls { "https" } else { "http" };
    wait_status(
        &client(root),
        &format!("{scheme}://127.0.0.1:{}/", cfg.network.web_port),
        200,
    )
    .await;
}

async fn renew(ca: &Ca) -> Vec<u8> {
    let original = ca.get_ca_certificate().await.unwrap();
    let key = ca.get_ca_private_key().await.unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(original.subject_name()).unwrap();
    cert.set_issuer_name(original.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
        .unwrap();
    cert.append_extension(
        SubjectKeyIdentifier::new()
            .build(&cert.x509v3_context(None, None))
            .unwrap(),
    )
    .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    cert.build().to_pem().unwrap()
}

async fn rejection_cases(fixture: &Fixture, cfg: &Configuration, other: &Ca, root: &[u8]) {
    let admin = client(root);
    let config = fixture.home.join("config");
    let before = fs::read(&config).unwrap();
    let leaf = verify(cfg, root).await;
    let replacement = json!(other);
    let denied = admin
        .put(endpoint(cfg))
        .json(&replacement)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    submit(&admin, cfg, &replacement, true, 204).await;
    let original = json!(cfg.ca);
    let encrypted = other
        .get_ca_private_key()
        .await
        .unwrap()
        .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_256_cbc(), b"fixture")
        .unwrap();
    for bad in [
        json!({"ca_certificate":replacement["ca_certificate"], "ca_private_key":std::str::from_utf8(&encrypted).unwrap()}),
        json!({"ca_certificate":replacement["ca_certificate"], "ca_private_key":original["ca_private_key"]}),
        json!({"ca_certificate":replacement["ca_certificate"], "ca_private_key":"secret-bad-key"}),
        json!({"ca_certificate_path":fixture.home.join("missing"), "ca_private_key":original["ca_private_key"]}),
        json!({"ca_certificate":original["ca_certificate"], "ca_private_key_path":fixture.home.join("missing")}),
        json!({"ca_certificate":original["ca_certificate"], "ca_certificate_path":"ambiguous", "ca_private_key":original["ca_private_key"]}),
        json!({"ca_certificate_path":"/dev/null", "ca_private_key":original["ca_private_key"]}),
        json!({}),
    ] {
        submit(&admin, cfg, &bad, true, 400).await;
        submit(&admin, cfg, &bad, false, 422).await;
    }
    // Force a real config staging failure where Unix permissions are enforced.
    fs::set_permissions(&fixture.home, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(fixture.home.join("probe"), "").is_err() {
        submit(&admin, cfg, &replacement, false, 500).await;
    }
    fs::set_permissions(&fixture.home, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(fs::read(config).unwrap() == before);
    let log = fs::read_to_string(fixture.home.join("server.log")).unwrap();
    assert!(!log.contains("PRIVATE KEY") && !log.contains("secret-bad-key"));
    assert_eq!(verify(cfg, root).await, leaf);
}

#[tokio::test]
async fn live_ca_replacement_survives_reload_and_restart() {
    let (mut fixture, mut cfg) = Fixture::new().await;
    let other = fixture.second_ca().await;
    let first = cfg.ca.clone();
    let original = first.get_ca_certificate().await.unwrap().to_pem().unwrap();
    let second = other.get_ca_certificate().await.unwrap().to_pem().unwrap();
    assert_ne!(original, second);
    cfg.custom_filters = vec!["/ca-check.js".into()];
    fixture.start(&mut cfg).await;
    rejection_cases(&fixture, &cfg, &other, &original).await;

    // An established tunnel can finish even though a fresh client using
    // only the previous root can no longer connect.
    let session = proxied(&cfg, &original);
    assert_eq!(session.get(BLOCKED).send().await.unwrap().status(), 403);
    let admin = client(&original);
    submit(&admin, &cfg, &json!(other), false, 204).await;
    assert_eq!(session.get(BLOCKED).send().await.unwrap().status(), 403);
    assert!(proxied(&cfg, &original).get(BLOCKED).send().await.is_err());
    drop(session);
    verify(&cfg, &second).await;
    cfg = Configuration::read_from_home().await.unwrap();
    assert_eq!(cfg.ca, other);
    assert_eq!(
        fs::metadata(fixture.home.join("config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    rebind(&fixture, &mut cfg, &second).await;
    verify(&cfg, &second).await;
    fixture.stop().await;
    cfg = Configuration::read_from_home().await.unwrap();
    fixture.start(&mut cfg).await;
    verify(&cfg, &second).await;

    let cert_path = fixture.home.join("issuer.crt");
    let key_path = fixture.home.join("issuer.key");
    let key = first
        .get_ca_private_key()
        .await
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    fs::write(&cert_path, &original).unwrap();
    fs::write(&key_path, &key).unwrap();
    let paths = json!({"ca_certificate_path":cert_path, "ca_private_key_path":key_path});
    submit(&admin, &cfg, &paths, false, 204).await;
    let leaf = verify(&cfg, &original).await;
    cfg = Configuration::read_from_home().await.unwrap();
    assert_eq!(cfg.ca, serde_json::from_value::<Ca>(paths).unwrap());

    // An in-progress file update must neither change the export nor replace
    // the working cache on SIGHUP. Then renew with the same subject and key.
    fs::write(&cert_path, &second).unwrap();
    verify(&cfg, &original).await;
    rebind(&fixture, &mut cfg, &original).await;
    assert_eq!(verify(&cfg, &original).await, leaf);
    let renewed = renew(&first).await;
    fs::write(&cert_path, &renewed).unwrap();
    rebind(&fixture, &mut cfg, &renewed).await;
    assert_ne!(verify(&cfg, &renewed).await, leaf);

    web_rotation(&fixture, &mut cfg, &other, &renewed, &second).await;
    assert_eq!(fs::read(cert_path).unwrap(), renewed);
    assert!(fs::read(key_path).unwrap() == key);
    fixture.stop().await;
    let log = fs::read_to_string(fixture.home.join("server.log")).unwrap();
    assert!(!log.contains("PRIVATE KEY") && !log.contains("secret-bad-key"));
}

async fn web_rotation(
    fixture: &Fixture,
    cfg: &mut Configuration,
    other: &Ca,
    old: &[u8],
    new: &[u8],
) {
    let cert_path = fixture.home.join("web.crt");
    let key_path = fixture.home.join("web.key");
    cfg.network.tls = true;
    cfg.network.tls_cert_path = Some(cert_path.to_str().unwrap().into());
    cfg.network.tls_key_path = Some(key_path.to_str().unwrap().into());
    rebind(fixture, cfg, old).await;
    let admin = client(old);
    let cert = fs::read(&cert_path).unwrap();
    let key = fs::read(&key_path).unwrap();
    let leaf = verify(cfg, old).await;

    // The web certificate and its key are a valid pair but not an issuer.
    let end_entity = json!({"ca_certificate":std::str::from_utf8(&cert).unwrap(),
                            "ca_private_key":std::str::from_utf8(&key).unwrap()});
    submit(&admin, cfg, &end_entity, false, 422).await;
    fs::write(&key_path, "incomplete").unwrap();
    submit(&admin, cfg, &json!(other), false, 500).await;
    assert_eq!(verify(cfg, old).await, leaf);
    assert_eq!(fs::read(&cert_path).unwrap(), cert);
    assert_eq!(Configuration::read_from_home().await.unwrap().ca, cfg.ca);
    fs::write(&key_path, &key).unwrap();

    // A pending port edit belongs to the next SIGHUP. The rotation must
    // update the TLS acceptor on the port that is actually serving requests.
    let mut pending = cfg.clone();
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    pending.network.web_port = next.local_addr().unwrap().port();
    pending.save().await.unwrap();
    submit(&admin, cfg, &json!(other), false, 204).await;
    verify(cfg, new).await;
    assert_eq!(
        Configuration::read_from_home()
            .await
            .unwrap()
            .network
            .web_port,
        pending.network.web_port
    );
    drop(next);
    assert!(client(old).get(endpoint(cfg)).send().await.is_err());
    let managed = fs::read(&cert_path).unwrap();
    assert_ne!(managed, cert);
    assert!(fs::read(&key_path).unwrap() == key);

    // A renewal of the current CA with the same key still has to renew
    // cached leaves and the Privaxy-generated web certificate.
    let renewed = renew(other).await;
    let mut renewal = json!(other);
    renewal["ca_certificate"] = json!(std::str::from_utf8(&renewed).unwrap());
    let leaf = verify(cfg, new).await;
    // Strip the ownership marker to exercise migration of a legacy web leaf.
    let legacy = X509::from_pem(&managed).unwrap().to_pem().unwrap();
    fs::write(&cert_path, &legacy).unwrap();
    submit(&client(new), cfg, &renewal, false, 204).await;
    assert_ne!(verify(cfg, &renewed).await, leaf);
    assert_ne!(fs::read(&cert_path).unwrap(), legacy);

    // Supply a valid certificate signed by a different issuer. A subsequent
    // CA replacement must leave the operator's web identity in place.
    let external = X509::from_pem(&cert).unwrap().to_pem().unwrap();
    fs::write(&cert_path, &external).unwrap();
    *cfg = Configuration::read_from_home().await.unwrap();
    rebind(fixture, cfg, old).await;
    submit(&client(old), cfg, &json!(other), false, 204).await;
    let exported = client(old)
        .get(endpoint(cfg))
        .header("X-Api-Key", &cfg.auth.api_key)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(exported, new);
    assert_eq!(fs::read(cert_path).unwrap(), external);
    assert!(fs::read(key_path).unwrap() == key);
}
