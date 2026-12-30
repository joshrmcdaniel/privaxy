//! Prepare web TLS separately from publishing files and switching listeners.
use super::{issue_leaf, CaPair, Error};
use crate::configuration::{NetworkConfig, StagedFile};
use crate::runtime::bind_ip;
use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::fs;
use tokio_rustls::TlsAcceptor;

/// Keep only the TLS settings bound by this listener. A CA PUT must not
/// inadvertently activate an unrelated port or path edit awaiting SIGHUP.
#[derive(Clone)]
pub(crate) struct WebTlsSettings {
    pub address: SocketAddr,
    cert_path: Option<String>,
    key_path: Option<String>,
    name: String,
    host: String,
}

impl From<&NetworkConfig> for WebTlsSettings {
    fn from(network: &NetworkConfig) -> Self {
        Self {
            address: SocketAddr::new(bind_ip(network), network.web_port),
            cert_path: network.tls_cert_path.clone(),
            key_path: network.tls_key_path.clone(),
            name: network.listen_url.clone().unwrap_or_else(|| "p.p".into()),
            host: network.bind_addr.clone(),
        }
    }
}

pub(crate) struct PreparedWeb {
    settings: WebTlsSettings,
    acceptor: TlsAcceptor,
    certificate: Option<(StagedFile, Option<Vec<u8>>)>,
}

fn fingerprint(cert: &X509) -> Result<String, Error> {
    Ok(hex::encode(cert.digest(MessageDigest::sha256())?))
}

async fn read_optional(path: &str) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

impl PreparedWeb {
    /// Supply the previous CA during rotation. Missing files then indicate an
    /// incomplete edit, not an invitation to generate new operator credentials.
    pub async fn prepare(
        settings: WebTlsSettings,
        ca: &CaPair,
        previous: Option<&CaPair>,
    ) -> Result<Self, Error> {
        let cert_path = settings
            .cert_path
            .as_deref()
            .ok_or("No TLS certificate path configured")?;
        let key_path = settings
            .key_path
            .as_deref()
            .ok_or("No TLS key path configured")?;
        if cert_path == key_path {
            return Err("Web TLS certificate and key must use different files".into());
        }
        let current = read_optional(cert_path).await?;
        let key = match read_optional(key_path).await? {
            Some(bytes) => PKey::private_key_from_pem_passphrase(&bytes, b"")?,
            None if current.is_none() && previous.is_none() => {
                let key =
                    tokio::task::spawn_blocking(|| PKey::from_rsa(Rsa::generate(2048)?)).await??;
                let pem = String::from_utf8(key.private_key_to_pem_pkcs8()?)?;
                StagedFile::private(key_path.into(), pem)
                    .await?
                    .publish_new()
                    .await?;
                key
            }
            None => return Err("Missing web TLS key".into()),
        };
        let name = &settings.name;
        let host = &settings.host;
        let issuer = fingerprint(&ca.cert)?;
        let mut existing = None;
        if let Some(bytes) = &current {
            let cert = X509::from_pem(bytes)?;
            if !key.public_eq(cert.public_key()?.as_ref()) {
                return Err("Web TLS key does not match its certificate".into());
            }
            // Both fingerprints let a restart recognize a changed issuer, even
            // if the CA was renewed with the same key. Replacing the leaf with
            // an operator certificate invalidates the ownership marker.
            let marker = format!("# Privaxy web TLS {} ", fingerprint(&cert)?);
            let pem = std::str::from_utf8(bytes)?;
            let recorded = pem.lines().find_map(|line| line.strip_prefix(&marker));
            let old = previous.unwrap_or(ca);
            let expiring = cert.not_after() <= Asn1Time::days_from_now(30)?;
            let renew = if let Some(recorded) = recorded {
                recorded != issuer || expiring
            } else if (previous.is_some() || expiring)
                && cert
                    .verify(old.cert.public_key()?.as_ref())
                    .unwrap_or(false)
            {
                // Legacy generated certificates have no marker. Recreate the
                // exact RSA-signed profile, including serial and validity, so
                // another certificate from the same CA remains untouched.
                let legacy = issue_leaf(old, &key, name, host, Some(&cert))?;
                legacy.to_der()? == cert.to_der()?
            } else {
                false
            };
            if !renew {
                existing = Some(cert);
            }
        } else if previous.is_some() {
            return Err("Missing web TLS certificate".into());
        }

        let (cert, certificate) = match existing {
            Some(cert) => (cert, None),
            None => {
                let cert = issue_leaf(ca, &key, name, host, None)?;
                let pem = format!(
                    "{}# Privaxy web TLS {} {issuer}\n",
                    String::from_utf8(cert.to_pem()?)?,
                    fingerprint(&cert)?
                );
                let staged = StagedFile::write(cert_path.into(), pem).await?;
                (cert, Some((staged, current)))
            }
        };
        let tls = crate::tls::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_der()?)],
                PrivateKeyDer::try_from(key.private_key_to_der()?)?,
            )?;
        Ok(Self {
            settings,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            certificate,
        })
    }

    pub fn writes_certificate(&self) -> bool {
        self.certificate.is_some()
    }

    pub async fn publish(self) -> io::Result<(WebTlsSettings, TlsAcceptor)> {
        if let Some((file, previous)) = self.certificate {
            file.publish_if_unchanged(previous.as_deref()).await?;
        }
        Ok((self.settings, self.acceptor))
    }
}
