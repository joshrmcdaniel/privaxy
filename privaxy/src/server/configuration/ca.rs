use openssl::pkey::PKey;
use openssl::pkey::Private;
use openssl::x509::X509;
use privaxy_types::settings::CaRequest;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::fs;

/// Reject device nodes and named pipes before trying to read an operator
/// path. In particular, a FIFO must not hold the configuration lock forever.
async fn read_pem(path: &str) -> super::ConfigurationResult<Vec<u8>> {
    if !fs::metadata(path).await?.is_file() {
        return Err(
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Expected a PEM file").into(),
        );
    }
    Ok(fs::read(path).await?)
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ca {
    #[serde(default)]
    pub(super) ca_certificate: Option<String>,
    #[serde(default)]
    pub(super) ca_private_key: Option<String>,
    #[serde(default)]
    pub(super) ca_certificate_path: Option<String>,
    #[serde(default)]
    pub(super) ca_private_key_path: Option<String>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").finish_non_exhaustive()
    }
}

/// The exact pair accepted by validation. Never reopen a path to activate it.
#[derive(Clone)]
pub(crate) struct CaPair {
    pub cert: X509,
    pub key: PKey<Private>,
}

impl From<CaRequest> for Ca {
    fn from(value: CaRequest) -> Self {
        Self {
            ca_certificate: value.ca_certificate,
            ca_private_key: value.ca_private_key,
            ca_certificate_path: value.ca_certificate_path,
            ca_private_key_path: value.ca_private_key_path,
        }
    }
}

#[derive(Error, Debug)]
pub enum CaError {
    #[error("failed to read CA certificate: {0}")]
    CaCertificateNotFound(String),
    #[error("failed to read CA private key: {0}")]
    CaPrivateKeyNotFound(String),
    #[error("issue with private key: {0}")]
    CaPrivateKeyError(String),
    #[error("private key does not match the certificate")]
    PrivateKeyMismatch,
    #[error("provide one certificate and one private key, each as PEM or a file path")]
    InvalidSources,
    #[error("the certificate and key cannot issue valid TLS server certificates")]
    InvalidIssuer,
}

impl Ca {
    pub(crate) fn from_request(request: CaRequest) -> Result<Self, CaError> {
        if request.ca_certificate.is_some() == request.ca_certificate_path.is_some()
            || request.ca_private_key.is_some() == request.ca_private_key_path.is_some()
        {
            return Err(CaError::InvalidSources);
        }
        Ok(request.into())
    }

    pub(crate) async fn load(&self) -> Result<CaPair, CaError> {
        let cert = self.get_ca_certificate().await.map_err(|_| {
            CaError::CaCertificateNotFound("expected a readable PEM certificate".into())
        })?;
        let key = self.get_ca_private_key().await.map_err(|_| {
            CaError::CaPrivateKeyNotFound("expected a readable unencrypted PEM key".into())
        })?;
        let public = cert.public_key().map_err(|_| CaError::InvalidIssuer)?;
        if !key.public_eq(&public) {
            return Err(CaError::PrivateKeyMismatch);
        }
        Ok(CaPair { cert, key })
    }

    pub(crate) async fn validate(&self) -> Result<(), super::ConfigurationError> {
        self.load().await?;
        Ok(())
    }

    pub async fn get_ca_certificate(&self) -> super::ConfigurationResult<X509> {
        if let Some(path) = &self.ca_certificate_path {
            return Ok(X509::from_pem(&read_pem(path).await?)?);
        }
        let pem = self
            .ca_certificate
            .as_deref()
            .ok_or_else(|| CaError::CaCertificateNotFound("missing certificate".into()))?;
        Ok(X509::from_pem(pem.as_bytes())?)
    }

    pub async fn set_ca_certificate(
        &mut self,
        ca_certificate: &str,
    ) -> super::ConfigurationResult<()> {
        if let Some(ref ca_certificate_path) = &self.ca_certificate_path {
            match fs::write(ca_certificate_path, ca_certificate.as_bytes()).await {
                Ok(()) => Ok(()),
                Err(err) => Err(super::ConfigurationError::FileSystemError(err)),
            }
        } else {
            self.ca_certificate = Some(ca_certificate.to_string());
            Ok(())
        }
    }

    pub async fn get_ca_private_key(&self) -> super::ConfigurationResult<PKey<Private>> {
        // Never let OpenSSL prompt on the daemon's terminal for an encrypted key.
        if let Some(path) = &self.ca_private_key_path {
            return Ok(PKey::private_key_from_pem_passphrase(
                &read_pem(path).await?,
                b"",
            )?);
        }
        let pem = self
            .ca_private_key
            .as_deref()
            .ok_or_else(|| CaError::CaPrivateKeyNotFound("missing private key".into()))?;
        Ok(PKey::private_key_from_pem_passphrase(pem.as_bytes(), b"")?)
    }

    pub async fn set_ca_private_key(
        &mut self,
        ca_private_key: &str,
    ) -> super::ConfigurationResult<()> {
        if let Some(ref ca_private_key_path) = &self.ca_private_key_path {
            match fs::write(ca_private_key_path, ca_private_key.as_bytes()).await {
                Ok(()) => Ok(()),
                Err(err) => Err(super::ConfigurationError::FileSystemError(err)),
            }
        } else {
            self.ca_private_key = Some(ca_private_key.to_string());
            Ok(())
        }
    }
}
