//! CA validation and replacement are deliberately separate operations.
use super::{ManagementError, PrivaxyHandle, Result};
#[cfg(feature = "web")]
use crate::{cert::PreparedWeb, configuration::StagedFile};
use crate::{
    cert::Signer,
    configuration::{Ca, CaError},
};
use privaxy_types::settings::CaRequest;

fn invalid(error: CaError) -> ManagementError {
    ManagementError::Invalid(error.to_string())
}

impl PrivaxyHandle {
    /// Export only the certificate this process is actually using. A path on
    /// disk may have been edited since the last successful reload.
    pub async fn ca_certificate(&self) -> Result<Vec<u8>> {
        self.0
            .certificates
            .ca()
            .cert
            .to_pem()
            .map_err(|_| ManagementError::Apply("Cannot export the active CA".into()))
    }

    pub async fn validate_ca(&self, request: CaRequest) -> Result<()> {
        let ca = Ca::from_request(request).map_err(invalid)?;
        let pair = ca.load().await.map_err(invalid)?;
        self.0.certificates.validate(pair).await.map_err(invalid)
    }

    /// Replace the signing CA for future connections. Paths are references to
    /// operator-owned files. Inline PEM is persisted in the private config.
    pub async fn replace_ca(&self, request: CaRequest) -> Result<()> {
        let ca = Ca::from_request(request).map_err(invalid)?;
        let handle = self.clone();
        // A disconnected HTTP client must not cancel the operation between
        // persisting the new configuration and publishing the active signer.
        tokio::spawn(async move { handle.install_ca(Some(ca)).await })
            .await
            .map_err(|_| ManagementError::Apply("CA replacement was interrupted".into()))?
    }

    pub(super) async fn reload_ca(&self) -> Result<()> {
        self.install_ca(None).await
    }

    async fn install_ca(&self, replacement: Option<Ca>) -> Result<()> {
        let mut edit = self.edit().await?;
        let source = replacement.as_ref().unwrap_or(&edit.config.ca);
        let pair = source.load().await.map_err(invalid)?;
        let certificates = &self.0.certificates;
        let active = certificates.ca();
        // Compare the certificate, not just the public key. A renewal with the
        // same key changes the chain sent to clients, too.
        if pair.cert == active.cert {
            if let Some(ca) = replacement {
                certificates.validate(pair).await.map_err(invalid)?;
                edit.config.ca = ca;
                edit.save().await?;
            }
            return Ok(());
        }

        certificates.validate(pair.clone()).await.map_err(invalid)?;
        let signer = Signer::prepare(pair.clone())
            .await
            .map_err(|_| ManagementError::Apply("Could not prepare the proxy signer".into()))?;
        #[cfg(feature = "web")]
        let network = &edit.config.network;
        // When enabling TLS for the first time, the listener will generate
        // credentials with the new CA as it starts.
        #[cfg(feature = "web")]
        let settings = match certificates.web_settings() {
            current if replacement.is_some() => current,
            Some(_) if network.tls => Some(network.into()),
            _ => None,
        };
        #[cfg(feature = "web")]
        let web = if let Some(settings) = settings {
            Some(
                PreparedWeb::prepare(settings, &pair, Some(&active))
                    .await
                    .map_err(|_| {
                        ManagementError::Apply(
                            "Cannot prepare web TLS. The active CA is unchanged.".into(),
                        )
                    })?,
            )
        } else {
            None
        };

        // Finish all validation, signing and staging before replacing either
        // file. Only a managed web certificate requires a second rename.
        #[cfg(feature = "web")]
        let mut rollback = None;
        if let Some(ca) = replacement {
            #[cfg(feature = "web")]
            if web.as_ref().is_some_and(PreparedWeb::writes_certificate) {
                rollback = Some(edit.config.stage().await.map_err(ManagementError::Save)?);
            }
            edit.config.ca = ca;
            edit.save().await?;
        }
        #[cfg(feature = "web")]
        let web = match web {
            Some(web) => Some(finish_publication(web.publish().await, rollback).await?),
            None => None,
        };
        #[cfg(feature = "web")]
        certificates.activate(signer, web);
        #[cfg(not(feature = "web"))]
        certificates.activate(signer);
        Ok(())
    }
}

#[cfg(feature = "web")]
async fn finish_publication<T>(
    published: std::io::Result<T>,
    rollback: Option<StagedFile>,
) -> Result<T> {
    if let Ok(web) = published {
        return Ok(web);
    }
    if let Some(config) = rollback {
        config.publish().await.map_err(|_| {
            ManagementError::Apply(
                "The new CA was saved but web TLS activation and configuration rollback failed. \
             The previous CA remains active. Repair the configuration before restarting."
                    .into(),
            )
        })?;
    }
    Err(ManagementError::Apply(
        "Could not publish the web certificate. The previous CA remains active.".into(),
    ))
}

#[cfg(all(test, feature = "web"))]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn concurrent_web_certificate_change_rolls_back_saved_configuration() {
        let dir = std::env::temp_dir().join(format!(
            "privaxy-rollback-{}",
            crate::configuration::generate_random_hex(16)
        ));
        fs::create_dir(&dir).unwrap();
        let config = dir.join("config");
        let cert = dir.join("web.crt");
        let rollback = StagedFile::private(config.clone(), "old".into())
            .await
            .unwrap();
        let web = StagedFile::write(cert.clone(), "new web").await.unwrap();
        fs::write(&config, "new").unwrap();
        fs::write(&cert, "external").unwrap();
        let result = web.publish_if_unchanged(Some(b"old web")).await;
        let error = finish_publication(result, Some(rollback))
            .await
            .unwrap_err();
        assert!(matches!(error, ManagementError::Apply(_)));
        assert_eq!(fs::read_to_string(config).unwrap(), "old");
        assert_eq!(fs::read_to_string(cert).unwrap(), "external");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
