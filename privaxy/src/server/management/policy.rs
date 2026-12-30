use super::{ManagementError, PrivaxyHandle, Result};
use crate::proxy::{
    exclusions::recommended_exclusions,
    tls_failures::{normalize_ignored_host, TlsFailureEntry},
};
use privaxy_types::{AddExclusionResponse, InclusionSettings};
use std::collections::BTreeSet;

// The entire set is written into the TOML on each save.
const MAX_IGNORED_TLS_FAILURES: usize = 1_000;

fn normalized_inclusions(entries: Vec<String>) -> Result<BTreeSet<String>> {
    entries
        .into_iter()
        .map(|entry| entry.trim().to_lowercase())
        .filter(|host| !host.is_empty())
        .map(|host| {
            if host.chars().any(char::is_whitespace) || host.contains('/') {
                Err(ManagementError::Invalid(
                    "Use one hostname or wildcard pattern per entry, without a URL or path".into(),
                ))
            } else {
                Ok(host)
            }
        })
        .collect()
}

fn insert_exclusion(entries: &mut BTreeSet<String>, host: &str) -> Result<bool> {
    let host = host.trim();
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(ManagementError::Invalid("not a valid hostname".into()));
    }
    Ok(entries.insert(host.to_owned()))
}

impl PrivaxyHandle {
    pub fn blocking_enabled(&self) -> bool {
        self.0.server.blocking_disabled_store.is_enabled()
    }

    pub fn set_blocking_enabled(&self, enabled: bool) {
        self.0.server.blocking_disabled_store.set(enabled);
    }

    pub fn default_exclusions(&self) -> String {
        recommended_exclusions().join("\n")
    }

    pub async fn exclusions(&self) -> Result<String> {
        Ok(Vec::from_iter(self.read().await?.exclusions).join("\n"))
    }

    pub async fn set_exclusions(&self, entries: String) -> Result<()> {
        let mut edit = self.edit().await?;
        edit.config.exclusions = crate::configuration::Configuration::deserialize_lines(&entries);
        self.apply_policy(&edit).await
    }

    pub async fn add_exclusion(&self, host: String) -> Result<AddExclusionResponse> {
        let mut edit = self.edit().await?;
        let added = insert_exclusion(&mut edit.config.exclusions, &host)?;
        if added {
            self.apply_policy(&edit).await?;
        }
        Ok(AddExclusionResponse { added })
    }

    pub async fn inclusions(&self) -> Result<InclusionSettings> {
        let config = self.read().await?;
        Ok(InclusionSettings {
            include_only: config.include_only,
            inclusions: config.inclusions.into_iter().collect(),
        })
    }

    pub async fn set_inclusions(&self, settings: InclusionSettings) -> Result<()> {
        let entries = normalized_inclusions(settings.inclusions)?;
        let mut edit = self.edit().await?;
        edit.config.include_only = settings.include_only;
        edit.config.inclusions = entries;
        self.apply_policy(&edit).await
    }

    async fn apply_policy(&self, edit: &super::Edit<'_>) -> Result<()> {
        edit.save().await?;
        self.0.pac.refresh(&edit.config);
        // New requests consult the shared policy directly. The filter engine
        // and listeners do not need to be replaced.
        self.0
            .server
            .local_exclusion_store
            .replace_configuration(&edit.config);
        Ok(())
    }

    pub fn tls_failures(&self) -> Vec<TlsFailureEntry> {
        let server = &self.0.server;
        server
            .tls_failure_store
            .entries()
            .into_iter()
            .filter(|entry| {
                server
                    .local_exclusion_store
                    .should_intercept(&entry.host, &entry.host)
            })
            .collect()
    }

    pub async fn ignore_tls_failure(&self, host: String) -> Result<()> {
        let host = normalize_ignored_host(&host)
            .ok_or_else(|| ManagementError::Invalid("not a valid hostname".into()))?;
        let mut edit = self.edit().await?;
        let ignored = &mut edit.config.ignored_tls_failures;
        if ignored.len() >= MAX_IGNORED_TLS_FAILURES && !ignored.contains(&host) {
            return Err(ManagementError::Invalid(
                "ignore list is full; prune ignored_tls_failures in the configuration".into(),
            ));
        }
        ignored.insert(host.clone());
        edit.save().await?;
        self.0.server.tls_failure_store.ignore(&host);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusions_normalize_case_whitespace_and_duplicates() {
        let raw = [" *.Test ", "a.test", "*.test", "", "  "].map(String::from);
        assert_eq!(
            normalized_inclusions(raw.into()).unwrap(),
            BTreeSet::from(["*.test".into(), "a.test".into()])
        );
        for host in ["a b", "https://a.test", "a.test/path", "a\nb"] {
            assert!(matches!(
                normalized_inclusions(vec![host.into()]),
                Err(ManagementError::Invalid(_))
            ));
        }
    }

    #[test]
    fn duplicate_exclusion_is_a_noop_after_trimming() {
        let mut entries = BTreeSet::new();
        assert!(insert_exclusion(&mut entries, " example.test ").unwrap());
        assert!(!insert_exclusion(&mut entries, "example.test").unwrap());
        for host in [" ", "two entries"] {
            assert!(insert_exclusion(&mut entries, host).is_err());
        }
        assert_eq!(entries.len(), 1);
    }
}
