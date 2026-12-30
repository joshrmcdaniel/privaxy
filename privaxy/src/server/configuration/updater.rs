use super::{
    Configuration, FilterDownload, FilterFailureStore, ScriptUpdates, UserScriptsConfig,
    FILTERS_UPDATE_AFTER,
};
use crate::{
    blocker::AdblockRequester,
    proxy::userscripts::{reload_userscripts, UserScriptStore},
    runtime::Runtime,
};
use std::{
    collections::BTreeMap,
    future::poll_fn,
    sync::{Arc, Mutex as StdMutex, Weak},
    task::Poll,
};
use tokio::sync::{mpsc, oneshot, Mutex, OwnedMutexGuard};

/// Dropping the receipt (including after HTTP 202) does not cancel the swap.
pub(crate) struct Rebuild {
    pub config: Configuration,
    pub downloads: Vec<FilterDownload>,
    pub applied: Option<oneshot::Sender<Result<(), String>>>,
    pub refresh: Option<OwnedMutexGuard<()>>,
}

impl From<Configuration> for Rebuild {
    fn from(config: Configuration) -> Self {
        Self {
            config,
            downloads: Vec::new(),
            applied: None,
            refresh: None,
        }
    }
}

/// Keep the public Sender<Configuration> usable alongside managed edits.
/// Each channel has exactly one slot. Under the same lock as dequeue, note
/// whether that slot already contains an older library request. A later
/// library send cannot jump ahead of an already queued management operation.
struct Inbox {
    legacy: mpsc::Receiver<Configuration>,
    requests: mpsc::Receiver<Rebuild>,
    legacy_first: bool,
}

impl Inbox {
    async fn next(inbox: &StdMutex<Self>) -> Option<Rebuild> {
        poll_fn(|cx| {
            let mut inbox = inbox.lock().unwrap();
            if inbox.legacy_first {
                let config = std::task::ready!(inbox.legacy.poll_recv(cx));
                inbox.legacy_first = false;
                return Poll::Ready(config.map(Rebuild::from));
            }
            if let Poll::Ready(job) = inbox.requests.poll_recv(cx) {
                return Poll::Ready(job);
            }
            inbox.legacy.poll_recv(cx).map(|job| job.map(Rebuild::from))
        })
        .await
    }
}

#[derive(Clone)]
pub(crate) struct RebuildQueue {
    tx: mpsc::Sender<Rebuild>,
    inbox: Weak<StdMutex<Inbox>>,
}

pub(crate) struct RebuildPermit<'a> {
    permit: mpsc::Permit<'a, Rebuild>,
    inbox: &'a Weak<StdMutex<Inbox>>,
}

impl RebuildQueue {
    pub async fn reserve(&self) -> Option<RebuildPermit<'_>> {
        Some(RebuildPermit {
            permit: self.tx.reserve().await.ok()?,
            inbox: &self.inbox,
        })
    }
}

impl RebuildPermit<'_> {
    pub fn send(self, job: Rebuild) -> Result<(), String> {
        // A Tokio permit can outlive its receiver. Keep the receiver alive
        // through send so shutdown drops every pending receipt and guard.
        let inbox = self
            .inbox
            .upgrade()
            .ok_or("The filter updater stopped before submission")?;
        let mut inbox = inbox.lock().unwrap();
        inbox.legacy_first = !inbox.legacy.is_empty();
        self.permit.send(job);
        Ok(())
    }
}

pub struct ConfigurationUpdater {
    pub tx: mpsc::Sender<Configuration>,
    pub(crate) queue: RebuildQueue,
    inbox: Arc<StdMutex<Inbox>>,
}

struct Worker {
    client: reqwest::Client,
    blocker: AdblockRequester,
    failures: FilterFailureStore,
    scripts: UserScriptStore,
    script_lock: Arc<Mutex<()>>,
    save_lock: Arc<Mutex<()>>,
}

impl ConfigurationUpdater {
    pub(crate) fn new() -> Self {
        let (tx, legacy) = mpsc::channel(1);
        let (managed, requests) = mpsc::channel(1);
        let inbox = Arc::new(StdMutex::new(Inbox {
            legacy,
            requests,
            legacy_first: false,
        }));
        let queue = RebuildQueue {
            tx: managed,
            inbox: Arc::downgrade(&inbox),
        };
        Self { tx, queue, inbox }
    }

    pub(crate) fn start(self, runtime: &Runtime, config: Configuration) -> oneshot::Receiver<()> {
        let worker = Worker {
            client: runtime.client.clone(),
            blocker: runtime.blocker.clone(),
            failures: runtime.server.filter_failure_store.clone(),
            scripts: runtime.server.user_script_store.clone(),
            script_lock: runtime.script_lock.clone(),
            save_lock: runtime.server.configuration_save_lock.clone(),
        };
        let inbox = self.inbox;
        let (ready, receiver) = oneshot::channel();
        tokio::spawn(async move {
            let mut initial = Some(ready);
            let mut job = Rebuild::from(config);
            let mut scripts_due = false;
            loop {
                let result = worker.install(&mut job).await;
                if let Err(err) = &result {
                    log::error!("Filter rebuild: {err}");
                }
                drop(job.refresh.take());
                if let Some(tx) = job.applied.take() {
                    let _ = tx.send(result);
                }
                if let Some(tx) = initial.take() {
                    let _ = tx.send(());
                }
                log::info!("Applied new configuration");

                // Let the new engine serve requests before fetching scripts.
                // An incoming filter edit can cancel network I/O, but never
                // interrupt the publication of a validated batch.
                if scripts_due {
                    scripts_due = false;
                    tokio::select! {
                        next = Inbox::next(&inbox) => {
                            let Some(next) = next else { break; };
                            job = next;
                            continue;
                        }
                        prepared = worker.prepare_scripts() => {
                            if let Some((original, updates)) = prepared {
                                worker.apply_scripts(original, updates).await;
                            }
                        }
                    }
                }

                // Interrupt periodic downloads on an edit, but always finish
                // publishing a staged batch before starting the next swap.
                tokio::select! {
                    next = Inbox::next(&inbox) => {
                        let Some(next) = next else { break; };
                        job = next;
                    }
                    downloads = worker.periodic(&mut job.config) => {
                        job.downloads = downloads;
                        scripts_due = true;
                    }
                }
            }
        });
        receiver
    }
}

impl Worker {
    async fn install(&self, job: &mut Rebuild) -> Result<(), String> {
        let config = &mut job.config;
        self.failures.begin_load(&config.filters);
        let mut result = Ok(());
        let mut refreshed = BTreeMap::new();
        for download in job.downloads.drain(..) {
            let filter = &download.filter;
            let mut owners = config
                .filters
                .iter()
                .filter(|f| f.file_name == filter.file_name);
            // An on-disk edit can introduce a second cache owner while the
            // download is in flight. Never publish into an ambiguous path.
            let current = owners
                .next()
                .filter(|f| f.url == filter.url && owners.next().is_none());
            // Explicit edits also cache disabled lists. During a manual
            // refresh, disabling a list supersedes that download.
            let Some(current) = current.filter(|f| f.enabled || job.refresh.is_none()) else {
                result = Err(format!(
                    "Filter '{}' changed during refresh",
                    filter.diagnostic_title()
                ));
                continue;
            };
            let contents = if current.enabled {
                match download.read().await {
                    Ok(contents) => Some(contents),
                    Err(err) => {
                        self.failures.record(filter, &err.to_string());
                        result = Err(format!(
                            "Unable to load '{}': {err}",
                            current.diagnostic_title()
                        ));
                        continue;
                    }
                }
            } else {
                None
            };
            match download.publish(&self.failures).await {
                Ok(()) => {
                    if let Some(contents) = contents {
                        refreshed.insert(current.file_name.clone(), contents);
                    }
                }
                Err(err) => result = Err(err),
            }
        }
        let filters =
            super::filter::get_filters_content(config, &self.client, &self.failures, refreshed)
                .await;
        self.blocker.replace_engine(filters).await;
        result
    }

    async fn periodic(&self, config: &mut Configuration) -> Vec<FilterDownload> {
        tokio::time::sleep(FILTERS_UPDATE_AFTER).await;
        config.stage_filters(&self.client, &self.failures).await.1
    }

    async fn prepare_scripts(&self) -> Option<(UserScriptsConfig, ScriptUpdates)> {
        let original = {
            let _guard = self.save_lock.lock().await;
            match Configuration::read_from_home().await {
                Ok(config) => config.userscripts,
                Err(err) => {
                    log::warn!("Skipping the userscript refresh: {err}");
                    return None;
                }
            }
        };
        let updates = original.stage_updates(&self.client, None).await;
        Some((original, updates))
    }

    async fn apply_scripts(&self, original: UserScriptsConfig, updates: ScriptUpdates) {
        let _scripts = self.script_lock.lock().await;
        let current = {
            let _guard = self.save_lock.lock().await;
            let Ok(mut config) = Configuration::read_from_home().await else {
                log::warn!("Unable to recheck userscript settings, skipping refresh");
                return;
            };
            if config.userscripts != original
                || !matches!(updates.bodies_unchanged(&original).await, Ok(true))
            {
                log::warn!(
                    "Userscripts changed during automatic refresh, skipping stale downloads"
                );
                return;
            }
            updates.publish(&mut config.userscripts).await;
            config
        };
        reload_userscripts(&self.scripts, &current, &self.client).await;
        log::info!("Updated filters and userscripts");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn library_and_management_submissions_preserve_both_orders() {
        let updater = ConfigurationUpdater::new();
        let mut older = Configuration::new_default().await.unwrap();
        older.custom_filters = vec!["/old.js".into()];
        let mut newer = older.clone();
        newer.custom_filters = vec!["/new.js".into()];
        for library_first in [true, false] {
            let permit = updater.queue.reserve().await.unwrap();
            if library_first {
                updater.tx.send(older.clone()).await.unwrap();
                permit.send(newer.clone().into()).unwrap();
            } else {
                permit.send(older.clone().into()).unwrap();
                updater.tx.send(newer.clone()).await.unwrap();
            }
            for expected in [&older, &newer] {
                let job = Inbox::next(&updater.inbox).await.unwrap();
                assert_eq!(job.config.custom_filters, expected.custom_filters);
            }
        }
    }

    #[tokio::test]
    async fn shutdown_between_reserve_and_send_releases_receipt_and_refresh() {
        let config = Configuration::new_default().await.unwrap();
        for before_send in [true, false] {
            let updater = ConfigurationUpdater::new();
            let queue = updater.queue.clone();
            let permit = queue.reserve().await.unwrap();
            let refresh = Arc::new(Mutex::new(()));
            let (applied, receipt) = oneshot::channel();
            let job = Rebuild {
                applied: Some(applied),
                refresh: Some(refresh.clone().lock_owned().await),
                ..config.clone().into()
            };
            if before_send {
                drop(updater);
                assert!(permit.send(job).is_err());
            } else {
                permit.send(job).unwrap();
                drop(updater);
            }
            assert!(timeout(Duration::from_secs(1), receipt)
                .await
                .unwrap()
                .is_err());
            assert!(refresh.try_lock().is_ok());
            assert!(queue.reserve().await.is_none());
        }
    }
}
