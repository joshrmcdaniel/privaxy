use super::{ManagementError, PrivaxyHandle, Result};
use crate::{configuration::StatisticsConfig, statistics::history::HistoryStore};
use futures::{stream, Stream};
use privaxy_types::statistics::{
    HistoryEvent, HistoryQuery, HistoryResponse, StatisticsEvent, StatisticsSettings,
    StatisticsSettingsResponse,
};
use std::time::Duration;

impl PrivaxyHandle {
    pub fn statistics(&self) -> StatisticsEvent {
        self.0.server.statistics.get_serialized()
    }

    /// Send the initial snapshot immediately, then only changes.
    pub fn watch_statistics(&self) -> impl Stream<Item = StatisticsEvent> + Send + 'static {
        let statistics = self.0.server.statistics.clone();
        stream::unfold((statistics, None), |(statistics, last)| async move {
            loop {
                if last.is_some() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let next = statistics.get_serialized();
                if Some(&next) != last.as_ref() {
                    return Some((next.clone(), (statistics, Some(next))));
                }
            }
        })
    }

    fn history_store(&self) -> Result<&HistoryStore> {
        self.0
            .server
            .statistics
            .history
            .as_ref()
            .ok_or_else(|| ManagementError::Apply("Statistics worker unavailable".into()))
    }

    pub async fn statistics_settings(&self) -> Result<StatisticsSettingsResponse> {
        let edit = self.edit().await?;
        Ok(StatisticsSettingsResponse {
            config: edit.config.statistics.into(),
            status: self.history_store()?.status(),
        })
    }

    pub async fn set_statistics_settings(
        &self,
        settings: StatisticsSettings,
    ) -> Result<StatisticsSettingsResponse> {
        let config = StatisticsConfig::from(settings);
        config.validate().map_err(ManagementError::Invalid)?;
        let mut edit = self.edit().await?;
        edit.config.statistics = config;
        edit.save().await?;
        // A saved opt-in and a working database are distinct. Report a paused
        // database alongside the saved settings, allowing a retry on next save.
        let applied = self
            .0
            .server
            .statistics
            .configure_history(edit.config.statistics.clone())
            .await;
        let status = self.history_store()?.status();
        if let Err(error) = applied {
            if status.error.is_none() {
                return Err(ManagementError::Apply(error));
            }
            log::error!("Could not apply statistics settings: {error}");
        }
        Ok(StatisticsSettingsResponse {
            config: edit.config.statistics.into(),
            status,
        })
    }

    pub async fn history(&self, query: HistoryQuery) -> Result<HistoryResponse> {
        query.validate().map_err(ManagementError::Invalid)?;
        self.history_store()?
            .query(query)
            .await
            .map_err(ManagementError::Apply)
    }

    pub async fn clear_history(&self) -> Result<()> {
        let _guard = self.0.server.configuration_save_lock.lock().await;
        self.history_store()?
            .clear()
            .await
            .map_err(ManagementError::Apply)
    }

    /// Query committed batches only. Coalesce bursts without forcing writes
    /// or queueing snapshots while a slow subscriber is still reading one.
    pub fn watch_history(
        &self,
        query: HistoryQuery,
    ) -> Result<impl Stream<Item = HistoryEvent> + Send + 'static> {
        query.validate().map_err(ManagementError::Invalid)?;
        let history = self.history_store()?.clone();
        let updates = history.subscribe();
        Ok(stream::unfold(
            (history, updates, query, None),
            |(history, mut updates, query, hour)| async move {
                let current_hour = || chrono::Utc::now().timestamp() / 3600;
                if let Some(previous) = hour {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    while current_hour() == previous {
                        tokio::select! {
                            changed = updates.changed() => {
                                changed.ok()?;
                                break;
                            }
                            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                        }
                    }
                }
                updates.borrow_and_update();
                let hour = current_hour();
                let update = match history.query_committed(query.clone()).await {
                    Ok(snapshot) => HistoryEvent::Snapshot {
                        snapshot: Box::new(snapshot),
                    },
                    Err(error) => HistoryEvent::Error { error },
                };
                Some((update, (history, updates, query, Some(hour))))
            },
        ))
    }
}
