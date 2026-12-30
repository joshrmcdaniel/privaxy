//! In-memory record of filter lists that failed to download or validate.
//!
//! Filter lists are refreshed in the background (periodically and on
//! configuration changes), so a list whose URL went stale fails silently from
//! the operator's point of view. The updater records those failures here; the
//! web GUI surfaces them via `GET /api/filters/failures` so the operator can
//! edit the entry's URL or remove it.

use super::filter::{Filter, FilterGroup};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::sync::{Arc, Mutex};

/// A single failing filter list, most recent failure details included.
#[derive(Debug, Clone, Serialize)]
pub struct FilterFailureEntry {
    /// Local cache filename. Multiple entries can own it in an invalid configuration.
    pub file_name: String,
    /// Title of the filter, for display.
    pub title: String,
    /// Remote URL the download failed for.
    pub url: String,
    /// Group of the filter.
    pub group: FilterGroup,
    /// The last download/validation error, verbatim.
    pub last_error: String,
    /// When the filter last failed to update (RFC 3339 via chrono's serde).
    pub last_seen: DateTime<Utc>,
    /// How many consecutive failed update attempts have been observed.
    pub count: u64,
}

impl FilterFailureEntry {
    fn new(filter: &Filter, error: &str, count: u64) -> Self {
        Self {
            file_name: filter.file_name.clone(),
            title: filter.title.clone(),
            url: filter.url.to_string(),
            group: filter.group,
            last_error: error.to_owned(),
            last_seen: Utc::now(),
            count,
        }
    }

    fn matches(&self, filter: &Filter) -> bool {
        self.file_name == filter.file_name && self.url == filter.url.as_str()
    }

    fn update_metadata(&mut self, filter: &Filter) {
        self.title.clone_from(&filter.title);
        self.group = filter.group;
    }
}

// Download failures survive a cache hit. Filename conflicts instead disappear
// as soon as the configuration has a single owner for that cache.
#[derive(Debug, Default)]
struct Failures {
    downloads: Vec<FilterFailureEntry>,
    conflicts: Vec<FilterFailureEntry>,
}

impl Failures {
    // Report one current problem per list. A conflict takes precedence, but
    // resolving it cannot establish that the last download succeeded.
    fn visible(&self) -> impl Iterator<Item = &FilterFailureEntry> {
        self.downloads
            .iter()
            .rev()
            .filter(|entry| {
                !self
                    .conflicts
                    .iter()
                    .any(|conflict| conflict.file_name == entry.file_name)
            })
            .chain(&self.conflicts)
    }
}

/// Cheaply-cloneable shared store of filter update failures. Lock scopes are
/// short and never held across an await point. The store is inherently
/// bounded: entries only exist for filters present in the configuration.
#[derive(Debug, Clone, Default)]
pub struct FilterFailureStore(Arc<Mutex<Failures>>);

impl FilterFailureStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count failed attempts for the same subscription, including its URL.
    pub fn record(&self, filter: &Filter, error: &str) {
        let mut failures = self.0.lock().unwrap();
        let entries = &mut failures.downloads;
        let count = match entries.iter().position(|entry| entry.matches(filter)) {
            Some(index) => entries.swap_remove(index).count + 1,
            None => 1,
        };
        entries.push(FilterFailureEntry::new(filter, error, count));
    }

    /// Drop the entry for `file_name`, if any. Called after a successful
    /// update and after the operator edits or removes the filter.
    pub fn clear(&self, file_name: &str) {
        let mut failures = self.0.lock().unwrap();
        failures
            .downloads
            .retain(|entry| entry.file_name != file_name);
        failures
            .conflicts
            .retain(|entry| entry.file_name != file_name);
    }

    pub(crate) fn failed_lists(&self) -> usize {
        self.0.lock().unwrap().visible().count()
    }

    /// Snapshot of the tracked failures, most recently failed first.
    pub fn entries(&self) -> Vec<FilterFailureEntry> {
        let mut entries: Vec<_> = self.0.lock().unwrap().visible().cloned().collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.last_seen));
        entries
    }

    /// Reconcile the store with a freshly-applied configuration: drop entries
    /// whose filter no longer exists or was disabled, and refresh the display
    /// metadata of the ones that remain (a title or group edit keeps the same
    /// file name).
    pub fn sync_with_filters(&self, filters: &[Filter]) {
        self.reconcile(filters, false);
    }

    /// Count conflicts once per load, even when both download staging and
    /// engine construction must skip the same shared cache.
    pub(super) fn begin_load(&self, filters: &[Filter]) {
        self.reconcile(filters, true);
    }

    fn reconcile(&self, filters: &[Filter], loading: bool) {
        let duplicates = super::duplicate_names(filters.iter().map(|f| f.file_name.as_str()));
        let mut failures = self.0.lock().unwrap();
        failures.downloads.retain_mut(|entry| {
            let Some(filter) = filters.iter().find(|f| f.enabled && entry.matches(f)) else {
                return false;
            };
            entry.update_metadata(filter);
            true
        });

        let mut previous = std::mem::take(&mut failures.conflicts);
        for filter in filters
            .iter()
            .filter(|f| f.enabled && duplicates.contains(&f.file_name))
        {
            // Consume each prior row at most once, even for identical copies.
            let old = previous
                .iter()
                .position(|entry| entry.matches(filter))
                .map(|index| previous.swap_remove(index));
            if loading {
                failures.conflicts.push(FilterFailureEntry::new(
                    filter,
                    &super::ConfigurationError::DuplicateFilterFileName.to_string(),
                    old.map_or(1, |entry| entry.count + 1),
                ));
            } else if let Some(mut entry) = old {
                entry.update_metadata(filter);
                failures.conflicts.push(entry);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    fn make_filter(file_name: &str, title: &str, enabled: bool) -> Filter {
        Filter {
            enabled,
            title: title.to_string(),
            group: FilterGroup::Ads,
            file_name: file_name.to_string(),
            url: Url::parse("https://example.com/list.txt").unwrap(),
        }
    }

    #[test]
    fn record_dedupes_by_subscription_and_bumps_count() {
        let store = FilterFailureStore::new();
        let filter = make_filter("abc.txt", "Some list", true);

        store.record(&filter, "first error");
        store.record(&filter, "second error");

        let entries = store.entries();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.file_name, "abc.txt");
        assert_eq!(entry.count, 2);
        assert_eq!(entry.last_error, "second error");
    }

    #[test]
    fn record_moves_repeated_filter_to_front() {
        let store = FilterFailureStore::new();
        store.record(&make_filter("a.txt", "A", true), "error");
        store.record(&make_filter("b.txt", "B", true), "error");
        store.record(&make_filter("a.txt", "A", true), "error");

        let file_names: Vec<String> = store
            .entries()
            .into_iter()
            .map(|entry| entry.file_name)
            .collect();
        assert_eq!(file_names, vec!["a.txt", "b.txt"]);
    }

    #[test]
    fn clear_drops_entry() {
        let store = FilterFailureStore::new();
        store.record(&make_filter("a.txt", "A", true), "error");

        store.clear("a.txt");
        assert!(store.entries().is_empty());
    }

    #[test]
    fn conflicts_count_enabled_rows_once_per_load_even_for_identical_sources() {
        let store = FilterFailureStore::new();
        let first = make_filter("shared.txt", "First", true);
        let mut second = make_filter("shared.txt", "Second", true);
        second.url = Url::parse("https://other.test/list.txt").unwrap();
        let mut filters = [first.clone(), second.clone(), second];
        store.begin_load(&filters);
        store.sync_with_filters(&filters);
        let entries = store.entries();
        assert_eq!(store.failed_lists(), 3);
        for filter in &filters {
            let matching: Vec<_> = entries.iter().filter(|e| e.matches(filter)).collect();
            assert_eq!(matching.len(), if filter.title == "First" { 1 } else { 2 });
            assert!(matching
                .iter()
                .all(|entry| entry.count == 1 && entry.title == filter.title));
        }
        filters[1].enabled = false;
        store.begin_load(&filters);
        assert_eq!(store.failed_lists(), 2);
        assert!(store.entries().iter().all(|entry| entry.count == 2));
        filters[2].enabled = false;
        store.begin_load(&filters);
        assert_eq!(store.failed_lists(), 1);
        assert_eq!(store.entries()[0].count, 3);
        store.begin_load(&[first]);
        assert!(store.entries().is_empty());
    }

    #[test]
    fn resolving_a_conflict_reveals_an_unresolved_download_failure() {
        let store = FilterFailureStore::new();
        let original = make_filter("shared.txt", "Original", true);
        let mut other = make_filter("shared.txt", "Other", true);
        other.url = Url::parse("https://other.test/list.txt").unwrap();
        store.record(&original, "download failed");
        store.begin_load(&[original.clone(), other]);
        assert_eq!(store.failed_lists(), 2);
        assert!(store
            .entries()
            .iter()
            .all(|entry| entry.last_error.contains("Duplicate")));
        store.sync_with_filters(std::slice::from_ref(&original));
        store.begin_load(&[original]);
        assert_eq!(store.failed_lists(), 1);
        assert_eq!(store.entries()[0].last_error, "download failed");
        store.clear("shared.txt");
        assert_eq!(store.failed_lists(), 0);
    }

    #[test]
    fn replacing_a_source_does_not_transfer_the_previous_download_error() {
        let store = FilterFailureStore::new();
        let mut filter = make_filter("list.txt", "Old", true);
        store.record(&filter, "old source is unavailable");
        filter.url = Url::parse("https://replacement.test/list.txt").unwrap();
        store.begin_load(&[filter]);
        assert_eq!(store.failed_lists(), 0);
    }

    #[test]
    fn sync_with_filters_prunes_removed_and_disabled_filters() {
        let store = FilterFailureStore::new();
        store.record(&make_filter("removed.txt", "Removed", true), "error");
        store.record(&make_filter("disabled.txt", "Disabled", true), "error");
        store.record(&make_filter("kept.txt", "Old title", true), "error");

        store.sync_with_filters(&[
            make_filter("disabled.txt", "Disabled", false),
            make_filter("kept.txt", "New title", true),
        ]);

        let entries = store.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name, "kept.txt");
        // Metadata is refreshed from the configuration entry.
        assert_eq!(entries[0].title, "New title");
    }
}
