//! Per-connection in-memory tool catalog cache with TTL eviction and byte-budget leases.
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::time::Instant;

use crate::budget::Leased;

// shortcut: fixed 60s TTL plus explicit --refresh bypass; add a config knob only if per-server tuning is needed.
pub const DEFAULT_TOOL_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct CachedToolCatalog {
    pages: Leased<Vec<Value>>,
    names: Leased<HashSet<String>>,
    fetched_at: Instant,
}

impl CachedToolCatalog {
    pub fn new(
        pages: Leased<Vec<Value>>,
        names: Leased<HashSet<String>>,
        fetched_at: Instant,
    ) -> Self {
        Self {
            pages,
            names,
            fetched_at,
        }
    }

    pub fn pages(&self) -> &[Value] {
        &self.pages
    }

    pub fn names(&self) -> &HashSet<String> {
        &self.names
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.fetched_at) >= DEFAULT_TOOL_CACHE_TTL
    }

    pub fn find_tool(&self, name: &str) -> Option<&Value> {
        self.pages
            .iter()
            .filter_map(|page| page.get("tools").and_then(Value::as_array))
            .flatten()
            .find(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
    }

    pub fn into_pages(self) -> Leased<Vec<Value>> {
        self.pages
    }
}

/// Short synchronous mutex around the latest tool catalog snapshot; never held across `.await`.
#[derive(Debug, Default)]
struct CacheState {
    catalog: Option<Arc<CachedToolCatalog>>,
    invalidated: bool,
}

#[derive(Debug, Default)]
pub struct ToolCatalogCache {
    inner: Mutex<CacheState>,
}

impl ToolCatalogCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_fresh(&self, now: Instant) -> Option<Arc<CachedToolCatalog>> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match guard.catalog.as_ref() {
            Some(entry) if !entry.is_expired(now) => Some(Arc::clone(entry)),
            Some(_) => {
                guard.catalog = None;
                None
            }
            None => None,
        }
    }

    pub(super) fn begin_refresh(&self) {
        *self.inner.lock().unwrap_or_else(|p| p.into_inner()) = CacheState::default();
    }

    pub fn store(&self, catalog: Arc<CachedToolCatalog>) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).catalog = Some(catalog);
    }

    pub(super) fn store_refreshed(&self, catalog: Arc<CachedToolCatalog>) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !guard.invalidated {
            guard.catalog = Some(catalog);
        }
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.catalog = None;
        // Public notification observers must not re-enable an invalidated refresh.
        guard.invalidated = true;
    }

    pub fn evict_if_expired(&self, now: Instant) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard
            .catalog
            .as_ref()
            .is_some_and(|entry| entry.is_expired(now))
        {
            guard.catalog = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::ByteBudget;
    use serde_json::json;

    fn sample_catalog(budget: &Arc<ByteBudget>, fetched_at: Instant) -> Arc<CachedToolCatalog> {
        let pages = Leased::new(
            vec![json!({"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]})],
            budget.try_acquire(128).unwrap(),
        );
        let names = Leased::new(
            HashSet::from(["echo".to_owned()]),
            budget.try_acquire(16).unwrap(),
        );
        Arc::new(CachedToolCatalog::new(pages, names, fetched_at))
    }

    #[test]
    fn ttl_hit_expiry_and_clear_release_byte_leases() {
        let budget = ByteBudget::new(1024);
        let cache = ToolCatalogCache::new();
        let t0 = Instant::now();
        cache.store(sample_catalog(&budget, t0));
        assert_eq!(budget.used(), 144);

        let hit = cache
            .get_fresh(t0 + DEFAULT_TOOL_CACHE_TTL - Duration::from_millis(1))
            .expect("cache should be fresh before TTL");
        assert!(hit.names().contains("echo"));
        assert!(hit.find_tool("echo").is_some());
        drop(hit);

        assert!(cache.get_fresh(t0 + DEFAULT_TOOL_CACHE_TTL).is_none());
        assert_eq!(budget.used(), 0);

        cache.store(sample_catalog(&budget, t0));
        assert_eq!(budget.used(), 144);
        cache.evict_if_expired(t0 + DEFAULT_TOOL_CACHE_TTL - Duration::from_secs(1));
        assert_eq!(budget.used(), 144);
        cache.evict_if_expired(t0 + DEFAULT_TOOL_CACHE_TTL);
        assert_eq!(budget.used(), 0);

        cache.store(sample_catalog(&budget, t0));
        assert_eq!(budget.used(), 144);
        cache.clear();
        assert_eq!(budget.used(), 0);

        cache.store(sample_catalog(&budget, t0));
        assert!(cache.get_fresh(t0).is_some());
        cache.clear();
        assert_eq!(budget.used(), 0);
    }
}
