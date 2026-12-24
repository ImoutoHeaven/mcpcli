use super::common::{StreamConfig, check_running};
use super::source::SourceUnit;
use anyhow::Result;
use tokio_util::sync::CancellationToken;

pub(super) fn initial_cursor(config: &StreamConfig) -> Result<Option<String>> {
    match (&config.initial_cursor, &config.cursor_file) {
        (Some(c), _) => Ok(Some(c.clone())),
        (None, Some(store)) => Ok(store.read()?),
        (None, None) => Ok(None),
    }
}

pub(super) fn persist_cursor(
    config: &StreamConfig,
    current: &mut Option<String>,
    unit: &SourceUnit<'_>,
    delivered: usize,
    cancel: &CancellationToken,
) -> Result<()> {
    check_running(config.deadline, cancel)?;
    if delivered != unit.payloads.len() || current.as_deref() == unit.cursor {
        return Ok(());
    }
    if let Some(store) = &config.cursor_file {
        match unit.cursor {
            Some(cursor) => store.write(cursor)?,
            None => store.clear()?,
        }
    }
    *current = unit.cursor.map(str::to_owned);
    Ok(())
}
