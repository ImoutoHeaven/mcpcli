use super::common::{StreamConfig, check_running};
use super::source::SourceUnit;
use crate::{
    budget::{ByteBudget, ByteLease, Leased},
    events_exec::CursorStore,
    ipc::Failure,
};
use anyhow::Result;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(super) type Cursor = Leased<Option<String>>;

fn reserve(bytes: usize, budget: &Arc<ByteBudget>) -> Result<ByteLease> {
    budget.try_acquire(bytes).ok_or_else(|| {
        Failure::new(
            1,
            "memory_limit_exceeded",
            "event cursor exceeds the active memory limit",
        )
        .into()
    })
}

fn copy_cursor(cursor: Option<&str>, budget: &Arc<ByteBudget>) -> Result<Cursor> {
    let lease = reserve(cursor.map_or(0, str::len), budget)?;
    Ok(Leased::new(cursor.map(str::to_owned), lease))
}

pub(super) fn initial_cursor(config: &StreamConfig, budget: &Arc<ByteBudget>) -> Result<Cursor> {
    if let (None, Some(store)) = (&config.initial_cursor, &config.cursor_file) {
        let saved = store.read()?;
        let lease = reserve(saved.as_ref().map_or(0, String::capacity), budget)?;
        return Ok(Leased::new(saved, lease));
    }
    copy_cursor(config.initial_cursor.as_deref(), budget)
}

pub(super) fn persist_cursor(
    config: &StreamConfig,
    current: &mut Cursor,
    unit: &SourceUnit<'_>,
    delivered: usize,
    cancel: &CancellationToken,
    budget: &Arc<ByteBudget>,
) -> Result<()> {
    check_running(config.deadline, cancel)?;
    if delivered != unit.payloads.len() || current.as_deref() == unit.cursor {
        return Ok(());
    }
    if let (Some(_), Some(cursor)) = (&config.cursor_file, unit.cursor) {
        CursorStore::validate_write(cursor)?;
    }
    // The new token outlives the response. Reserve before replacing the durable copy.
    let next = copy_cursor(unit.cursor, budget)?;
    check_running(config.deadline, cancel)?;
    if let Some(store) = &config.cursor_file {
        match unit.cursor {
            Some(cursor) => store.write(cursor)?,
            None => store.clear()?,
        }
    }
    *current = next;
    Ok(())
}
