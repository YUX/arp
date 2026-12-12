//! Bound simultaneous mailbox data from the storage worker to the last
//! response byte. A slow reader keeps its allocation charged until the HTTP
//! stack releases it. Waiting long polls do not hold a reservation.

use std::sync::Arc;

use axum::body::Bytes;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::value::RawValue;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::db::MessageRow;
use crate::error::RelayError::{self, DbError, RateLimited};
use crate::MAX_CONTROL_BYTES;

pub(crate) const DOWNLOAD_BUDGET: usize = 64 * 1024 * 1024;

// JSON wrapper punctuation plus a signed 64-bit sequence or cursor.
pub(crate) const FRAME_BYTES: usize = 64;

#[derive(Serialize)]
pub(crate) struct PendingPage {
    messages: Vec<MessageRow>,
    next_cursor: i64,
    #[serde(skip)]
    permit: Option<OwnedSemaphorePermit>,
}

impl Serialize for MessageRow {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Entry<'a> {
            seq: i64,
            envelope: &'a RawValue,
        }
        // Validate each stored value without allocating a second list or
        // permitting malformed legacy records to splice in additional JSON.
        let envelope =
            serde_json::from_str(&self.envelope_json).map_err(serde::ser::Error::custom)?;
        Entry {
            seq: self.seq,
            envelope,
        }
        .serialize(serializer)
    }
}

struct ResponseBytes {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for ResponseBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl PendingPage {
    /// Called while the DB worker owns the rows. Reserve before handing any
    /// nonempty result to a suspended request or a blocking renderer.
    pub(crate) fn reserve(
        rows: Vec<MessageRow>,
        after: i64,
        budget: Arc<Semaphore>,
    ) -> Result<Self, RelayError> {
        let next_cursor = rows.last().map(|r| r.seq).unwrap_or(after);
        let permit = if rows.is_empty() {
            None
        } else {
            let bytes = FRAME_BYTES
                + rows
                    .iter()
                    .map(|row| row.envelope_json.len() + FRAME_BYTES)
                    .sum::<usize>();
            let count = u32::try_from(bytes).map_err(|_| RateLimited)?;
            Some(
                budget
                    .try_acquire_many_owned(count)
                    .map_err(|_| RateLimited)?,
            )
        };
        Ok(Self {
            messages: rows,
            next_cursor,
            permit,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.messages.len()
    }

    pub(crate) async fn render(mut self) -> Result<Response, RelayError> {
        let Some(permit) = self.permit.take() else {
            return Ok(axum::Json(self).into_response());
        };
        let capacity = permit.num_permits();
        let encode = move || {
            let mut data = Vec::with_capacity(capacity);
            serde_json::to_writer(&mut data, &self).map_err(|e| DbError(e.to_string()))?;
            debug_assert!(data.len() <= capacity);
            Ok::<_, RelayError>(Bytes::from_owner(ResponseBytes {
                data,
                _permit: permit,
            }))
        };
        let bytes = if capacity > MAX_CONTROL_BYTES {
            tokio::task::spawn_blocking(encode)
                .await
                .map_err(|e| DbError(e.to_string()))??
        } else {
            encode()?
        };
        Ok(([(CONTENT_TYPE, "application/json")], bytes).into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(encoded: &str) -> Vec<MessageRow> {
        vec![MessageRow {
            seq: i64::MAX,
            envelope_json: encoded.to_owned(),
        }]
    }

    #[tokio::test]
    async fn capacity_follows_slow_reader_and_is_reclaimed_on_drop() -> anyhow::Result<()> {
        let budget = Arc::new(Semaphore::new(130));
        let request = || PendingPage::reserve(one("{}"), 0, budget.clone());
        let response = request()?.render().await?;
        assert_eq!(budget.available_permits(), 0);
        assert!(matches!(request(), Err(RateLimited)));
        let empty = PendingPage::reserve(vec![], 42, budget.clone())?
            .render()
            .await?;
        assert_eq!(empty.status(), 200);
        let body = axum::body::to_bytes(response.into_body(), 130).await?;
        let last = body.slice(1..);
        drop(body);
        assert_eq!(budget.available_permits(), 0);
        drop(last);
        drop(request()?);
        assert_eq!(budget.available_permits(), 130);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_stored_json_releases_capacity() -> anyhow::Result<()> {
        let budget = Arc::new(Semaphore::new(DOWNLOAD_BUDGET));
        for input in ["{},{}", &format!("{}!", " ".repeat(MAX_CONTROL_BYTES))] {
            let page = PendingPage::reserve(one(input), 0, budget.clone())?;
            assert!(matches!(page.render().await, Err(DbError(_))));
            assert_eq!(budget.available_permits(), DOWNLOAD_BUDGET);
        }
        Ok(())
    }
}
