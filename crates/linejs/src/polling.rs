//! Receiving events by polling `sync`.

use std::collections::VecDeque;
use std::time::Duration;

use futures_util::Stream;
use linejs_types::{Operation, SyncResponse};

use crate::talk::SyncOptions;
use crate::{Client, Result};

/// Revisions already seen. Save it to resume where a previous run stopped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncState {
	pub revision: i64,
	pub global_rev: i64,
	pub individual_rev: i64,
}

impl SyncState {
	/// Advances the revisions past a sync response, the way linejs does.
	pub fn update(&mut self, res: &SyncResponse) {
		if let Some(next) = res.full_sync_response.as_ref().and_then(|f| f.next_revision) {
			self.revision = next;
		}
		if let Some(ops) = &res.operation_response {
			if let Some(rev) = ops.global_events.as_ref().and_then(|g| g.last_revision) {
				self.global_rev = rev;
			}
			if let Some(rev) = ops.individual_events.as_ref().and_then(|i| i.last_revision) {
				self.individual_rev = rev;
			}
			for op in ops.operations.iter().flatten() {
				if let Some(rev) = op.revision {
					self.revision = self.revision.max(rev);
				}
			}
		}
	}
}

/// Polls `sync` and hands out operations one at a time.
///
/// ```no_run
/// # async fn f(client: linejs::Client) -> linejs::Result<()> {
/// use linejs::types::OpType;
///
/// let mut poller = client.poller();
/// loop {
///     let op = poller.next().await?;
///     if op.r#type == Some(OpType::RECEIVE_MESSAGE) {
///         println!("{:?}", op.message.and_then(|m| m.text));
///     }
/// }
/// # }
/// ```
pub struct TalkPoller {
	client: Client,
	state: SyncState,
	queue: VecDeque<Operation>,
	interval: Duration,
	polled: bool,
}

impl Client {
	/// A poller starting from scratch.
	pub fn poller(&self) -> TalkPoller {
		self.poller_from(SyncState::default())
	}

	/// A poller resuming from saved revisions.
	pub fn poller_from(&self, state: SyncState) -> TalkPoller {
		TalkPoller {
			client: self.clone(),
			state,
			queue: VecDeque::new(),
			interval: Duration::from_millis(100),
			polled: false,
		}
	}
}

impl TalkPoller {
	/// Pause between polls. Default: 100 ms.
	pub fn interval(mut self, interval: Duration) -> Self {
		self.interval = interval;
		self
	}

	pub fn state(&self) -> SyncState {
		self.state
	}

	/// Runs one `sync` and returns its operations.
	pub async fn poll(&mut self) -> Result<Vec<Operation>> {
		if self.polled {
			tokio::time::sleep(self.interval).await;
		}
		self.polled = true;
		let res = self
			.client
			.talk()
			.sync(&SyncOptions {
				revision: self.state.revision,
				global_rev: self.state.global_rev,
				individual_rev: self.state.individual_rev,
				..SyncOptions::default()
			})
			.await?;
		self.state.update(&res);
		Ok(res.operation_response.and_then(|o| o.operations).unwrap_or_default())
	}

	/// Waits for the next operation. An error leaves the poller usable: call
	/// again to keep polling.
	pub async fn next(&mut self) -> Result<Operation> {
		loop {
			if let Some(op) = self.queue.pop_front() {
				return Ok(op);
			}
			let ops = self.poll().await?;
			self.queue.extend(ops);
		}
	}

	/// The operations as an endless stream. Errors are yielded, and polling
	/// continues after them.
	pub fn into_stream(self) -> impl Stream<Item = Result<Operation>> + Send {
		futures_util::stream::unfold(self, |mut poller| async move {
			let item = poller.next().await;
			Some((item, poller))
		})
	}
}

#[cfg(test)]
mod tests {
	use linejs_types::{FullSyncResponse, OperationResponse, TGlobalEvents};

	use super::*;

	#[test]
	fn advances_revisions() {
		let mut s = SyncState::default();
		s.update(&SyncResponse {
			full_sync_response: Some(FullSyncResponse { next_revision: Some(10), ..Default::default() }),
			..Default::default()
		});
		assert_eq!(s.revision, 10);
		s.update(&SyncResponse {
			operation_response: Some(OperationResponse {
				operations: Some(vec![
					Operation { revision: Some(11), ..Default::default() },
					Operation { revision: Some(12), ..Default::default() },
				]),
				global_events: Some(TGlobalEvents { last_revision: Some(99), ..Default::default() }),
				..Default::default()
			}),
			..Default::default()
		});
		assert_eq!(s, SyncState { revision: 12, global_rev: 99, individual_rev: 0 });
	}
}
