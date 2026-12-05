//! An unofficial LINE client library for Rust, ported from
//! [linejs](https://github.com/evex-dev/linejs).
//!
//! ```no_run
//! use linejs::{Client, Device, SendMessage};
//! use linejs::types::OpType;
//!
//! # async fn run() -> linejs::Result<()> {
//! let client = Client::new(Device::DesktopWin)?;
//! let profile = client.login_with_token(&std::env::var("LINE_AUTH_TOKEN").unwrap()).await?;
//! println!("logged in as {:?}", profile.display_name);
//!
//! let mut poller = client.poller();
//! loop {
//!     let op = poller.next().await?;
//!     if op.r#type != Some(OpType::RECEIVE_MESSAGE) {
//!         continue;
//!     }
//!     if let Some(msg) = op.message {
//!         if msg.text.as_deref() == Some("ping") {
//!             client.talk().reply_text(&msg, "pong").await?;
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! Scope of this version: QR code and auth-token login (with v3 refresh), the plain
//! and LEGY-encrypted transports, a typed TalkService subset, `sync`
//! polling, E2EE (Letter Sealing) messages and media, and
//! [`Client::call`] for any other method in the schema. Plain media, email
//! login, Square and push are not ported yet.

pub mod auth_token;
mod client;
mod contacts;
mod device;
mod e2ee;
mod error;
mod legy;
mod login_keys;
mod mime;
mod obs;
mod polling;
mod qr_login;
mod request;
pub mod secure_storage;
pub mod storage;
mod talk;

pub use auth_token::AuthTokenCredential;
pub use client::{Client, ClientBuilder, DEFAULT_ENDPOINT, DEFAULT_OBS_ENDPOINT, LegyMode};
pub use contacts::{Friend, RELATION_PATH};
pub use device::{Device, DeviceDetails, UnknownDevice};
pub use e2ee::{E2EE, GroupKey};
pub use error::{Error, Result, ServerError, ServerException};
pub use login_keys::E2EEKeyPair;
pub use obs::{MediaFile, MediaKind, Obs, UploadMedia};
pub use polling::{SyncState, TalkPoller};
pub use qr_login::{QrLoginEvent, QrLoginOptions};
pub use secure_storage::{EncryptedFileStorage, FileState, Opened, SecureStorageError};
pub use storage::{FileStorage, MemoryStorage, Storage};
pub use talk::{SYNC_PATH, SendMessage, SyncOptions, TALK_PATH, Talk, reply_target};

/// Thrift values and protocols.
pub use linejs_thrift as thrift;
/// Generated LINE Thrift types.
pub use linejs_types as types;
