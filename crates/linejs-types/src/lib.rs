//! LINE Thrift types, generated from the schema in
//! [`@evex-dev/linejs-types`](https://github.com/evex-dev/linejs/tree/main/packages/types).
//!
//! Names follow the schema, including the obfuscated ones (`Pb1_C13154r6`);
//! a few have friendlier aliases, such as [`Operation`] and [`SyncResponse`].
//! Every struct field is optional, since LINE omits fields freely. Enums keep
//! values they do not know in an `Unknown` variant.
//!
//! ```
//! use linejs_thrift::{Protocol, ThriftStruct};
//! use linejs_types::{ContentType, Message};
//!
//! let msg = Message {
//!     to: Some("u0123".into()),
//!     text: Some("hi".into()),
//!     content_type: Some(ContentType::NONE),
//!     ..Default::default()
//! };
//! let bytes = Protocol::Compact.encode_struct(&msg.to_struct());
//! let back = Message::from_struct(&Protocol::Compact.decode_struct(&bytes).unwrap());
//! assert_eq!(back, msg);
//! ```

#![allow(non_camel_case_types)]

#[doc(hidden)]
pub mod macros;

pub use linejs_thrift::{ThriftStruct, ThriftType};
pub use macros::ThriftEnum;

#[rustfmt::skip]
#[allow(clippy::all)]
mod generated;
pub use generated::*;
