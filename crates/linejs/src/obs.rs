//! E2EE media: images, GIFs, videos, audio and files, ported from linejs's
//! `base/obs` and the media part of `base/e2ee`.
//!
//! The media is encrypted with a random 32-byte key material and uploaded
//! to OBS, LINE's media server. A small E2EE message then carries the key
//! material and file name to the chat, and points to the object.
//!
//! From the key material, HKDF-SHA256 (info `"FileEncryption"`) derives an
//! AES-256-CTR key, an HMAC-SHA256 key and a nonce. The uploaded object is
//! the ciphertext followed by its 32-byte HMAC tag. For a video, the tag
//! covers the SHA-256 of each 128 KiB ciphertext chunk, so that players can
//! check it while streaming.

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use linejs_thrift::{Protocol, Struct, TType, Value};
use linejs_types::{ContentType, Message};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::talk::SendMessage;
use crate::{Client, Error, Result, mime};

type Aes256Ctr = ctr::Ctr32BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Chunk size of the video tag and of the `__ud-hash` object.
const TAG_CHUNK: usize = 128 * 1024;
const TAG_LEN: usize = 32;

/// What kind of media to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
	Image,
	/// An animated image; sent as an image.
	Gif,
	Video,
	Audio,
	File,
}

impl MediaKind {
	/// The OBS namespace (`SID`) of E2EE media.
	fn namespace(self) -> &'static str {
		match self {
			Self::Image | Self::Gif => "emi",
			Self::Video => "emv",
			Self::Audio => "ema",
			Self::File => "emf",
		}
	}

	fn content_type(self) -> ContentType {
		match self {
			Self::Image | Self::Gif => ContentType::IMAGE,
			Self::Video => ContentType::VIDEO,
			Self::Audio => ContentType::AUDIO,
			Self::File => ContentType::FILE,
		}
	}
}

/// Media to send with [`Obs::send_media`].
#[derive(Debug, Clone)]
pub struct UploadMedia {
	/// A user (`u...`) or group (`c...`) mid.
	pub to: String,
	pub kind: MediaKind,
	pub data: Vec<u8>,
	/// Shown in the chat. Default: `line.<extension>`.
	pub file_name: Option<String>,
	/// Picks the extension when there is no file name, and is a video's
	/// content type on OBS (default `video/mp4`).
	pub mime_type: Option<String>,
	/// A thumbnail for an image or video. An image without one uses itself.
	pub preview: Option<Vec<u8>>,
	/// A video's length, which LINE shows as is.
	pub duration_ms: Option<u64>,
}

impl UploadMedia {
	pub fn new(to: impl Into<String>, kind: MediaKind, data: Vec<u8>) -> Self {
		Self { to: to.into(), kind, data, file_name: None, mime_type: None, preview: None, duration_ms: None }
	}

	pub fn file_name(mut self, name: impl Into<String>) -> Self {
		self.file_name = Some(name.into());
		self
	}

	pub fn mime_type(mut self, mime: impl Into<String>) -> Self {
		self.mime_type = Some(mime.into());
		self
	}

	pub fn preview(mut self, preview: Vec<u8>) -> Self {
		self.preview = Some(preview);
		self
	}

	pub fn duration_ms(mut self, duration_ms: u64) -> Self {
		self.duration_ms = Some(duration_ms);
		self
	}
}

/// A downloaded media file.
#[derive(Clone, PartialEq, Eq)]
pub struct MediaFile {
	/// The sender's file name; may be empty. Strip any directories before
	/// using it as a path.
	pub file_name: String,
	/// The media type the server reported (plain media only).
	pub content_type: Option<String>,
	pub data: Vec<u8>,
}

impl std::fmt::Debug for MediaFile {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("MediaFile")
			.field("file_name", &self.file_name)
			.field("content_type", &self.content_type)
			.field("len", &self.data.len())
			.finish()
	}
}

/// Media upload and download. Get one with [`Client::obs`].
#[derive(Clone, Copy)]
pub struct Obs<'a> {
	client: &'a Client,
}

impl Client {
	pub fn obs(&self) -> Obs<'_> {
		Obs { client: self }
	}
}

impl Obs<'_> {
	/// Encrypts and uploads media, then sends it to the chat as an E2EE
	/// message, as linejs's `uploadMediaByE2EE`.
	pub async fn send_media(&self, media: UploadMedia) -> Result<Message> {
		let to = media.to.as_str();
		if !(to.starts_with('u') || to.starts_with('c')) {
			return Err(Error::InvalidArgument(format!("E2EE media goes to a user or group, not {to}")));
		}
		let kind = media.kind;
		let namespace = kind.namespace();
		let extension = media
			.file_name
			.as_deref()
			.and_then(|name| name.rsplit_once('.').map(|(_, ext)| ext.to_string()))
			.or_else(|| media.mime_type.as_deref().and_then(mime::extension).map(String::from))
			.unwrap_or_else(|| "bin".to_string());
		let media_name = media.file_name.clone().unwrap_or_else(|| format!("line.{extension}"));
		let mut params = vec![("type", "file".to_string())];
		if kind == MediaKind::Gif {
			params.push(("cat", "original".to_string()));
		}

		let key_material: [u8; 32] = rand::random();
		let encrypted = encrypt_media(&media.data, &key_material, kind == MediaKind::Video);
		let object_id = if kind == MediaKind::Video {
			// LINE streams videos from OBS, and only by their name and type.
			let content_type = media.mime_type.as_deref().unwrap_or("video/mp4");
			let path = format!("talk/{namespace}/reqid-{}", uuid());
			self.upload(&path, &params, &media_name, Some(content_type), encrypted.clone()).await?
		} else {
			let path = format!("talk/{namespace}/reqid-{}", uuid());
			self.upload(&path, &params, &uuid(), None, encrypted.clone()).await?
		};

		let preview = match (&media.preview, kind) {
			(Some(preview), MediaKind::Image | MediaKind::Gif | MediaKind::Video) => {
				Some(encrypt_media(preview, &key_material, false))
			}
			// A video tagged by chunks does not open as a preview image.
			(None, MediaKind::Image | MediaKind::Gif) => Some(encrypted.clone()),
			_ => None,
		};
		if let Some(preview) = preview {
			let path = format!("talk/{namespace}/{object_id}__ud-preview");
			let preview_id = self.upload(&path, &params, &uuid(), None, preview).await?;
			if preview_id != object_id {
				return Err(Error::Obs(format!(
					"the preview was stored as {preview_id}, not with its media {object_id}"
				)));
			}
		}
		if kind == MediaKind::Video && encrypted.len() > TAG_LEN {
			// Players check each chunk against this while streaming.
			let digests = chunk_digests(&encrypted[..encrypted.len() - TAG_LEN]);
			let path = format!("talk/{namespace}/{object_id}__ud-hash");
			self.upload(&path, &params, "hash", None, digests).await?;
		}

		let payload =
			serde_json::json!({ "keyMaterial": STANDARD.encode(key_material), "fileName": media_name });
		let chunks = self.client.e2ee().encrypt(to, &payload, kind.content_type()).await?;
		// The LINE app counts a video without its tag.
		let file_size = if kind == MediaKind::Video { encrypted.len() - TAG_LEN } else { encrypted.len() };
		let mut message = SendMessage::text(to, "");
		message.text = None;
		message.content_type = kind.content_type();
		let metadata = &mut message.content_metadata;
		metadata.insert("SID".into(), namespace.into());
		metadata.insert("OID".into(), object_id);
		metadata.insert("FILE_SIZE".into(), file_size.to_string());
		metadata.insert("e2eeVersion".into(), "2".into());
		match kind {
			MediaKind::Video => {
				metadata.insert("e2eeMark".into(), "2".into());
				metadata.insert("contentType".into(), "2".into());
				if let Some(ms) = media.duration_ms.filter(|ms| *ms > 0) {
					metadata.insert("DURATION".into(), ms.to_string());
				}
			}
			MediaKind::Image | MediaKind::Gif => {
				let info = ordered_json(&[
					("category", Json::from("original")),
					("fileSize", Json::from(file_size)),
					("extension", Json::from(extension)),
					("animated", Json::from(kind == MediaKind::Gif)),
				]);
				metadata.insert("MEDIA_CONTENT_INFO".into(), info);
			}
			_ => {}
		}
		self.client.talk().send_raw(message, Some(chunks)).await
	}

	/// Downloads and decrypts the media of an E2EE image, video, audio or
	/// file message. `None` when the message has no E2EE chunks.
	pub async fn download_media(&self, message: &Message) -> Result<Option<MediaFile>> {
		if message.chunks.as_ref().is_none_or(Vec::is_empty) {
			return Ok(None);
		}
		let payload = self.client.e2ee().decrypt_payload(message).await?;
		let key_material = payload["keyMaterial"]
			.as_str()
			.and_then(|k| STANDARD.decode(k).ok())
			.ok_or_else(|| Error::E2EE("the message carries no key material".into()))?;
		let file_name = payload["fileName"].as_str().unwrap_or_default().to_string();
		let metadata = message.content_metadata.as_ref();
		let field = |name: &str| metadata.and_then(|m| m.get(name)).map(String::as_str);
		let (Some(sid), Some(oid)) = (field("SID"), field("OID")) else {
			return Err(Error::Obs("the message names no object (SID, OID)".into()));
		};
		let id = message.id.as_deref().unwrap_or_default();
		let encrypted = self.download(&format!("talk/{sid}/{oid}"), &talk_meta(id)).await?;
		let data = decrypt_media(&encrypted, &key_material)?;
		Ok(Some(MediaFile { file_name, content_type: None, data }))
	}

	/// Downloads the media of an image, video, audio or file message:
	/// decrypted when the message is E2EE (`downloadMediaByE2EE`), by
	/// message id otherwise (`downloadMessageData`).
	pub async fn fetch_media(&self, message: &Message) -> Result<MediaFile> {
		if let Some(file) = self.download_media(message).await? {
			return Ok(file);
		}
		let id =
			message.id.as_deref().filter(|id| !id.is_empty()).ok_or_else(|| {
				Error::InvalidArgument("the message has no id to fetch its media by".into())
			})?;
		let res = self.plain_get(&format!("talk/m/{id}"))?.send().await?;
		let status = res.status();
		if !status.is_success() {
			return Err(Error::Obs(format!("download failed: HTTP {}", status.as_u16())));
		}
		let content_type = res.headers().get("content-type").and_then(|v| v.to_str().ok()).map(String::from);
		let data = res.bytes().await?.to_vec();
		// The name is a nicety: the content is already here.
		let file_name = match self.plain_get(&format!("talk/m/{id}/object_info.obs"))?.send().await {
			Ok(info) if info.status().is_success() => info
				.bytes()
				.await
				.ok()
				.and_then(|b| serde_json::from_slice::<Json>(&b).ok())
				.and_then(|j| j["name"].as_str().map(String::from)),
			_ => None,
		};
		Ok(MediaFile { file_name: file_name.unwrap_or_default(), content_type, data })
	}

	/// Uploads one object and returns its id (`x-obs-oid`).
	async fn upload(
		&self,
		path: &str,
		params: &[(&str, String)],
		name: &str,
		content_type: Option<&str>,
		data: Vec<u8>,
	) -> Result<String> {
		if data.is_empty() {
			return Err(Error::InvalidArgument("no media data to send".into()));
		}
		let mut all =
			vec![("type", Json::from("file")), ("ver", Json::from("2.0")), ("name", Json::from(name))];
		for (key, value) in params {
			match all.iter_mut().find(|(k, _)| k == key) {
				Some(entry) => entry.1 = Json::from(value.as_str()),
				None => all.push((key, Json::from(value.as_str()))),
			}
		}
		let obs_params = STANDARD.encode(ordered_json(&all));
		let res = self
			.request(reqwest::Method::POST, path)?
			.header("content-type", content_type.unwrap_or("application/octet-stream"))
			.header("x-obs-params", obs_params)
			.body(data)
			.send()
			.await?;
		let status = res.status();
		let object_id = res.headers().get("x-obs-oid").and_then(|v| v.to_str().ok()).unwrap_or_default();
		if !status.is_success() || object_id.is_empty() {
			return Err(Error::Obs(format!("upload failed: HTTP {}", status.as_u16())));
		}
		Ok(object_id.to_string())
	}

	async fn download(&self, path: &str, talk_meta: &str) -> Result<Vec<u8>> {
		let res = self.request(reqwest::Method::GET, path)?.header("x-talk-meta", talk_meta).send().await?;
		let status = res.status();
		if !status.is_success() {
			// An expired object answers 404 or 410 with an error page.
			return Err(Error::Obs(format!("download failed: HTTP {}", status.as_u16())));
		}
		Ok(res.bytes().await?.to_vec())
	}

	/// The headers linejs's `getHeader` gives OBS requests.
	/// A GET with the headers linejs sends for plain message data.
	fn plain_get(&self, path: &str) -> Result<reqwest::RequestBuilder> {
		let inner = &self.client.inner;
		let token = self.client.auth_token().ok_or(Error::NotLoggedIn)?;
		Ok(inner
			.http
			.get(format!("{}/r/{path}", inner.obs_endpoint))
			.timeout(inner.long_timeout)
			.header("accept", "application/json, text/plain, */*")
			.header("user-agent", &inner.user_agent)
			.header("x-line-application", &inner.application)
			.header("x-line-access", token))
	}

	fn request(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder> {
		let inner = &self.client.inner;
		let token = self.client.auth_token().ok_or(Error::NotLoggedIn)?;
		let lhm = method.as_str().to_string();
		Ok(inner
			.http
			.request(method, format!("{}/r/{path}", inner.obs_endpoint))
			.timeout(inner.long_timeout)
			.header("accept", "application/x-thrift")
			.header("content-type", "application/x-thrift")
			.header("user-agent", &inner.user_agent)
			.header("x-line-application", &inner.application)
			.header("x-lal", "ja_JP")
			.header("x-lpv", "1")
			.header("x-lhm", lhm)
			.header("x-line-access", token))
	}
}

/// The `X-Talk-Meta` header of a download: the message id, in a Thrift
/// binary struct (`4: id`, `27: reactions = []`), base64 inside JSON
/// inside base64.
fn talk_meta(message_id: &str) -> String {
	let message = Struct::new()
		.with(4, Value::string(message_id))
		.with(27, Value::List { elem: TType::Struct, items: Vec::new() });
	let json =
		ordered_json(&[("message", Json::from(STANDARD.encode(Protocol::Binary.encode_struct(&message))))]);
	STANDARD.encode(json)
}

/// Keys derived from a key material: AES key, HMAC key, CTR counter block.
fn derive_keys(key_material: &[u8]) -> ([u8; 32], [u8; 32], [u8; 16]) {
	let mut okm = [0u8; 76];
	Hkdf::<Sha256>::new(None, key_material)
		.expand(b"FileEncryption", &mut okm)
		.expect("76 bytes is a valid HKDF-SHA256 length");
	let mut nonce = [0u8; 16];
	nonce[..12].copy_from_slice(&okm[64..76]);
	(okm[..32].try_into().unwrap(), okm[32..64].try_into().unwrap(), nonce)
}

fn mac(key: &[u8; 32]) -> HmacSha256 {
	<HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length")
}

/// linejs's `encryptByKeyMaterial`: ciphertext, then the HMAC tag.
pub(crate) fn encrypt_media(data: &[u8], key_material: &[u8], chunked_tag: bool) -> Vec<u8> {
	let (aes_key, mac_key, nonce) = derive_keys(key_material);
	let mut out = data.to_vec();
	Aes256Ctr::new(&aes_key.into(), &nonce.into()).apply_keystream(&mut out);
	let tagged = if chunked_tag { chunk_digests(&out) } else { out.clone() };
	let tag = mac(&mac_key).chain_update(&tagged).finalize().into_bytes();
	out.extend_from_slice(&tag);
	out
}

/// linejs's `decryptByKeyMaterial`. The tag may cover the ciphertext or,
/// for videos, its chunk digests.
pub(crate) fn decrypt_media(encrypted: &[u8], key_material: &[u8]) -> Result<Vec<u8>> {
	if encrypted.len() < TAG_LEN {
		return Err(Error::E2EE(format!("encrypted media is too short ({} bytes)", encrypted.len())));
	}
	let (ciphertext, tag) = encrypted.split_at(encrypted.len() - TAG_LEN);
	let (aes_key, mac_key, nonce) = derive_keys(key_material);
	let whole = mac(&mac_key).chain_update(ciphertext).verify_slice(tag).is_ok();
	if !whole && mac(&mac_key).chain_update(chunk_digests(ciphertext)).verify_slice(tag).is_err() {
		return Err(Error::E2EE("media tag does not match: wrong key or damaged data".into()));
	}
	let mut out = ciphertext.to_vec();
	Aes256Ctr::new(&aes_key.into(), &nonce.into()).apply_keystream(&mut out);
	Ok(out)
}

/// SHA-256 of each 128 KiB chunk, concatenated.
fn chunk_digests(data: &[u8]) -> Vec<u8> {
	data.chunks(TAG_CHUNK).flat_map(|chunk| Sha256::digest(chunk).to_vec()).collect()
}

/// A JSON object with keys in the given order, as `JSON.stringify` writes
/// a literal.
fn ordered_json(fields: &[(&str, Json)]) -> String {
	let body: Vec<String> = fields.iter().map(|(k, v)| format!("{}:{v}", Json::from(*k))).collect();
	format!("{{{}}}", body.join(","))
}

/// A random UUID v4 string, for temporary object names.
fn uuid() -> String {
	let mut b: [u8; 16] = rand::random();
	b[6] = (b[6] & 0x0f) | 0x40;
	b[8] = (b[8] & 0x3f) | 0x80;
	let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
	format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

#[cfg(test)]
mod tests {
	use super::*;

	// Made by linejs's formulas (WebCrypto AES-CTR, node HKDF and HMAC,
	// linejs's writeStruct), independently of this code.
	const SMALL: &str =
		"3d056abfc4c93f68779841fad4a31c6f77abda5d9de23a09b045ffc33cc411b1595e3de693088b07ee452869d164d26152";
	const BIG_SHA: &str = "3f54fcb06ef8fc4003c640169ed088331c3ec7b90d62dc3d92d578bc870e699a";
	const SIDECAR_SHA: &str = "1a029a2aa50cb70f18b60ddd0b8881852e85893d7db8b014827a47477c1fbdaa";
	const TALK_META: &str =
		"eyJtZXNzYWdlIjoiQ3dBRUFBQUFFall4T0RrME5qWXpNekk0TnpnMk1EWTNNQThBR3d3QUFBQUFBQT09In0=";

	fn key_material() -> Vec<u8> {
		(0..32).collect()
	}
	fn big() -> Vec<u8> {
		(0..300_000u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect()
	}
	fn hex(b: &[u8]) -> String {
		b.iter().map(|x| format!("{x:02x}")).collect()
	}

	#[test]
	fn encrypts_like_linejs() {
		assert_eq!(hex(&encrypt_media(b"hello image bytes", &key_material(), false)), SMALL);
		let video = encrypt_media(&big(), &key_material(), true);
		assert_eq!(video.len(), 300_032);
		assert_eq!(hex(&Sha256::digest(&video)), BIG_SHA);
		assert_eq!(hex(&Sha256::digest(chunk_digests(&video[..video.len() - 32]))), SIDECAR_SHA);
	}

	#[test]
	fn decrypts_both_tags() {
		let small = (0..SMALL.len()).step_by(2).map(|i| u8::from_str_radix(&SMALL[i..i + 2], 16).unwrap());
		let small: Vec<u8> = small.collect();
		assert_eq!(decrypt_media(&small, &key_material()).unwrap(), b"hello image bytes");
		let video = encrypt_media(&big(), &key_material(), true);
		assert_eq!(decrypt_media(&video, &key_material()).unwrap(), big());

		let mut damaged = small.clone();
		damaged[0] ^= 1;
		assert!(decrypt_media(&damaged, &key_material()).is_err());
		assert!(decrypt_media(&small, &[9; 32]).is_err());
		assert!(decrypt_media(&small[..10], &key_material()).is_err());
	}

	#[test]
	fn talk_meta_matches_linejs() {
		assert_eq!(talk_meta("618946633287860670"), TALK_META);
	}

	#[test]
	fn helpers() {
		assert_eq!(
			ordered_json(&[("type", Json::from("file")), ("ver", Json::from("2.0")), ("n", Json::from(1))]),
			r#"{"type":"file","ver":"2.0","n":1}"#
		);
		let id = uuid();
		assert_eq!((id.len(), &id[14..15]), (36, "4"));
		assert_eq!(mime::extension("image/jpeg"), Some("jpg"));
		assert_eq!(mime::extension("IMAGE/PNG"), Some("png"));
		assert_eq!(mime::extension("x/unknown"), None);
	}
}
