//! The `linemedia:` scheme the page loads pictures from:
//!
//! - `/m/{ref}`: a media message's content (images, videos, audio, files).
//! - `/s/{id}` and `/s/{id}?animated`: a sticker from LINE's CDN.
//! - `/p/{picturePath}`: a profile or group picture, small.
//!
//! Recent content is kept in memory so scrolling back does not download it
//! again.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use linejs_chat::{ChatService, Entry};
use tauri::http::{Response, Uri};
use tauri::{AppHandle, Manager};

use crate::AppState;

/// Bytes of media kept in memory.
const CACHE_BYTES: usize = 192 * 1024 * 1024;
const STICKER_BYTES_LIMIT: usize = 2 * 1024 * 1024;

type Item = (String, Arc<Vec<u8>>, String);

#[derive(Default)]
pub struct MediaCache {
	items: Mutex<VecDeque<Item>>,
	http: reqwest::Client,
}

impl MediaCache {
	fn get(&self, key: &str) -> Option<(Arc<Vec<u8>>, String)> {
		let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
		let i = items.iter().position(|(k, ..)| k == key)?;
		let item = items.remove(i)?;
		let hit = (item.1.clone(), item.2.clone());
		items.push_back(item);
		Some(hit)
	}

	fn put(&self, key: String, data: Arc<Vec<u8>>, mime: String) {
		let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
		items.push_back((key, data, mime));
		while items.len() > 1 && items.iter().map(|(_, d, _)| d.len()).sum::<usize>() > CACHE_BYTES {
			items.pop_front();
		}
	}

	pub fn clear(&self) {
		self.items.lock().unwrap_or_else(|e| e.into_inner()).clear();
	}

	/// A media message's content and type.
	pub async fn message(
		&self,
		service: &ChatService,
		entry: &Entry,
	) -> Result<(Arc<Vec<u8>>, String), String> {
		let key = format!("m{}", entry.reference);
		if let Some(hit) = self.get(&key) {
			return Ok(hit);
		}
		let (data, mime) = service.media(entry).await.map_err(|e| e.to_string())?;
		let data = Arc::new(data);
		self.put(key, data.clone(), mime.clone());
		Ok((data, mime))
	}

	/// A sticker image; an animated one falls back to the still image.
	async fn sticker(&self, id: &str, animated: bool) -> Option<Arc<Vec<u8>>> {
		let key = format!("s{id}{}", if animated { "a" } else { "" });
		if let Some((data, _)) = self.get(&key) {
			return Some(data);
		}
		let mut data = None;
		if animated {
			data = self.fetch(&sticker_url(id, true)).await;
		}
		if data.is_none() {
			data = self.fetch(&sticker_url(id, false)).await;
		}
		let data = Arc::new(data?);
		self.put(key, data.clone(), "image/png".into());
		Some(data)
	}

	/// A profile or group picture: the small version, else the full one.
	async fn picture(&self, path: &str) -> Option<Arc<Vec<u8>>> {
		let key = format!("p{path}");
		if let Some((data, _)) = self.get(&key) {
			return Some(data);
		}
		let mut data = self.fetch(&linerust::picture_url(path, true)).await;
		if data.is_none() {
			data = self.fetch(&linerust::picture_url(path, false)).await;
		}
		let data = Arc::new(data?);
		self.put(key, data.clone(), "image/jpeg".into());
		Some(data)
	}

	async fn fetch(&self, url: &str) -> Option<Vec<u8>> {
		let res = self.http.get(url).timeout(Duration::from_secs(10)).send().await.ok()?;
		let image = res
			.headers()
			.get("content-type")
			.and_then(|t| t.to_str().ok())
			.is_none_or(|t| t.starts_with("image/"));
		if !res.status().is_success() || !image {
			return None;
		}
		res.bytes().await.ok().filter(|b| b.len() <= STICKER_BYTES_LIMIT).map(|b| b.to_vec())
	}
}

fn sticker_url(id: &str, animated: bool) -> String {
	let file = if animated { "sticker_animation.png" } else { "sticker.png" };
	format!("https://stickershop.line-scdn.net/stickershop/v1/sticker/{id}/android/{file}")
}

/// Picture paths look like `0hAbC…` or `0hAbC…/vp`: nothing that could
/// leave the CDN's path.
fn is_picture_path(path: &str) -> bool {
	(1..=200).contains(&path.len())
		&& !path.contains("..")
		&& path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

fn reply(status: u16, mime: &str, body: Vec<u8>) -> Response<Vec<u8>> {
	Response::builder()
		.status(status)
		.header("Content-Type", mime)
		.header("Cache-Control", "no-store")
		.header("X-Content-Type-Options", "nosniff")
		.body(body)
		.expect("static headers are valid")
}

fn not_found() -> Response<Vec<u8>> {
	reply(404, "text/plain", b"not found".to_vec())
}

pub async fn respond(app: &AppHandle, uri: &Uri) -> Response<Vec<u8>> {
	let state = app.state::<AppState>();
	let Ok(service) = state.service() else { return reply(423, "text/plain", b"locked".to_vec()) };
	let mut parts = uri.path().trim_start_matches('/').splitn(2, '/');
	match (parts.next(), parts.next()) {
		(Some("m"), Some(reference)) => {
			let Some(entry) = reference.parse().ok().and_then(|r| service.entry(r)) else {
				return not_found();
			};
			match state.media.message(&service, &entry).await {
				Ok((data, mime)) => reply(200, &mime, data.to_vec()),
				Err(e) => reply(502, "text/plain", e.into_bytes()),
			}
		}
		(Some("p"), Some(path)) if is_picture_path(path) => match state.media.picture(path).await {
			// The CDN serves JPEG or PNG: label it by its bytes.
			Some(data) => reply(200, linejs_chat::sniff(&data, "", "IMAGE"), data.to_vec()),
			None => not_found(),
		},
		(Some("s"), Some(id)) if (1..=15).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) => {
			let animated = uri.query().is_some_and(|q| q.split('&').any(|p| p == "animated"));
			match state.media.sticker(id, animated).await {
				Some(data) => reply(200, "image/png", data.to_vec()),
				None => not_found(),
			}
		}
		_ => not_found(),
	}
}
