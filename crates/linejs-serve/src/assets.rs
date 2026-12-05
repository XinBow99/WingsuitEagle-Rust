//! The web frontend, built into the binary.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

pub struct Asset {
	pub content_type: &'static str,
	pub body: &'static [u8],
	/// Strong validator, so a reload revalidates with a 304.
	pub etag: String,
}

const FILES: [(&str, &str, &[u8]); 6] = [
	("/", "text/html; charset=utf-8", include_bytes!("../web/index.html")),
	("/app.js", "text/javascript; charset=utf-8", include_bytes!("../web/app.js")),
	("/secure.js", "text/javascript; charset=utf-8", include_bytes!("../web/secure.js")),
	("/markdown.js", "text/javascript; charset=utf-8", include_bytes!("../web/markdown.js")),
	("/app.css", "text/css; charset=utf-8", include_bytes!("../web/app.css")),
	("/icon.svg", "image/svg+xml", include_bytes!("../web/icon.svg")),
];

pub fn load() -> HashMap<&'static str, Asset> {
	FILES
		.into_iter()
		.map(|(path, content_type, body)| {
			let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(body));
			(path, Asset { content_type, body, etag: format!("\"{}\"", &digest[..27]) })
		})
		.collect()
}
