//! The LEGY encrypted gateway (`gf.line.naver.jp/enc`).
//!
//! Each request is wrapped as: inner headers (`x-lpqs` path, `x-lt` token)
//! plus the Thrift body, AES-128-CBC encrypted under a per-client key, with a
//! 4-byte xxhash32 MAC. The AES key reaches LINE RSA-OAEP encrypted in the
//! `x-lcs` header.

use std::collections::HashMap;
use std::sync::OnceLock;

use aes::Aes128;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};

use crate::{Error, Result};

pub const DEFAULT_ENDPOINT: &str = "https://gf.line.naver.jp/enc";

/// `x-le`: bit 4 adds a leading flag byte, bit 2 appends the MAC.
const LE: u8 = 7;
pub(crate) const LE_HEADER: &str = "7";
pub(crate) const LAP_HEADER: &str = "5";
const LCS_PREFIX: &str = "0008";
const IV: [u8; 16] = [78, 9, 72, 62, 56, 245, 255, 114, 128, 18, 123, 158, 251, 92, 45, 51];
const LINE_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsMC6HAYeMq4R59e2yRw6
W1OWT2t9aepiAp4fbSCXzRj7A29BOAFAvKlzAub4oxN13Nt8dbcB+ICAufyDnN5N
d3+vXgDxEXZ/sx2/wuFbC3B3evSNKR4hKcs80suRs8aL6EeWi+bAU2oYIc78Bbqh
Nzx0WCzZSJbMBFw1VlsU/HQ/XdiUufopl5QSa0S246XXmwJmmXRO0v7bNvrxaNV0
cbviGkOvTlBt1+RerIFHMTw3SwLDnCOolTz3CuE5V2OrPZCmC0nlmPRzwUfxoxxs
/6qFdpZNoORH/s5mQenSyqPkmH8TBOlHJWPH3eN1k6aZIlK5S54mcUb/oNRRq9wD
1wIDAQAB
-----END PUBLIC KEY-----";

pub(crate) struct LegyCipher {
	key: [u8; 16],
	x_lcs: OnceLock<String>,
}

impl LegyCipher {
	pub(crate) fn new() -> Self {
		Self::with_key(rand::random())
	}

	pub(crate) fn with_key(key: [u8; 16]) -> Self {
		Self { key, x_lcs: OnceLock::new() }
	}

	/// The `x-lcs` header: the AES key, RSA-OAEP(SHA-1) encrypted to LINE.
	pub(crate) fn x_lcs(&self) -> Result<&str> {
		if let Some(v) = self.x_lcs.get() {
			return Ok(v);
		}
		let public = RsaPublicKey::from_public_key_pem(LINE_PUBLIC_KEY)
			.map_err(|e| Error::Legy(format!("bad LINE public key: {e}")))?;
		let sealed = public
			.encrypt(&mut rand::thread_rng(), Oaep::new::<sha1::Sha1>(), &self.key)
			.map_err(|e| Error::Legy(format!("RSA encryption failed: {e}")))?;
		Ok(self.x_lcs.get_or_init(|| format!("{LCS_PREFIX}{}", STANDARD.encode(sealed))))
	}

	/// Wraps a request body for the gateway.
	pub(crate) fn seal(&self, path_and_query: &str, line_token: Option<&str>, body: &[u8]) -> Vec<u8> {
		let mut inner = vec![("x-lpqs", path_and_query)];
		if let Some(token) = line_token {
			inner.push(("x-lt", token));
		}
		let mut plain = Vec::with_capacity(body.len() + 64);
		if LE & 4 == 4 {
			plain.push(LE);
		}
		plain.extend_from_slice(&encode_headers(&inner));
		plain.extend_from_slice(body);
		let mut sealed = cbc::Encryptor::<Aes128>::new(&self.key.into(), &IV.into())
			.encrypt_padded_vec_mut::<Pkcs7>(&plain);
		if LE & 2 == 2 {
			let mac = legy_mac(&self.key, &sealed);
			sealed.extend_from_slice(&mac);
		}
		sealed
	}

	/// Unwraps a gateway response into its inner headers and body.
	pub(crate) fn open(&self, sealed: &[u8]) -> Result<(HashMap<String, String>, Vec<u8>)> {
		// Responses carry no MAC; any trailing partial block is dropped, as
		// linejs does.
		let whole = sealed.len() / 16 * 16;
		let mut plain = cbc::Decryptor::<Aes128>::new(&self.key.into(), &IV.into())
			.decrypt_padded_vec_mut::<NoPadding>(&sealed[..whole])
			.map_err(|_| Error::Legy("response is not block aligned".into()))?;
		// Lenient PKCS#7, matching linejs.
		if let Some(&pad) = plain.last() {
			if (1..=16).contains(&pad) && usize::from(pad) <= plain.len() {
				plain.truncate(plain.len() - usize::from(pad));
			}
		}
		let plain = if LE & 4 == 4 { plain.get(1..).unwrap_or_default() } else { &plain[..] };
		decode_headers(plain)
	}
}

/// Encodes inner headers: `u16 total length`, `u16 count`, then
/// `u16 len + key`, `u16 len + value` pairs, all big-endian.
pub(crate) fn encode_headers(headers: &[(&str, &str)]) -> Vec<u8> {
	let mut body = Vec::new();
	body.extend_from_slice(&(headers.len() as u16).to_be_bytes());
	for (k, v) in headers {
		body.extend_from_slice(&(k.len() as u16).to_be_bytes());
		body.extend_from_slice(k.as_bytes());
		body.extend_from_slice(&(v.len() as u16).to_be_bytes());
		body.extend_from_slice(v.as_bytes());
	}
	let mut out = Vec::with_capacity(body.len() + 2);
	out.extend_from_slice(&(body.len() as u16).to_be_bytes());
	out.extend_from_slice(&body);
	out
}

pub(crate) fn decode_headers(data: &[u8]) -> Result<(HashMap<String, String>, Vec<u8>)> {
	let short = || Error::Legy("truncated inner headers".into());
	let mut pos = 0usize;
	let u16_at = |pos: &mut usize| -> Result<usize> {
		let b = data.get(*pos..*pos + 2).ok_or_else(short)?;
		*pos += 2;
		Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
	};
	let data_start = u16_at(&mut pos)? + 2;
	let count = u16_at(&mut pos)?;
	let mut headers = HashMap::with_capacity(count);
	for _ in 0..count {
		let klen = u16_at(&mut pos)?;
		let key = data.get(pos..pos + klen).ok_or_else(short)?;
		pos += klen;
		let vlen = u16_at(&mut pos)?;
		let value = data.get(pos..pos + vlen).ok_or_else(short)?;
		pos += vlen;
		headers
			.insert(String::from_utf8_lossy(key).into_owned(), String::from_utf8_lossy(value).into_owned());
	}
	let body = data.get(data_start..).ok_or_else(short)?.to_vec();
	Ok((headers, body))
}

/// LINE's HMAC-shaped MAC over xxhash32.
fn legy_mac(key: &[u8; 16], data: &[u8]) -> [u8; 4] {
	let mut ipad = Vec::with_capacity(16 + data.len());
	ipad.extend(key.iter().map(|b| b ^ 0x36));
	ipad.extend_from_slice(data);
	let inner = xxhash32(&ipad, 0).to_be_bytes();
	let mut opad = Vec::with_capacity(20);
	opad.extend(key.iter().map(|b| b ^ 0x5c));
	opad.extend_from_slice(&inner);
	xxhash32(&opad, 0).to_be_bytes()
}

pub(crate) fn xxhash32(data: &[u8], seed: u32) -> u32 {
	const P1: u32 = 0x9e37_79b1;
	const P2: u32 = 0x85eb_ca77;
	const P3: u32 = 0xc2b2_ae3d;
	const P4: u32 = 0x27d4_eb2f;
	const P5: u32 = 0x1656_67b1;
	let round =
		|acc: u32, input: u32| acc.wrapping_add(input.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
	let u32_at = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);

	let len = data.len();
	let mut i = 0;
	let mut h = if len >= 16 {
		let mut v =
			[seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1)];
		while i + 16 <= len {
			for (lane, v) in v.iter_mut().enumerate() {
				*v = round(*v, u32_at(i + lane * 4));
			}
			i += 16;
		}
		v[0].rotate_left(1)
			.wrapping_add(v[1].rotate_left(7))
			.wrapping_add(v[2].rotate_left(12))
			.wrapping_add(v[3].rotate_left(18))
	} else {
		seed.wrapping_add(P5)
	};
	h = h.wrapping_add(len as u32);
	while i + 4 <= len {
		h = h.wrapping_add(u32_at(i).wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
		i += 4;
	}
	while i < len {
		h = h.wrapping_add(u32::from(data[i]).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1);
		i += 1;
	}
	h ^= h >> 15;
	h = h.wrapping_mul(P2);
	h ^= h >> 13;
	h = h.wrapping_mul(P3);
	h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex(s: &str) -> Vec<u8> {
		(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
	}

	const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

	#[test]
	fn xxhash32_matches_linejs() {
		let cases = [
			("", 0x02cc_5d05),
			("a", 0x550d_7456),
			("abc", 0x32d1_53ff),
			("0123456789abcdef", 0xc2c4_5b69),
			("The quick brown fox jumps over the lazy dog!!", 0xd2bb_a5fd),
		];
		for (input, want) in cases {
			assert_eq!(xxhash32(input.as_bytes(), 0), want, "{input:?}");
		}
	}

	#[test]
	fn headers_match_linejs() {
		let encoded = encode_headers(&[("x-lpqs", "/S4"), ("x-lt", "tok")]);
		assert_eq!(encoded, hex("001a00020006782d6c70717300032f53340004782d6c740003746f6b"));
		let mut with_body = encoded.clone();
		with_body.extend_from_slice(b"body");
		let (headers, body) = decode_headers(&with_body).unwrap();
		assert_eq!(headers["x-lpqs"], "/S4");
		assert_eq!(headers["x-lt"], "tok");
		assert_eq!(body, b"body");
	}

	#[test]
	fn sealed_request_matches_linejs() {
		let cipher = LegyCipher::with_key(KEY);
		let body = hex("8221000a67657450726f66696c6500");
		assert_eq!(
			cipher.seal("/S4", Some("tok"), &body),
			hex(
				"31d2e094ba087a24c583a25b90a5ef1d9f0e6c5fb481759e2b064aae612867210d41606f6ddd0d894301791eaa991c6bca02dc28"
			)
		);
	}

	#[test]
	fn opens_a_response() {
		let cipher = LegyCipher::with_key(KEY);
		let mut plain = vec![LE];
		plain.extend_from_slice(&encode_headers(&[("x-lc", "200")]));
		plain.extend_from_slice(b"thrift");
		let sealed =
			cbc::Encryptor::<Aes128>::new(&KEY.into(), &IV.into()).encrypt_padded_vec_mut::<Pkcs7>(&plain);
		let (headers, body) = cipher.open(&sealed).unwrap();
		assert_eq!(headers["x-lc"], "200");
		assert_eq!(body, b"thrift");
	}

	#[test]
	fn x_lcs_is_rsa_sealed_key() {
		let lcs = LegyCipher::new().x_lcs().unwrap().to_string();
		assert!(lcs.starts_with("0008"));
		assert_eq!(STANDARD.decode(&lcs[4..]).unwrap().len(), 256);
	}
}
