//! Takes location data out of pictures before they are sent: the GPS
//! fields of EXIF, and XMP, which can repeat them. The rest, such as the
//! orientation a phone photo needs to show upright, stays.
//!
//! JPEG, PNG and WebP are handled; GIF carries no EXIF and passes as it is.
//! A picture that cannot be read is refused rather than sent unchecked.

/// The picture without location data, and whether it had any.
pub fn strip_location(data: &[u8]) -> Result<(Vec<u8>, bool), &'static str> {
	if data.starts_with(&[0xFF, 0xD8]) {
		jpeg(data).ok_or("這張 JPEG 圖片的格式無法解析。")
	} else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
		png(data).ok_or("這張 PNG 圖片的格式無法解析。")
	} else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
		webp(data).ok_or("這張 WebP 圖片的格式無法解析。")
	} else if data.starts_with(b"GIF8") {
		Ok((data.to_vec(), false))
	} else {
		Err("不是支援的圖片格式。")
	}
}

fn jpeg(data: &[u8]) -> Option<(Vec<u8>, bool)> {
	let mut out = Vec::with_capacity(data.len());
	out.extend_from_slice(&data[..2]);
	let mut at = 2;
	let mut changed = false;
	loop {
		if *data.get(at)? != 0xFF {
			return None;
		}
		// Fill bytes before a marker.
		while data.get(at + 1) == Some(&0xFF) {
			at += 1;
		}
		let marker = *data.get(at + 1)?;
		match marker {
			// Start of scan or end of image: the rest is picture data.
			0xDA | 0xD9 => {
				out.extend_from_slice(&data[at..]);
				return Some((out, changed));
			}
			0x01 | 0xD0..=0xD7 => {
				out.extend_from_slice(&data[at..at + 2]);
				at += 2;
				continue;
			}
			_ => {}
		}
		let len = u16::from_be_bytes([*data.get(at + 2)?, *data.get(at + 3)?]) as usize;
		let segment = data.get(at..at + 2 + len)?;
		let payload = segment.get(4..)?;
		if marker == 0xE1 && payload.starts_with(b"Exif\0\0") {
			let mut segment = segment.to_vec();
			changed |= clear_gps(&mut segment[10..]);
			out.extend_from_slice(&segment);
		} else if marker == 0xE1 && payload.starts_with(b"http://ns.adobe.com/") {
			// XMP, which may hold the location again: left out.
			changed = true;
		} else {
			out.extend_from_slice(segment);
		}
		at += 2 + len;
	}
}

fn png(data: &[u8]) -> Option<(Vec<u8>, bool)> {
	let mut out = data[..8].to_vec();
	let mut at = 8;
	let mut changed = false;
	while at < data.len() {
		let len = u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
		let end = at.checked_add(12)?.checked_add(len)?;
		let chunk = data.get(at..end)?;
		let kind = &chunk[4..8];
		// EXIF and text chunks (XMP lives in iTXt) are left out.
		if matches!(kind, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt") {
			changed = true;
		} else {
			out.extend_from_slice(chunk);
		}
		at = end;
		if kind == b"IEND" {
			return Some((out, changed));
		}
	}
	None
}

fn webp(data: &[u8]) -> Option<(Vec<u8>, bool)> {
	let mut out = data[..12].to_vec();
	let mut at = 12;
	let mut changed = false;
	let mut vp8x = None;
	while at < data.len() {
		let kind: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
		let len = u32::from_le_bytes(data.get(at + 4..at + 8)?.try_into().ok()?) as usize;
		let end = at.checked_add(8)?.checked_add(len + (len & 1))?;
		let chunk = data.get(at..end.min(data.len()))?;
		match &kind {
			b"XMP " => changed = true,
			b"EXIF" => {
				let mut chunk = chunk.to_vec();
				let body = &mut chunk[8..];
				let tiff = if body.starts_with(b"Exif\0\0") { &mut body[6..] } else { body };
				changed |= clear_gps(tiff);
				out.extend_from_slice(&chunk);
			}
			_ => {
				if &kind == b"VP8X" {
					vp8x = Some(out.len());
				}
				out.extend_from_slice(chunk);
			}
		}
		at = end;
	}
	// No XMP any more: clear its flag, and fix the file size.
	if let Some(header) = vp8x {
		out[header + 8] &= !0x04;
	}
	let size = u32::try_from(out.len() - 8).ok()?;
	out[4..8].copy_from_slice(&size.to_le_bytes());
	Some((out, changed))
}

/// Empties the GPS directory of EXIF data in TIFF form, in place: its
/// fields and their values are zeroed. True if there was one.
fn clear_gps(tiff: &mut [u8]) -> bool {
	gps(tiff).is_some_and(|(little, at)| clear_ifd(tiff, little, at).is_some())
}

/// The byte order, and where the GPS directory is.
fn gps(tiff: &[u8]) -> Option<(bool, usize)> {
	let little = match tiff.get(..2)? {
		b"II" => true,
		b"MM" => false,
		_ => return None,
	};
	let ifd0 = read_u32(tiff, 4, little)? as usize;
	let count = read_u16(tiff, ifd0, little)? as usize;
	(0..count)
		.find_map(|i| {
			let entry = ifd0 + 2 + i * 12;
			(read_u16(tiff, entry, little)? == 0x8825).then(|| read_u32(tiff, entry + 8, little))?
		})
		.map(|at| (little, at as usize))
}

fn clear_ifd(tiff: &mut [u8], little: bool, at: usize) -> Option<()> {
	let count = read_u16(tiff, at, little)? as usize;
	if count == 0 {
		return None;
	}
	for i in 0..count {
		let entry = at + 2 + i * 12;
		let kind = read_u16(tiff, entry + 2, little)?;
		let items = read_u32(tiff, entry + 4, little)? as usize;
		let size = items.checked_mul(type_size(kind))?;
		// Values over four bytes live elsewhere; the rest sit in the entry.
		if size > 4 {
			let offset = read_u32(tiff, entry + 8, little)? as usize;
			tiff.get_mut(offset..offset.checked_add(size)?)?.fill(0);
		}
	}
	// The fields themselves, and the count, which leaves an empty directory.
	tiff.get_mut(at..at + 2 + count * 12)?.fill(0);
	Some(())
}

fn type_size(kind: u16) -> usize {
	match kind {
		3 | 8 => 2,
		4 | 9 | 11 => 4,
		5 | 10 | 12 => 8,
		_ => 1,
	}
}

fn read_u16(data: &[u8], at: usize, little: bool) -> Option<u16> {
	let bytes: [u8; 2] = data.get(at..at + 2)?.try_into().ok()?;
	Some(if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
}

fn read_u32(data: &[u8], at: usize, little: bool) -> Option<u32> {
	let bytes: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
	Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Little-endian TIFF: IFD0 with an orientation and a GPS pointer, and
	/// a GPS directory with a latitude (three rationals, stored outside).
	fn tiff() -> Vec<u8> {
		let mut t = b"II*\0".to_vec();
		t.extend_from_slice(&8u32.to_le_bytes());
		// IFD0 at 8: two entries.
		t.extend_from_slice(&2u16.to_le_bytes());
		t.extend_from_slice(&[0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0]); // orientation 6
		t.extend_from_slice(&[0x25, 0x88, 4, 0, 1, 0, 0, 0, 38, 0, 0, 0]); // GPS IFD at 38
		t.extend_from_slice(&0u32.to_le_bytes());
		// GPS IFD at 38: one entry, latitude at 56.
		t.extend_from_slice(&1u16.to_le_bytes());
		t.extend_from_slice(&[0x02, 0x00, 5, 0, 3, 0, 0, 0, 56, 0, 0, 0]);
		t.extend_from_slice(&0u32.to_le_bytes());
		t.extend_from_slice(&[25, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0]);
		assert_eq!(t.len(), 80);
		t
	}

	fn assert_gps_gone(t: &[u8]) {
		assert_eq!(&t[38..40], &[0, 0], "the GPS directory is empty");
		assert!(t[56..80].iter().all(|b| *b == 0), "the latitude is zeroed");
		assert_eq!(&t[10..22], &[0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0], "the orientation stays");
	}

	fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
		let mut s = vec![0xFF, marker];
		s.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
		s.extend_from_slice(payload);
		s
	}

	#[test]
	fn clears_jpeg_location() {
		let mut exif = b"Exif\0\0".to_vec();
		exif.extend(tiff());
		let mut jpeg = vec![0xFF, 0xD8];
		jpeg.extend(segment(0xE0, b"JFIF\0\x01\x02"));
		jpeg.extend(segment(0xE1, &exif));
		jpeg.extend(segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>"));
		jpeg.extend(segment(0xDA, b"\x01\x02"));
		jpeg.extend_from_slice(&[0x12, 0x34, 0xFF, 0xD9]);
		let (out, changed) = strip_location(&jpeg).unwrap();
		assert!(changed);
		assert!(!out.windows(9).any(|w| w == b"ns.adobe."), "XMP is gone");
		let start = out.windows(6).position(|w| w == b"Exif\0\0").unwrap() + 6;
		assert_gps_gone(&out[start..start + 80]);
		assert!(out.ends_with(&[0x12, 0x34, 0xFF, 0xD9]), "the picture data stays");

		let (again, changed) = strip_location(&out).unwrap();
		assert!(!changed, "nothing left to remove");
		assert_eq!(again, out);
	}

	#[test]
	fn drops_png_metadata() {
		let chunk = |kind: &[u8], body: &[u8]| {
			let mut c = (body.len() as u32).to_be_bytes().to_vec();
			c.extend_from_slice(kind);
			c.extend_from_slice(body);
			c.extend_from_slice(&[0; 4]);
			c
		};
		let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
		png.extend(chunk(b"IHDR", &[0; 13]));
		png.extend(chunk(b"eXIf", &tiff()));
		png.extend(chunk(b"iTXt", b"XML:com.adobe.xmp\0..."));
		png.extend(chunk(b"IDAT", &[1, 2, 3]));
		png.extend(chunk(b"IEND", &[]));
		let (out, changed) = strip_location(&png).unwrap();
		assert!(changed);
		let mut want = b"\x89PNG\r\n\x1a\n".to_vec();
		want.extend(chunk(b"IHDR", &[0; 13]));
		want.extend(chunk(b"IDAT", &[1, 2, 3]));
		want.extend(chunk(b"IEND", &[]));
		assert_eq!(out, want);
	}

	#[test]
	fn clears_webp_location() {
		let chunk = |kind: &[u8], body: &[u8]| {
			let mut c = kind.to_vec();
			c.extend_from_slice(&(body.len() as u32).to_le_bytes());
			c.extend_from_slice(body);
			if body.len() % 2 == 1 {
				c.push(0);
			}
			c
		};
		let mut body = b"WEBP".to_vec();
		body.extend(chunk(b"VP8X", &[0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
		body.extend(chunk(b"VP8 ", &[9; 5]));
		body.extend(chunk(b"EXIF", &tiff()));
		body.extend(chunk(b"XMP ", b"<x:xmpmeta/>"));
		let mut webp = b"RIFF".to_vec();
		webp.extend_from_slice(&(body.len() as u32).to_le_bytes());
		webp.extend(body);
		let (out, changed) = strip_location(&webp).unwrap();
		assert!(changed);
		assert!(!out.windows(4).any(|w| w == b"XMP "));
		assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize, out.len() - 8);
		assert_eq!(out[20], 0x08, "the XMP flag is cleared, the EXIF flag kept");
		let start = out.windows(4).position(|w| w == b"EXIF").unwrap() + 8;
		assert_gps_gone(&out[start..start + 80]);
	}

	#[test]
	fn refuses_what_it_cannot_read() {
		assert!(strip_location(b"%PDF-1.7").is_err());
		assert!(strip_location(&[0xFF, 0xD8, 0x00]).is_err());
		assert_eq!(strip_location(b"GIF89a...").unwrap(), (b"GIF89a...".to_vec(), false));
	}
}
