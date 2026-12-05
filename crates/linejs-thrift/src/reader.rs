use crate::DecodeError;

/// Nesting limit for structs and containers, so hostile input cannot overflow
/// the stack.
pub(crate) const MAX_DEPTH: usize = 64;

pub(crate) struct Reader<'a> {
	buf: &'a [u8],
	pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
	pub(crate) fn new(buf: &'a [u8]) -> Self {
		Self { buf, pos: 0 }
	}

	pub(crate) fn remaining(&self) -> usize {
		self.buf.len() - self.pos
	}

	pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
		if self.remaining() < n {
			return Err(DecodeError::Eof(self.pos));
		}
		let out = &self.buf[self.pos..self.pos + n];
		self.pos += n;
		Ok(out)
	}

	pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
		Ok(self.take(1)?[0])
	}

	pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
		let mut out = [0u8; N];
		out.copy_from_slice(self.take(N)?);
		Ok(out)
	}

	/// Checks a declared length against the bytes left, so a corrupt length
	/// cannot trigger a huge allocation. Every element takes at least
	/// `min_elem` bytes.
	pub(crate) fn check_len(&self, len: i64, min_elem: usize) -> Result<usize, DecodeError> {
		let offset = self.pos;
		let bad = DecodeError::BadLength { len, offset };
		let len = usize::try_from(len).map_err(|_| bad.clone())?;
		if len.saturating_mul(min_elem) > self.remaining() {
			return Err(bad);
		}
		Ok(len)
	}
}
