/// Errors produced while decoding Thrift bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
	#[error("unexpected end of input at offset {0}")]
	Eof(usize),
	#[error("unknown wire type {ty} at offset {offset}")]
	UnknownType { ty: u8, offset: usize },
	#[error("invalid message header: {0}")]
	BadMessage(&'static str),
	#[error("varint too long at offset {0}")]
	VarintOverflow(usize),
	#[error("negative or oversized length {len} at offset {offset}")]
	BadLength { len: i64, offset: usize },
	#[error("nesting deeper than {0} levels")]
	TooDeep(usize),
	#[error("message name is not UTF-8")]
	BadName,
}
