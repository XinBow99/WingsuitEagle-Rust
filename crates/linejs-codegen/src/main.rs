//! Generates `crates/linejs-types/src/generated.rs` from the linejs schema
//! dump (`schema/linejs-thrift.json`, made by `scripts/dump-schema.mjs`).
//!
//! ```sh
//! cargo run -p linejs-codegen                       # default paths
//! cargo run -p linejs-codegen -- <schema.json> <out.rs>
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Deserialize)]
struct Schema {
	enums: BTreeMap<String, Vec<(i64, String)>>,
	structs: BTreeMap<String, Vec<FieldDef>>,
}

/// One field descriptor from `packages/types/thrift.ts`. Exactly one of
/// `type`/`struct`/`list`/`set`/`map` says what the field holds; `key` is the
/// map key; `binary` marks string data that is not text.
#[derive(Deserialize)]
struct FieldDef {
	fid: i64,
	name: String,
	#[serde(rename = "type")]
	ty: Option<i64>,
	#[serde(rename = "struct")]
	strukt: Option<String>,
	list: Option<Ref>,
	set: Option<Ref>,
	map: Option<Ref>,
	key: Option<Ref>,
	#[serde(default)]
	binary: bool,
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum Ref {
	Base(i64),
	Named(String),
}

/// A resolved field type.
#[derive(Clone, PartialEq)]
enum Ty {
	Bool,
	Byte,
	Double,
	I16,
	I32,
	I64,
	String,
	Binary,
	Enum(String),
	Struct(String),
	List(Box<Ty>),
	Set(Box<Ty>),
	Map(Box<Ty>, Box<Ty>),
	/// Unknown or incomplete in the schema: kept as a raw `Value`.
	Raw,
}

struct Resolver<'a> {
	schema: &'a Schema,
}

impl Resolver<'_> {
	fn base(&self, n: i64, binary: bool) -> Option<Ty> {
		Some(match n {
			2 => Ty::Bool,
			3 => Ty::Byte,
			4 => Ty::Double,
			6 => Ty::I16,
			8 => Ty::I32,
			10 => Ty::I64,
			11 if binary => Ty::Binary,
			11 => Ty::String,
			_ => return None,
		})
	}

	fn named(&self, name: &str) -> Option<Ty> {
		if self.schema.enums.contains_key(name) {
			Some(Ty::Enum(name.to_string()))
		} else if self.schema.structs.contains_key(name) {
			Some(Ty::Struct(name.to_string()))
		} else {
			None
		}
	}

	fn reference(&self, r: &Ref, binary: bool) -> Option<Ty> {
		match r {
			Ref::Base(n) => self.base(*n, binary),
			Ref::Named(name) => self.named(name),
		}
	}

	fn field(&self, f: &FieldDef) -> Ty {
		let resolved = if let Some(n) = f.ty {
			self.base(n, f.binary)
		} else if let Some(name) = &f.strukt {
			self.named(name)
		} else if let Some(elem) = &f.list {
			self.reference(elem, f.binary).map(|t| Ty::List(Box::new(t)))
		} else if let Some(elem) = &f.set {
			self.reference(elem, f.binary).map(|t| Ty::Set(Box::new(t)))
		} else if let (Some(value), Some(key)) = (&f.map, &f.key) {
			let key = self.reference(key, false).filter(|k| {
				matches!(k, Ty::I32 | Ty::I64 | Ty::String | Ty::Byte | Ty::I16 | Ty::Enum(_) | Ty::Bool)
			});
			match (key, self.reference(value, f.binary)) {
				(Some(k), Some(v)) => Some(Ty::Map(Box::new(k), Box::new(v))),
				_ => None,
			}
		} else {
			None
		};
		resolved.unwrap_or(Ty::Raw)
	}
}

const KEYWORDS: &[&str] = &[
	"as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern", "false", "fn",
	"for", "gen", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
	"static", "struct", "trait", "true", "type", "unsafe", "use", "where", "while", "abstract", "become",
	"box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try",
];
/// Keywords that cannot be raw identifiers.
const NON_RAW: &[&str] = &["self", "Self", "super", "crate", "_"];

fn snake_case(name: &str) -> String {
	let chars: Vec<char> = name.chars().collect();
	let mut out = String::with_capacity(name.len() + 4);
	for (i, &c) in chars.iter().enumerate() {
		if c.is_ascii_uppercase() {
			let prev = i.checked_sub(1).map(|p| chars[p]);
			let next = chars.get(i + 1).copied();
			let boundary = match prev {
				Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit() => true,
				// `HTTPServer` -> `http_server`, but a plural acronym such as
				// `chatMIDs` stays together: `chat_mids`.
				Some(p) if p.is_ascii_uppercase() => {
					let plural =
						next == Some('s') && !chars.get(i + 2).is_some_and(|n| n.is_ascii_lowercase());
					next.is_some_and(|n| n.is_ascii_lowercase()) && !plural
				}
				_ => false,
			};
			if boundary && !out.ends_with('_') {
				out.push('_');
			}
			out.push(c.to_ascii_lowercase());
		} else {
			out.push(c);
		}
	}
	out
}

fn ident(name: &str) -> String {
	if NON_RAW.contains(&name) {
		format!("{name}_")
	} else if KEYWORDS.contains(&name) {
		format!("r#{name}")
	} else {
		name.to_string()
	}
}

fn is_ident(name: &str) -> bool {
	let mut chars = name.chars();
	chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
		&& chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

const STD_OPTION: &str = "::std::option::Option";

fn rust_type(ty: &Ty, boxed: bool) -> String {
	let inner = match ty {
		Ty::Bool => "bool".into(),
		Ty::Byte => "i8".into(),
		Ty::Double => "f64".into(),
		Ty::I16 => "i16".into(),
		Ty::I32 => "i32".into(),
		Ty::I64 => "i64".into(),
		Ty::String => "::std::string::String".into(),
		Ty::Binary => "::std::vec::Vec<u8>".into(),
		Ty::Enum(n) | Ty::Struct(n) => n.clone(),
		Ty::List(e) | Ty::Set(e) => format!("::std::vec::Vec<{}>", rust_type(e, false)),
		Ty::Map(k, v) => {
			format!("::std::collections::BTreeMap<{}, {}>", rust_type(k, false), rust_type(v, false))
		}
		Ty::Raw => "::linejs_thrift::Value".into(),
	};
	if boxed { format!("::std::boxed::Box<{inner}>") } else { inner }
}

/// Struct names each struct holds directly (not through a container, which
/// already allocates), for finding cycles that need a `Box`.
fn direct_edges(structs: &BTreeMap<String, Vec<(i16, String, Ty)>>) -> HashMap<&str, Vec<&str>> {
	structs
		.iter()
		.map(|(name, fields)| {
			let targets = fields
				.iter()
				.filter_map(|(_, _, ty)| match ty {
					Ty::Struct(t) => Some(t.as_str()),
					_ => None,
				})
				.collect();
			(name.as_str(), targets)
		})
		.collect()
}

fn reaches(edges: &HashMap<&str, Vec<&str>>, from: &str, to: &str) -> bool {
	let mut seen = HashSet::new();
	let mut stack = vec![from];
	while let Some(n) = stack.pop() {
		if n == to {
			return true;
		}
		if seen.insert(n) {
			if let Some(next) = edges.get(n) {
				stack.extend(next.iter().copied());
			}
		}
	}
	false
}

fn main() {
	let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
	let mut args = std::env::args().skip(1);
	let schema_path = args.next().map_or_else(|| root.join("schema/linejs-thrift.json"), PathBuf::from);
	let out_path =
		args.next().map_or_else(|| root.join("crates/linejs-types/src/generated.rs"), PathBuf::from);

	let text = std::fs::read_to_string(&schema_path)
		.unwrap_or_else(|e| panic!("reading {}: {e}", schema_path.display()));
	let schema: Schema = serde_json::from_str(&text).expect("parsing schema");
	let out = generate(&schema);
	std::fs::write(&out_path, out).unwrap_or_else(|e| panic!("writing {}: {e}", out_path.display()));
	eprintln!(
		"generated {} enums and {} structs into {}",
		schema.enums.len(),
		schema.structs.len(),
		out_path.display()
	);
}

fn generate(schema: &Schema) -> String {
	let resolver = Resolver { schema };
	for name in schema.enums.keys().chain(schema.structs.keys()) {
		assert!(is_ident(name) && !KEYWORDS.contains(&name.as_str()), "bad type name {name}");
	}
	assert!(
		schema.enums.keys().all(|n| !schema.structs.contains_key(n)),
		"a name is both an enum and a struct"
	);

	// Resolve every struct's fields, dropping repeated field ids.
	let mut structs: BTreeMap<String, Vec<(i16, String, Ty)>> = BTreeMap::new();
	let mut notes: Vec<String> = Vec::new();
	for (name, defs) in &schema.structs {
		let mut seen = BTreeSet::new();
		let mut fields = Vec::new();
		for f in defs {
			let fid = i16::try_from(f.fid).expect("field id fits i16");
			if !seen.insert(fid) {
				notes.push(format!("{name}: dropped duplicate field id {fid} ({})", f.name));
				continue;
			}
			fields.push((fid, f.name.clone(), resolver.field(f)));
		}
		structs.insert(name.clone(), fields);
	}
	let edges = direct_edges(&structs);

	let mut o = String::with_capacity(8 << 20);
	o.push_str(
		"// @generated by linejs-codegen from schema/linejs-thrift.json. Do not edit.\n\
		 // Regenerate with `cargo run -p linejs-codegen`.\n\n",
	);
	for note in &notes {
		let _ = writeln!(o, "// note: {note}");
	}
	o.push('\n');

	for (name, variants) in &schema.enums {
		let mut used = HashSet::new();
		let _ = writeln!(o, "crate::thrift_enum! {{\n\t{name} {{");
		for (value, variant) in variants {
			assert!(is_ident(variant), "bad variant {name}::{variant}");
			let mut v = variant.clone();
			if v == "Unknown" || NON_RAW.contains(&v.as_str()) || KEYWORDS.contains(&v.as_str()) {
				v.push('_');
			}
			if !used.insert(v.clone()) {
				v = format!("{v}_{}", value.unsigned_abs());
				used.insert(v.clone());
			}
			let value = i32::try_from(*value).expect("enum value fits i32");
			let _ = writeln!(o, "\t\t{v} = {value},");
		}
		o.push_str("\t}\n}\n\n");
	}

	for (name, fields) in &structs {
		// Rust field names, unique within the struct.
		let mut used = HashSet::new();
		let rust_names: Vec<String> = fields
			.iter()
			.map(|(fid, fname, _)| {
				let mut n = snake_case(fname);
				if !used.insert(n.clone()) {
					n = format!("{n}_{fid}");
					used.insert(n.clone());
				}
				ident(&n)
			})
			.collect();

		let _ = writeln!(o, "/// Thrift struct `{name}`.");
		o.push_str("#[derive(Debug, Clone, Default, PartialEq)]\n");
		o.push_str(
			"#[cfg_attr(feature = \"serde\", derive(::serde::Serialize, ::serde::Deserialize), serde(default))]\n",
		);
		let _ = writeln!(o, "pub struct {name} {{");
		for ((fid, fname, ty), rname) in fields.iter().zip(&rust_names) {
			let boxed = matches!(ty, Ty::Struct(t) if reaches(&edges, t, name));
			let plain = rname.trim_start_matches("r#");
			let mut serde_attrs = vec![];
			if plain != fname {
				serde_attrs.push(format!("rename = \"{fname}\""));
			}
			serde_attrs.push("skip_serializing_if = \"::std::option::Option::is_none\"".into());
			if *ty == Ty::Raw {
				serde_attrs.push("skip_deserializing".into());
			}
			let _ = writeln!(o, "\t/// `{fid}: {fname}`");
			let _ = writeln!(o, "\t#[cfg_attr(feature = \"serde\", serde({}))]", serde_attrs.join(", "));
			let _ = writeln!(o, "\tpub {rname}: {STD_OPTION}<{}>,", rust_type(ty, boxed));
		}
		o.push_str("}\n\n");

		let _ = writeln!(o, "impl ::linejs_thrift::ThriftStruct for {name} {{");
		let _ = writeln!(o, "\tconst NAME: &'static str = \"{name}\";");
		if fields.is_empty() {
			o.push_str(
				"\tfn to_struct(&self) -> ::linejs_thrift::Struct {\n\t\t::linejs_thrift::Struct::new()\n\t}\n",
			);
			o.push_str("\tfn from_struct(_: &::linejs_thrift::Struct) -> Self {\n\t\tSelf {}\n\t}\n}\n");
		} else {
			o.push_str("\tfn to_struct(&self) -> ::linejs_thrift::Struct {\n");
			o.push_str("\t\tlet mut s = ::linejs_thrift::Struct::new();\n");
			for ((fid, _, ty), rname) in fields.iter().zip(&rust_names) {
				let conv = match ty {
					Ty::Raw => "v.clone()".to_string(),
					Ty::Set(_) => "::linejs_thrift::set_to_value(v)".to_string(),
					_ => "::linejs_thrift::ThriftType::to_value(v)".to_string(),
				};
				let _ = writeln!(
					o,
					"\t\tif let {STD_OPTION}::Some(v) = &self.{rname} {{ s.insert({fid}, {conv}); }}"
				);
			}
			o.push_str("\t\ts\n\t}\n");
			o.push_str("\tfn from_struct(s: &::linejs_thrift::Struct) -> Self {\n\t\tSelf {\n");
			for ((fid, _, ty), rname) in fields.iter().zip(&rust_names) {
				if *ty == Ty::Raw {
					let _ = writeln!(o, "\t\t\t{rname}: s.get({fid}).cloned(),");
				} else {
					let _ = writeln!(o, "\t\t\t{rname}: ::linejs_thrift::get(s, {fid}),");
				}
			}
			o.push_str("\t\t}\n\t}\n}\n");
		}
		let _ = writeln!(o, "::linejs_thrift::impl_thrift_type_for_struct!({name});");
		if name.ends_with("Exception") {
			let _ = writeln!(o, "crate::impl_exception!({name});");
		}
		o.push('\n');
	}

	// Friendly names linejs-types exports for obfuscated schema names.
	o.push_str("// Aliases matching @evex-dev/linejs-types.\n");
	for (alias, target) in
		[("Operation", "Pb1_C13154r6"), ("ContactRelation", "Pb1_EnumC13151r3"), ("SyncResponse", "Pb1_X7")]
	{
		let defined = schema.structs.contains_key(alias) || schema.enums.contains_key(alias);
		let target_exists = schema.structs.contains_key(target) || schema.enums.contains_key(target);
		if !defined && target_exists {
			let _ = writeln!(o, "pub type {alias} = {target};");
		}
	}
	o
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn snake_cases_linejs_names() {
		assert_eq!(snake_case("displayName"), "display_name");
		assert_eq!(snake_case("e2eeVersion"), "e2ee_version");
		assert_eq!(snake_case("chatMIDs"), "chat_mids");
		assert_eq!(snake_case("isMIDsOk"), "is_mids_ok");
		assert_eq!(snake_case("HTTPServer"), "http_server");
		assert_eq!(snake_case("mid"), "mid");
		assert_eq!(snake_case("toType"), "to_type");
		assert_eq!(snake_case("snake_Case"), "snake_case");
		assert_eq!(ident("type"), "r#type");
		assert_eq!(ident("self"), "self_");
	}

	/// The committed `generated.rs` must match the committed schema.
	#[test]
	fn generated_code_is_current() {
		let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
		let schema = std::fs::read_to_string(root.join("schema/linejs-thrift.json")).unwrap();
		let schema: Schema = serde_json::from_str(&schema).unwrap();
		let committed = std::fs::read_to_string(root.join("crates/linejs-types/src/generated.rs"))
			.unwrap()
			.replace("\r\n", "\n");
		assert!(generate(&schema) == committed, "generated.rs is stale: run `cargo run -p linejs-codegen`");
	}
}
