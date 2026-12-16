//! A small ordered value tree and its two renderings: JSON and markdown.
//!
//! Output is plain ASCII and byte-for-byte reproducible: object keys keep
//! insertion order, bytes are lower-case hex without separators.

use std::fmt::Write as _;

/// One value in a vector.
#[derive(Clone, Debug)]
pub enum Val {
    /// Bytes, rendered as lower-case hex.
    Hex(Vec<u8>),
    Str(String),
    Num(u64),
    Bool(bool),
    List(Vec<Val>),
    Obj(Rows),
}

/// An ordered list of named values.
#[derive(Clone, Debug, Default)]
pub struct Rows(pub Vec<(String, Val)>);

impl Rows {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hex(&mut self, key: &str, bytes: &[u8]) -> &mut Self {
        self.put(key, Val::Hex(bytes.to_vec()))
    }

    pub fn num(&mut self, key: &str, n: u64) -> &mut Self {
        self.put(key, Val::Num(n))
    }

    pub fn str(&mut self, key: &str, s: &str) -> &mut Self {
        self.put(key, Val::Str(s.to_string()))
    }

    pub fn bool(&mut self, key: &str, b: bool) -> &mut Self {
        self.put(key, Val::Bool(b))
    }

    pub fn hex_list(&mut self, key: &str, items: &[Vec<u8>]) -> &mut Self {
        self.put(
            key,
            Val::List(items.iter().cloned().map(Val::Hex).collect()),
        )
    }

    pub fn num_list(&mut self, key: &str, items: &[u64]) -> &mut Self {
        self.put(key, Val::List(items.iter().map(|n| Val::Num(*n)).collect()))
    }

    pub fn list(&mut self, key: &str, items: Vec<Val>) -> &mut Self {
        self.put(key, Val::List(items))
    }

    pub fn obj(&mut self, key: &str, rows: Rows) -> &mut Self {
        self.put(key, Val::Obj(rows))
    }

    pub fn put(&mut self, key: &str, v: Val) -> &mut Self {
        self.0.push((key.to_string(), v));
        self
    }
}

/// One test vector: fixed inputs and the outputs the reference code gives.
#[derive(Clone, Debug)]
pub struct Vector {
    pub id: String,
    pub title: String,
    /// One markdown paragraph, no hard wrap.
    pub note: String,
    pub inputs: Rows,
    pub outputs: Rows,
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn json_str(s: &str, out: &mut String) {
    assert!(s.is_ascii(), "vector text must be ASCII: {s:?}");
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn json_val(v: &Val, depth: usize, out: &mut String) {
    match v {
        Val::Hex(b) => {
            out.push('"');
            out.push_str(&hex(b));
            out.push('"');
        }
        Val::Str(s) => json_str(s, out),
        Val::Num(n) => {
            let _ = write!(out, "{n}");
        }
        Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Val::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                indent(out, depth + 1);
                json_val(item, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            indent(out, depth);
            out.push(']');
        }
        Val::Obj(rows) => json_rows(rows, depth, out),
    }
}

fn json_rows(rows: &Rows, depth: usize, out: &mut String) {
    if rows.0.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (i, (k, v)) in rows.0.iter().enumerate() {
        indent(out, depth + 1);
        json_str(k, out);
        out.push_str(": ");
        json_val(v, depth + 1, out);
        out.push_str(if i + 1 < rows.0.len() { ",\n" } else { "\n" });
    }
    indent(out, depth);
    out.push('}');
}

/// The JSON document: `{"format": 1, "fixed": {...}, "vectors": [...]}`.
pub fn render_json(fixed: &Rows, vectors: &[Vector]) -> String {
    let mut out = String::from("{\n  \"format\": 1,\n  \"fixed\": ");
    json_rows(fixed, 1, &mut out);
    out.push_str(",\n  \"vectors\": [\n");
    for (i, v) in vectors.iter().enumerate() {
        let mut o = Rows::new();
        o.str("id", &v.id);
        o.str("title", &v.title);
        o.str("note", &v.note);
        o.obj("inputs", v.inputs.clone());
        o.obj("outputs", v.outputs.clone());
        indent(&mut out, 2);
        json_rows(&o, 2, &mut out);
        out.push_str(if i + 1 < vectors.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ]\n}\n");
    out
}

fn flatten(prefix: &str, v: &Val, out: &mut Vec<(String, String)>) {
    match v {
        Val::Hex(b) => out.push((prefix.to_string(), format!("`{}`", hex(b)))),
        Val::Str(s) => out.push((prefix.to_string(), format!("`{s}`"))),
        Val::Num(n) => out.push((prefix.to_string(), n.to_string())),
        Val::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        Val::List(items) if !items.is_empty() && items.iter().all(|i| matches!(i, Val::Num(_))) => {
            let nums: Vec<String> = items
                .iter()
                .map(|i| match i {
                    Val::Num(n) => n.to_string(),
                    _ => unreachable!(),
                })
                .collect();
            out.push((prefix.to_string(), nums.join(", ")));
        }
        Val::List(items) => {
            if items.is_empty() {
                out.push((prefix.to_string(), "(none)".to_string()));
            }
            for (i, item) in items.iter().enumerate() {
                flatten(&format!("{prefix}[{i}]"), item, out);
            }
        }
        Val::Obj(rows) => flatten_rows(prefix, rows, out),
    }
}

fn flatten_rows(prefix: &str, rows: &Rows, out: &mut Vec<(String, String)>) {
    for (k, v) in &rows.0 {
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        flatten(&path, v, out);
    }
}

fn table(rows: &Rows, out: &mut String) {
    let mut flat = Vec::new();
    flatten_rows("", rows, &mut flat);
    out.push_str("| Field | Value |\n|---|---|\n");
    for (k, v) in flat {
        let _ = writeln!(out, "| `{k}` | {v} |");
    }
}

/// The markdown sections, one `###` heading per vector. The spec embeds this
/// text under its "Test vectors" heading.
pub fn render_sections(vectors: &[Vector]) -> String {
    let mut out = String::new();
    for v in vectors {
        let _ = writeln!(out, "### {}\n", v.title);
        let _ = writeln!(out, "{}\n", v.note);
        out.push_str("Inputs\n\n");
        table(&v.inputs, &mut out);
        out.push_str("\nOutputs\n\n");
        table(&v.outputs, &mut out);
        out.push('\n');
    }
    out
}
