//! Packet-dissection exports: tshark-style JSON (`-T json`, with Wireshark
//! 5.0's `--json-compact`) and UTF-8 CSV of the packet-list columns.

use crate::dissect;
use crate::model::Packet;
use crate::stats::layer_name;
use libpcapng::{Dissection, Field, FieldType};
use std::io::{self, Write};

// ── JSON ────────────────────────────────────────────────────────────────────

/// A minimal JSON value — enough for the dissection tree, no dependency.
enum J {
    Null,
    Str(String),
    Obj(Vec<(String, J)>),
    Arr(Vec<J>),
}

fn esc(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl J {
    /// Serialize. `indent = None` is compact (no whitespace at all), otherwise
    /// tshark-style two-space indentation starting at that depth.
    fn write(&self, out: &mut String, indent: Option<usize>) {
        let nl = |out: &mut String, d: usize| {
            out.push('\n');
            out.push_str(&"  ".repeat(d));
        };
        match self {
            J::Null => out.push_str("null"),
            J::Str(s) => esc(s, out),
            J::Obj(kv) if kv.is_empty() => out.push_str("{}"),
            J::Arr(v) if v.is_empty() => out.push_str("[]"),
            J::Obj(kv) => {
                out.push('{');
                for (i, (k, v)) in kv.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if let Some(d) = indent {
                        nl(out, d + 1);
                    }
                    esc(k, out);
                    out.push_str(if indent.is_some() { ": " } else { ":" });
                    v.write(out, indent.map(|d| d + 1));
                }
                if let Some(d) = indent {
                    nl(out, d);
                }
                out.push('}');
            }
            J::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if let Some(d) = indent {
                        nl(out, d + 1);
                    }
                    v.write(out, indent.map(|d| d + 1));
                }
                if let Some(d) = indent {
                    nl(out, d);
                }
                out.push(']');
            }
        }
    }
}

/// Group repeated keys into one array-valued key at the first key's position
/// (tshark's `--no-duplicate-keys`), so the output is valid for every JSON
/// parser rather than relying on duplicate-key behaviour.
fn merge_dups(kv: Vec<(String, J)>) -> Vec<(String, J)> {
    let mut out: Vec<(String, Vec<J>)> = Vec::new();
    for (k, v) in kv {
        match out.iter_mut().find(|(ok, _)| *ok == k) {
            Some((_, vs)) => vs.push(v),
            None => out.push((k, vec![v])),
        }
    }
    out.into_iter()
        .map(|(k, mut vs)| if vs.len() == 1 { (k, vs.pop().unwrap()) } else { (k, J::Arr(vs)) })
        .collect()
}

/// A field's children as `abbrev: value` plus `abbrev_tree: {…}` for subtrees,
/// as tshark lays them out. Text-only rows (no abbrev) are keyed by label.
fn fields_obj(f: &Field) -> Vec<(String, J)> {
    let mut kv = Vec::new();
    for c in f.children() {
        let key = if c.abbrev().is_empty() { c.label().to_string() } else { c.abbrev().to_string() };
        let val = match c.ftype() {
            FieldType::None => dissect::field_display(&c),
            _ => dissect::field_value(&c),
        };
        let has_children = c.first_child().is_some();
        kv.push((key.clone(), J::Str(if has_children && c.ftype() == FieldType::None { String::new() } else { val })));
        if has_children {
            kv.push((format!("{key}_tree"), J::Obj(fields_obj(&c))));
        }
    }
    merge_dups(kv)
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Stream the matching packets as a tshark-style JSON array.
pub struct JsonWriter<W: Write> {
    out: W,
    compact: bool,
    n: usize,
}

impl<W: Write> JsonWriter<W> {
    pub fn new(mut out: W, compact: bool) -> io::Result<Self> {
        out.write_all(b"[")?;
        Ok(JsonWriter { out, compact, n: 0 })
    }

    /// One packet: `{"_index":…,"_type":"doc","_score":null,"_source":{"layers":{…}}}`.
    pub fn packet(&mut self, pkt: &Packet, d: &Dissection, first_ts_us: u64, prev_ts_us: u64) -> io::Result<()> {
        let root = d.root();
        let mut layers: Vec<(String, J)> = Vec::new();
        let mut protos: Vec<String> = Vec::new();
        for layer in root.children() {
            let mut name = layer_name(&layer).to_lowercase();
            if name.is_empty() {
                name = layer.label().to_lowercase();
            }
            if name != "frame" {
                protos.push(name.clone());
            }
            let mut obj = fields_obj(&layer);
            if name == "frame" {
                // Synthesized frame metadata tshark always emits.
                let secs = |us: i128| format!("{:.6}", us as f64 / 1e6);
                let mut meta = vec![
                    ("frame.time_epoch".to_string(), J::Str(secs(pkt.ts_us as i128))),
                    ("frame.time_delta_displayed".into(), J::Str(secs(pkt.ts_us as i128 - prev_ts_us as i128))),
                    ("frame.time_relative".into(), J::Str(secs(pkt.ts_us as i128 - first_ts_us as i128))),
                    ("frame.number".into(), J::Str(pkt.number.to_string())),
                    ("frame.len".into(), J::Str(pkt.origlen.to_string())),
                    ("frame.cap_len".into(), J::Str(pkt.data.len().to_string())),
                    ("frame.marked".into(), J::Str(u8::from(pkt.marked).to_string())),
                ];
                obj.retain(|(k, _)| !meta.iter().any(|(m, _)| m == k));
                meta.append(&mut obj);
                obj = meta;
            }
            layers.push((name, J::Obj(obj)));
        }
        if let Some((_, J::Obj(frame))) = layers.iter_mut().find(|(k, _)| k == "frame") {
            frame.push(("frame.protocols".into(), J::Str(protos.join(":"))));
        }
        let (y, m, dd) = civil_from_days((pkt.ts_us / 86_400_000_000) as i64);
        let doc = J::Obj(vec![
            ("_index".into(), J::Str(format!("packets-{y:04}-{m:02}-{dd:02}"))),
            ("_type".into(), J::Str("doc".into())),
            ("_score".into(), J::Null),
            ("_source".into(), J::Obj(vec![("layers".into(), J::Obj(merge_dups(layers)))])),
        ]);
        let mut s = String::new();
        if self.n > 0 {
            s.push(',');
        }
        if !self.compact {
            s.push_str("\n  ");
        }
        doc.write(&mut s, if self.compact { None } else { Some(1) });
        self.out.write_all(s.as_bytes())?;
        self.n += 1;
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.out.write_all(if self.compact || self.n == 0 { b"]\n" } else { b"\n]\n" })?;
        self.out.flush()
    }
}

// ── CSV ─────────────────────────────────────────────────────────────────────

/// The packet-list columns, in TUI order.
pub const CSV_HEADER: [&str; 8] = ["No.", "Time", "Delta", "Source", "Destination", "Protocol", "Length", "Info"];

/// One CSV record: every value quoted, `"` doubled (RFC 4180), UTF-8 kept
/// as-is (Wireshark 5.0's default; it used to escape non-ASCII).
pub fn csv_record<S: AsRef<str>>(vals: &[S]) -> String {
    let mut s = String::new();
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(&v.as_ref().replace('"', "\"\""));
        s.push('"');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_and_compact() {
        let j = J::Obj(vec![
            ("a".into(), J::Str("x\"y\n".into())),
            ("b".into(), J::Arr(vec![J::Str("1".into()), J::Null])),
        ]);
        let mut s = String::new();
        j.write(&mut s, None);
        assert_eq!(s, r#"{"a":"x\"y\n","b":["1",null]}"#);
        let mut p = String::new();
        j.write(&mut p, Some(0));
        assert_eq!(p, "{\n  \"a\": \"x\\\"y\\n\",\n  \"b\": [\n    \"1\",\n    null\n  ]\n}");
    }

    #[test]
    fn duplicate_keys_become_arrays() {
        let kv = merge_dups(vec![
            ("k".into(), J::Str("1".into())),
            ("o".into(), J::Null),
            ("k".into(), J::Str("2".into())),
        ]);
        let mut s = String::new();
        J::Obj(kv).write(&mut s, None);
        assert_eq!(s, r#"{"k":["1","2"],"o":null}"#);
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn csv_quoting_keeps_utf8() {
        assert_eq!(csv_record(&["1", "a\"b", "café →"]), "\"1\",\"a\"\"b\",\"café →\"");
    }
}
