#![forbid(unsafe_code)]

//! Pure Safe Rust kernel for `grayck`:
//! - `canonical`: FIPS 180-4 SHA-256, 64-bit FNV-1a, and idempotent text canonicalization.
//! - `scanner`: Security byte scan, Quotient Lexicon Trie, normative scope detector,
//!   gray-token linter, and Damerau-Levenshtein canonical advisor.
//! - `bdd`: Dual-tier binary Boolean partition verifier (`u64` bitset for `<= 16` vars,
//!   hash-consed ROBDD for `17..=64` vars).
//! - `handle_json_line`: Zero-dependency JSON-over-stdio dispatcher for `grayck-worker`.

pub mod bdd;
pub mod canonical;
pub mod scanner;

use std::collections::BTreeMap;

use crate::bdd::{verify_partition, ExceptionSpec, FlipWitness, PartitionResult};
use crate::canonical::{fnv1a_64, sha256_hex};
use crate::scanner::{scan_text, GrayToken, Replacement, ScanReport};

/// Crate version exposed by the `ping` worker op.
pub const ENGINE_VERSION: &str = "0.1.0";

/// Dispatch a single newline-delimited JSON request and return a single-line JSON response.
///
/// Never panics on malformed JSON, invalid types, out-of-range parameters, or unknown ops;
/// all error conditions serialize as `{"ok":false,"error":"..."}`.
#[must_use]
pub fn handle_json_line(line: &str) -> String {
    match dispatch_json(line) {
        Ok(resp) => resp,
        Err(err) => format!("{{\"ok\":false,\"error\":{}}}", json::quote_str(&err)),
    }
}

fn dispatch_json(line: &str) -> Result<String, String> {
    let val = json::parse(line)?;
    let obj = val
        .as_object()
        .ok_or_else(|| "request root must be a JSON object".to_string())?;
    let op = obj
        .get("op")
        .and_then(json::JsonValue::as_str)
        .ok_or_else(|| "missing or non-string 'op' field".to_string())?;

    match op {
        "ping" => Ok(format!(
            "{{\"ok\":true,\"engine\":\"grayck-worker\",\"version\":{},\"unsafe_code\":\"forbidden\"}}",
            json::quote_str(ENGINE_VERSION)
        )),
        "sha256" => handle_sha256(obj),
        "scan" => handle_scan(obj),
        "verify_partition" => handle_verify_partition(obj),
        other => Err(format!("unknown op '{other}'")),
    }
}

fn handle_sha256(obj: &BTreeMap<String, json::JsonValue>) -> Result<String, String> {
    let text = obj
        .get("text")
        .and_then(json::JsonValue::as_str)
        .ok_or_else(|| "sha256 requires a string 'text' field".to_string())?;
    let digest = sha256_hex(text.as_bytes());
    let fnv = format!("{:016x}", fnv1a_64(text.as_bytes()));
    Ok(format!(
        "{{\"ok\":true,\"sha256\":{},\"fnv1a64\":{}}}",
        json::quote_str(&digest),
        json::quote_str(&fnv)
    ))
}

fn handle_scan(obj: &BTreeMap<String, json::JsonValue>) -> Result<String, String> {
    let text = obj
        .get("text")
        .and_then(json::JsonValue::as_str)
        .ok_or_else(|| "scan requires a string 'text' field".to_string())?;

    let scope = match obj.get("scope") {
        None | Some(json::JsonValue::Null) => "auto",
        Some(v) => v
            .as_str()
            .ok_or_else(|| "'scope' must be a string".to_string())?,
    };
    if !matches!(scope, "auto" | "normative" | "strict") {
        return Err(format!(
            "invalid scope '{scope}'; expected 'auto', 'normative', or 'strict'"
        ));
    }

    let mut custom_pins: Vec<(String, String)> = Vec::new();
    if let Some(pins_val) = obj.get("pins") {
        if !matches!(pins_val, json::JsonValue::Null) {
            let pins_arr = pins_val
                .as_array()
                .ok_or_else(|| "'pins' must be an array of {alias, canonical} objects".to_string())?;
            for item in pins_arr {
                let pin_obj = item
                    .as_object()
                    .ok_or_else(|| "each pin must be an object".to_string())?;
                let alias = pin_obj
                    .get("alias")
                    .and_then(json::JsonValue::as_str)
                    .ok_or_else(|| "pin missing string 'alias'".to_string())?;
                let canonical = pin_obj
                    .get("canonical")
                    .and_then(json::JsonValue::as_str)
                    .ok_or_else(|| "pin missing string 'canonical'".to_string())?;
                custom_pins.push((alias.to_string(), canonical.to_string()));
            }
        }
    }

    let report = scan_text(text, scope, &custom_pins);
    Ok(serialize_scan_report(&report))
}

fn handle_verify_partition(obj: &BTreeMap<String, json::JsonValue>) -> Result<String, String> {
    let num_vars_i64 = obj
        .get("num_vars")
        .and_then(json::JsonValue::as_i64)
        .ok_or_else(|| "verify_partition requires integer 'num_vars'".to_string())?;
    if num_vars_i64 < 0 {
        return Err("'num_vars' must be non-negative".to_string());
    }
    let num_vars = usize::try_from(num_vars_i64)
        .map_err(|_| "'num_vars' out of platform range".to_string())?;

    let mut var_names: Vec<String> = Vec::new();
    if let Some(names_val) = obj.get("var_names") {
        if !matches!(names_val, json::JsonValue::Null) {
            let arr = names_val
                .as_array()
                .ok_or_else(|| "'var_names' must be an array of strings".to_string())?;
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "each item in 'var_names' must be a string".to_string())?;
                var_names.push(s.to_string());
            }
        }
    }

    let base_polarity = parse_polarity(
        obj.get("base_polarity")
            .ok_or_else(|| "verify_partition requires 'base_polarity'".to_string())?,
        "base_polarity",
    )?;

    let mut exceptions = Vec::new();
    if let Some(excs_val) = obj.get("exceptions") {
        if !matches!(excs_val, json::JsonValue::Null) {
            let arr = excs_val
                .as_array()
                .ok_or_else(|| "'exceptions' must be an array".to_string())?;
            for item in arr {
                exceptions.push(parse_exception_spec(item)?);
            }
        }
    }

    let result = verify_partition(num_vars, &var_names, base_polarity, &exceptions)?;
    Ok(serialize_partition_result(&result))
}

fn parse_polarity(val: &json::JsonValue, field: &str) -> Result<u8, String> {
    match val {
        json::JsonValue::Int(0) | json::JsonValue::Bool(false) => Ok(0),
        json::JsonValue::Int(1) | json::JsonValue::Bool(true) => Ok(1),
        _ => Err(format!("'{field}' must be 0 or 1")),
    }
}

fn parse_usize(val: &json::JsonValue, field: &str) -> Result<usize, String> {
    let n = val
        .as_i64()
        .ok_or_else(|| format!("'{field}' must be a non-negative integer"))?;
    if n < 0 {
        return Err(format!("'{field}' must be non-negative"));
    }
    usize::try_from(n).map_err(|_| format!("'{field}' out of range"))
}

fn parse_exception_spec(val: &json::JsonValue) -> Result<ExceptionSpec, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "each exception must be a JSON object".to_string())?;

    let id = parse_usize(
        obj.get("id")
            .ok_or_else(|| "exception missing 'id'".to_string())?,
        "id",
    )?;
    let depth = match obj.get("depth") {
        None | Some(json::JsonValue::Null) => 1,
        Some(v) => parse_usize(v, "depth")?,
    };
    let parent_id = match obj.get("parent_id") {
        None | Some(json::JsonValue::Null) => None,
        Some(v) => Some(parse_usize(v, "parent_id")?),
    };
    let polarity = parse_polarity(
        obj.get("polarity")
            .ok_or_else(|| "exception missing 'polarity'".to_string())?,
        "polarity",
    )?;

    let dnf_arr = obj
        .get("guard_dnf")
        .and_then(json::JsonValue::as_array)
        .ok_or_else(|| "exception requires array 'guard_dnf'".to_string())?;
    let mut guard_dnf = Vec::with_capacity(dnf_arr.len());
    for clause_val in dnf_arr {
        let clause_arr = clause_val
            .as_array()
            .ok_or_else(|| "each clause in 'guard_dnf' must be an array of integers".to_string())?;
        let mut clause = Vec::with_capacity(clause_arr.len());
        for lit_val in clause_arr {
            let lit_i64 = lit_val
                .as_i64()
                .ok_or_else(|| "each literal in 'guard_dnf' must be an integer".to_string())?;
            let lit = i32::try_from(lit_i64)
                .map_err(|_| "literal integer overflow in 'guard_dnf'".to_string())?;
            clause.push(lit);
        }
        guard_dnf.push(clause);
    }

    Ok(ExceptionSpec {
        id,
        depth,
        parent_id,
        guard_dnf,
        polarity,
    })
}

fn serialize_scan_report(r: &ScanReport) -> String {
    let cap = r.normalized_text.len()
        + r.replacements.len() * 48
        + r.gray_tokens.len() * 96
        + 256;
    let mut out = String::with_capacity(cap);
    out.push_str("{\"ok\":true,\"security_clean\":");
    out.push_str(if r.security_clean { "true" } else { "false" });
    out.push_str(",\"security_flags\":[");
    for (i, flag) in r.security_flags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json::quote_str(flag));
    }
    out.push_str("],\"is_normative\":");
    out.push_str(if r.is_normative { "true" } else { "false" });
    out.push_str(",\"replacements\":[");
    for (i, rep) in r.replacements.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_replacement(&mut out, rep);
    }
    out.push_str("],\"normalized_text\":");
    out.push_str(&json::quote_str(&r.normalized_text));
    out.push_str(",\"gray_tokens\":[");
    for (i, tok) in r.gray_tokens.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_gray_token(&mut out, tok);
    }
    out.push_str("],\"sha256\":");
    out.push_str(&json::quote_str(&r.sha256));
    out.push('}');
    out
}

fn push_replacement(out: &mut String, rep: &Replacement) {
    out.push_str("{\"alias\":");
    out.push_str(&json::quote_str(&rep.alias));
    out.push_str(",\"canonical\":");
    out.push_str(&json::quote_str(&rep.canonical));
    out.push_str(",\"offset\":");
    out.push_str(&rep.offset.to_string());
    out.push('}');
}

fn push_gray_token(out: &mut String, tok: &GrayToken) {
    out.push_str("{\"code\":");
    out.push_str(&json::quote_str(&tok.code));
    out.push_str(",\"token\":");
    out.push_str(&json::quote_str(&tok.token));
    out.push_str(",\"offset\":");
    out.push_str(&tok.offset.to_string());
    out.push_str(",\"message\":");
    out.push_str(&json::quote_str(&tok.message));
    out.push('}');
}

fn serialize_partition_result(r: &PartitionResult) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"ok\":true,\"tier_used\":");
    out.push_str(&json::quote_str(r.tier_used));
    out.push_str(",\"is_total_partition\":");
    out.push_str(if r.is_total_partition { "true" } else { "false" });
    out.push_str(",\"has_sibling_conflict\":");
    out.push_str(if r.has_sibling_conflict { "true" } else { "false" });
    out.push_str(",\"conflict_witness\":");
    match &r.conflict_witness {
        None => out.push_str("null"),
        Some(map) => push_bool_map(&mut out, map),
    }
    out.push_str(",\"vacuous_exception_ids\":[");
    for (i, id) in r.vacuous_exception_ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&id.to_string());
    }
    out.push_str("],\"positive_fraction\":");
    out.push_str(&json::format_f64(r.positive_fraction));
    out.push_str(",\"negative_fraction\":");
    out.push_str(&json::format_f64(r.negative_fraction));
    out.push_str(",\"bdd_nodes\":");
    out.push_str(&r.bdd_nodes.to_string());
    out.push_str(",\"flip_witnesses\":[");
    for (i, fw) in r.flip_witnesses.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_flip_witness(&mut out, fw);
    }
    out.push_str("]}");
    out
}

fn push_bool_map(out: &mut String, map: &BTreeMap<String, bool>) {
    out.push('{');
    for (i, (k, &v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json::quote_str(k));
        out.push(':');
        out.push_str(if v { "true" } else { "false" });
    }
    out.push('}');
}

fn push_flip_witness(out: &mut String, fw: &FlipWitness) {
    out.push_str("{\"exception_id\":");
    out.push_str(&fw.exception_id.to_string());
    out.push_str(",\"depth\":");
    out.push_str(&fw.depth.to_string());
    out.push_str(",\"flipped_var\":");
    out.push_str(&json::quote_str(&fw.flipped_var));
    out.push_str(",\"base_state\":");
    push_bool_map(out, &fw.base_state);
    out.push_str(",\"flipped_state\":");
    push_bool_map(out, &fw.flipped_state);
    out.push_str(",\"polarity_before\":");
    out.push_str(&fw.polarity_before.to_string());
    out.push_str(",\"polarity_after\":");
    out.push_str(&fw.polarity_after.to_string());
    out.push('}');
}

/// Minimal, complete, zero-dependency RFC 8259 JSON parser and serializer.
mod json {
    use std::collections::BTreeMap;

    const MAX_DEPTH: usize = 128;

    #[derive(Debug, Clone)]
    pub enum JsonValue {
        Null,
        Bool(bool),
        Int(i64),
        Float,
        Str(String),
        Array(Vec<JsonValue>),
        Object(BTreeMap<String, JsonValue>),
    }

    impl JsonValue {
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }

        pub fn as_i64(&self) -> Option<i64> {
            match self {
                Self::Int(n) => Some(*n),
                _ => None,
            }
        }

        pub fn as_array(&self) -> Option<&[JsonValue]> {
            match self {
                Self::Array(arr) => Some(arr.as_slice()),
                _ => None,
            }
        }

        pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
            match self {
                Self::Object(map) => Some(map),
                _ => None,
            }
        }
    }

    pub fn parse(input: &str) -> Result<JsonValue, String> {
        let mut parser = Parser {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.skip_ws();
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("unexpected trailing content at byte {}", parser.pos));
        }
        Ok(value)
    }

    pub fn quote_str(s: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        let mut i = 0;
        while i < bytes.len() {
            let chunk_start = i;
            while i < bytes.len() {
                let b = bytes[i];
                if b < 0x20 || b == b'"' || b == b'\\' {
                    break;
                }
                i += 1;
            }
            if i > chunk_start {
                out.push_str(&s[chunk_start..i]);
            }
            if i >= bytes.len() {
                break;
            }
            let b = bytes[i];
            i += 1;
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x08 => out.push_str("\\b"),
                0x0C => out.push_str("\\f"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                code => {
                    out.push_str("\\u00");
                    out.push(HEX[((code >> 4) & 0x0f) as usize] as char);
                    out.push(HEX[(code & 0x0f) as usize] as char);
                }
            }
        }
        out.push('"');
        out
    }

    pub fn format_f64(v: f64) -> String {
        if !v.is_finite() {
            return "0.0".to_string();
        }
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    }

    struct Parser<'a> {
        input: &'a str,
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn skip_ws(&mut self) {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn parse_value(&mut self) -> Result<JsonValue, String> {
            self.skip_ws();
            let b = self
                .peek()
                .ok_or_else(|| "unexpected end of JSON input".to_string())?;
            match b {
                b'{' => self.parse_object(),
                b'[' => self.parse_array(),
                b'"' => self.parse_string().map(JsonValue::Str),
                b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
                b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
                b'n' => self.parse_literal(b"null", JsonValue::Null),
                b'-' | b'0'..=b'9' => self.parse_number(),
                _ => Err(format!("unexpected byte 0x{b:02x} at position {}", self.pos)),
            }
        }

        fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, String> {
            if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
                self.pos += expected.len();
                Ok(val)
            } else {
                Err(format!("invalid literal at byte {}", self.pos))
            }
        }

        fn parse_object(&mut self) -> Result<JsonValue, String> {
            if self.depth >= MAX_DEPTH {
                return Err("JSON nesting depth limit exceeded".to_string());
            }
            self.depth += 1;
            self.pos += 1; // skip '{'
            let mut map = BTreeMap::new();
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Object(map));
            }
            loop {
                self.skip_ws();
                if self.peek() != Some(b'"') {
                    return Err(format!("expected object key string at byte {}", self.pos));
                }
                let key = self.parse_string()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(format!("expected ':' after key at byte {}", self.pos));
                }
                self.pos += 1;
                let value = self.parse_value()?;
                map.insert(key, value);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Object(map));
                    }
                    _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                }
            }
        }

        fn parse_array(&mut self) -> Result<JsonValue, String> {
            if self.depth >= MAX_DEPTH {
                return Err("JSON nesting depth limit exceeded".to_string());
            }
            self.depth += 1;
            self.pos += 1; // skip '['
            let mut arr = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Array(arr));
            }
            loop {
                let value = self.parse_value()?;
                arr.push(value);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Array(arr));
                    }
                    _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                }
            }
        }

        fn parse_string(&mut self) -> Result<String, String> {
            self.pos += 1; // skip opening '"'
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let chunk_start = self.pos;
                while self.pos < self.bytes.len() {
                    let b = self.bytes[self.pos];
                    if b < 0x20 || b == b'"' || b == b'\\' {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos > chunk_start {
                    // Safe O(1) UTF-8 slice: stop bytes are strictly ASCII (< 0x80).
                    out.push_str(&self.input[chunk_start..self.pos]);
                }
                if self.pos >= self.bytes.len() {
                    break;
                }
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if b < 0x20 {
                    return Err(format!(
                        "unescaped control character 0x{b:02x} in string at byte {}",
                        self.pos
                    ));
                }
                // Escape sequence starting with '\\'.
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: require trailing \uXXXX low surrogate.
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired UTF-16 high surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate".to_string());
                            }
                            let combined = 0x1_0000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired UTF-16 low surrogate".to_string());
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!("invalid string escape '\\{}'", other as char));
                    }
                }
            }
            Err("unterminated JSON string".to_string())
        }

        fn parse_hex4(&mut self) -> Result<u16, String> {
            let slice = self
                .bytes
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| "truncated \\uXXXX escape".to_string())?;
            let mut val: u16 = 0;
            for &b in slice {
                let digit = match b {
                    b'0'..=b'9' => u16::from(b - b'0'),
                    b'a'..=b'f' => u16::from(b - b'a' + 10),
                    b'A'..=b'F' => u16::from(b - b'A' + 10),
                    _ => return Err(format!("invalid hex digit in \\u escape at byte {}", self.pos)),
                };
                val = (val << 4) | digit;
            }
            self.pos += 4;
            Ok(val)
        }

        fn parse_number(&mut self) -> Result<JsonValue, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            match self.peek() {
                Some(b'0') => {
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'0'..=b'9')) {
                        return Err(format!("leading zeros not allowed at byte {start}"));
                    }
                }
                Some(b'1'..=b'9') => {
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                }
                _ => return Err(format!("invalid number at byte {start}")),
            }

            let mut is_float = false;
            if self.peek() == Some(b'.') {
                is_float = true;
                self.pos += 1;
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("missing fractional digits at byte {}", self.pos));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float = true;
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("missing exponent digits at byte {}", self.pos));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }

            let slice = &self.input[start..self.pos];
            if is_float {
                let f: f64 = slice
                    .parse()
                    .map_err(|_| format!("invalid float '{slice}'"))?;
                if !f.is_finite() {
                    return Err(format!("non-finite float '{slice}'"));
                }
                Ok(JsonValue::Float)
            } else if let Ok(n) = slice.parse::<i64>() {
                Ok(JsonValue::Int(n))
            } else {
                let f: f64 = slice
                    .parse()
                    .map_err(|_| format!("integer out of range '{slice}'"))?;
                if !f.is_finite() {
                    return Err(format!("non-finite number '{slice}'"));
                }
                Ok(JsonValue::Float)
            }
        }
    }
}
