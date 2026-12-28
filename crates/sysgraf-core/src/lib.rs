// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Core language-cipher traits, universal AST primitives, grammar-agnostic
//! thread-local parser pool, and extension/shebang dispatch registry.
//!
//! This crate intentionally has **zero** `tree-sitter-*` grammar dependencies
//! and **zero** database/CSR graph dependencies.

pub mod disposition;
pub mod lang;
pub mod tokens;

use std::cell::RefCell;
use std::collections::HashMap;
use tree_sitter::{Language, Node, Parser, Tree};

/// The 6 universal structural primitives shared by all language ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Primitive {
    DefFn,
    DefType,
    CallSite,
    ImportEdge,
    MemberAccess,
    AstTag,
}

impl Primitive {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Primitive::DefFn => "DEF_FN",
            Primitive::DefType => "DEF_TYPE",
            Primitive::CallSite => "CALL_SITE",
            Primitive::ImportEdge => "IMPORT_EDGE",
            Primitive::MemberAccess => "MEMBER_ACCESS",
            Primitive::AstTag => "AST_TAG",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExNode {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub line_start: i64, // 1-based inclusive
    pub line_end: i64,
    pub span_hash: String,
    pub parent_name: String,
    pub signature: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceSpan {
    pub line_start: i64,
    pub line_end: i64,
}

impl EvidenceSpan {
    pub fn new(line_start: i64, line_end: i64) -> Self {
        Self {
            line_start,
            line_end,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExSpan {
    pub node_id: String,
    pub line_start: i64,
    pub line_end: i64,
    pub span_hash: String,
    pub category: &'static str, // "blocking_wait" | "critical_section" | "concurrency_boundary"
    pub subcategory: &'static str, // "delay" | "rtos_sync" | "busy_wait_loop" | "blocking_io" | "interrupt_mask" | "isr_definition" | "interrupt_attach" | "task_spawn" | "bus_transaction" | "async_callback"
    pub primitive: String,
    pub subject: String,
    pub guard_condition: String,
    pub guard_polarity: String,
    pub build_predicate: String,
}

#[derive(Debug, Clone)]
pub struct ExRef {
    pub src_id: String,
    pub target: String,
    pub qualifier: String,
    pub rel: &'static str,
    pub exact: bool,
    pub evidence_line_start: i64,
    pub evidence_line_end: i64,
    pub evidence_span_hash: String,
    /// Specific occurrence classification written to `edge_evidence.evidence_kind`.
    pub evidence_kind: &'static str,
    /// Query-time control context for this exact source occurrence. Empty
    /// values mean the extractor could not prove a guard at this syntax site.
    pub guard_condition: String,
    pub guard_polarity: String,
    pub build_predicate: String,
    /// JSON-encoded positional source values for this exact call occurrence.
    pub call_arguments: String,
    /// Receiver local/field, or @return marker, populated only when proven.
    pub call_result_target: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CallArgumentEvidence {
    pub source: String,
    pub line_start: i64,
    pub line_end: i64,
    pub span_hash: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedCall {
    pub name: String,
    pub qualifier: String,
    pub line_start: i64,
    pub line_end: i64,
    pub guard_condition: String,
    pub guard_polarity: String,
    pub build_predicate: String,
    pub call_arguments: String,
    pub call_result_target: String,
}

pub fn reference_with_evidence(
    src_id: &str,
    target: &str,
    qualifier: &str,
    rel: &'static str,
    exact: bool,
    lines: &[&str],
    span: EvidenceSpan,
) -> ExRef {
    reference_with_context(
        src_id, target, qualifier, rel, exact, lines, span, "", "", "",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn reference_with_context(
    src_id: &str,
    target: &str,
    qualifier: &str,
    rel: &'static str,
    exact: bool,
    lines: &[&str],
    span: EvidenceSpan,
    guard_condition: &str,
    guard_polarity: &str,
    build_predicate: &str,
) -> ExRef {
    let line_start = span.line_start.max(1);
    let line_end = span.line_end.max(line_start);
    ExRef {
        src_id: src_id.to_string(),
        target: target.to_string(),
        qualifier: qualifier.to_string(),
        rel,
        exact,
        evidence_line_start: line_start,
        evidence_line_end: line_end,
        evidence_span_hash: span_hash(lines, line_start, line_end),
        evidence_kind: "source_reference",
        guard_condition: guard_condition.to_string(),
        guard_polarity: guard_polarity.to_string(),
        build_predicate: build_predicate.to_string(),
        call_arguments: String::new(),
        call_result_target: String::new(),
    }
}

#[derive(Default, Debug)]
pub struct Extraction {
    pub nodes: Vec<ExNode>,
    pub refs: Vec<ExRef>,
    pub spans: Vec<ExSpan>,
}

/// Collapse whitespace and cap length on a char boundary.
pub fn compact(text: &str, max_chars: usize) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut s: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        s.push('…');
        s
    }
}

pub fn span_hash(lines: &[&str], start: i64, end: i64) -> String {
    let s = (start.max(1) - 1) as usize;
    let e = (end.max(start) as usize).min(lines.len());
    if s >= e {
        return blake3::hash(b"").to_hex().to_string();
    }
    blake3::hash(lines[s..e].join("\n").as_bytes())
        .to_hex()
        .to_string()
}

pub fn first_sentence(text: &str, max: usize) -> String {
    let t = compact(text, 2000);
    let cut = t
        .char_indices()
        .find(|&(i, c)| c == '.' && t[i + 1..].starts_with(' '))
        .map(|(i, _)| i + 1)
        .unwrap_or(t.len());
    compact(&t[..cut], max)
}

pub fn file_node(path: &str, lines: &[&str], summary: String, signature: String) -> ExNode {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    let n = lines.len().max(1) as i64;
    ExNode {
        id: path.to_string(),
        name,
        kind: "file".into(),
        line_start: 1,
        line_end: n,
        span_hash: span_hash(lines, 1, n),
        parent_name: String::new(),
        signature,
        summary,
    }
}

thread_local! {
    static PARSERS: RefCell<HashMap<&'static str, Parser>> = RefCell::new(HashMap::new());
}

/// Parse `src` using a thread-local cached `tree_sitter::Parser` keyed by `key`.
pub fn parse_with_language(key: &'static str, language: Language, src: &str) -> Option<Tree> {
    PARSERS.with(|cell| {
        let mut map = cell.borrow_mut();
        let parser = map.entry(key).or_insert_with(|| {
            let mut p = Parser::new();
            let _ = p.set_language(&language);
            p
        });
        parser.parse(src, None)
    })
}

/// Returns the 1-based line number of the first syntax error node in `src`.
pub fn syntax_error_line_with_language(
    key: &'static str,
    language: Language,
    src: &str,
) -> Option<usize> {
    let tree = parse_with_language(key, language, src)?;
    let root = tree.root_node();
    if !root.has_error() {
        return None;
    }
    let mut stack: Vec<Node> = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() || n.is_missing() {
            return Some(n.start_position().row + 1);
        }
        if n.has_error() {
            let mut c = n.walk();
            for ch in n.children(&mut c).collect::<Vec<_>>().into_iter().rev() {
                if ch.has_error() || ch.is_error() || ch.is_missing() {
                    stack.push(ch);
                }
            }
        }
    }
    None
}

/// Trait implemented by every modular language-cipher crate.
pub trait LanguageCipher: Send + Sync {
    fn id(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn shebangs(&self) -> &'static [&'static str] {
        &[]
    }
    fn syntax_error_line(&self, _path: &str, _src: &str) -> Option<usize> {
        None
    }
    fn extract(&self, path: &str, src: &str) -> Extraction;
}

/// Registry dispatching source files to registered `LanguageCipher`s by
/// case-insensitive file extension first, then `#!` shebang token fallback.
#[derive(Default)]
pub struct CipherRegistry {
    ciphers: Vec<Box<dyn LanguageCipher>>,
}

impl CipherRegistry {
    pub fn new() -> Self {
        Self {
            ciphers: Vec::new(),
        }
    }

    pub fn register(&mut self, cipher: Box<dyn LanguageCipher>) {
        self.ciphers.push(cipher);
    }

    pub fn len(&self) -> usize {
        self.ciphers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ciphers.is_empty()
    }

    pub fn find_for(&self, path: &str, src: &str) -> Option<&dyn LanguageCipher> {
        let fname = path.rsplit('/').next().unwrap_or(path);
        if let Some((_, ext)) = fname.rsplit_once('.') {
            let ext_low = ext.to_ascii_lowercase();
            for cipher in &self.ciphers {
                if cipher
                    .extensions()
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&ext_low))
                {
                    return Some(cipher.as_ref());
                }
            }
        }

        if let Some(token) = shebang_token(src) {
            for cipher in &self.ciphers {
                if cipher
                    .shebangs()
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(token))
                {
                    return Some(cipher.as_ref());
                }
            }
        }

        None
    }

    pub fn extract(&self, path: &str, src: &str) -> Option<Extraction> {
        Some(self.find_for(path, src)?.extract(path, src))
    }

    pub fn syntax_error_line(&self, path: &str, src: &str) -> Option<usize> {
        self.find_for(path, src)?.syntax_error_line(path, src)
    }
}

fn shebang_token(src: &str) -> Option<&str> {
    let first = src.lines().next()?;
    let rest = first.strip_prefix("#!")?.trim();
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.split_whitespace();
    let exe = parts.next()?;
    let base = exe.rsplit('/').next().unwrap_or(exe);
    if base == "env" {
        for arg in parts {
            if !arg.starts_with('-') {
                return Some(arg.rsplit('/').next().unwrap_or(arg));
            }
        }
        None
    } else {
        Some(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyCipher {
        id: &'static str,
        exts: &'static [&'static str],
        shebangs: &'static [&'static str],
    }

    impl LanguageCipher for DummyCipher {
        fn id(&self) -> &'static str {
            self.id
        }
        fn extensions(&self) -> &'static [&'static str] {
            self.exts
        }
        fn shebangs(&self) -> &'static [&'static str] {
            self.shebangs
        }
        fn extract(&self, _path: &str, _src: &str) -> Extraction {
            Extraction::default()
        }
    }

    #[test]
    fn primitive_as_str_matches_universal_names() {
        assert_eq!(Primitive::DefFn.as_str(), "DEF_FN");
        assert_eq!(Primitive::DefType.as_str(), "DEF_TYPE");
        assert_eq!(Primitive::CallSite.as_str(), "CALL_SITE");
        assert_eq!(Primitive::ImportEdge.as_str(), "IMPORT_EDGE");
        assert_eq!(Primitive::MemberAccess.as_str(), "MEMBER_ACCESS");
        assert_eq!(Primitive::AstTag.as_str(), "AST_TAG");
    }

    #[test]
    fn registry_dispatches_by_extension_and_shebang() {
        let mut reg = CipherRegistry::new();
        reg.register(Box::new(DummyCipher {
            id: "python",
            exts: &["py", "pyi"],
            shebangs: &["python", "python3"],
        }));
        reg.register(Box::new(DummyCipher {
            id: "ts",
            exts: &["ts", "js"],
            shebangs: &["node"],
        }));

        assert_eq!(
            reg.find_for("app/main.PY", "").map(|c| c.id()),
            Some("python")
        );
        assert_eq!(
            reg.find_for("types.pyi", "").map(|c| c.id()),
            Some("python")
        );
        assert_eq!(
            reg.find_for("scripts/run", "#!/usr/bin/env python3\nprint(1)")
                .map(|c| c.id()),
            Some("python")
        );
        assert_eq!(
            reg.find_for("bin/cli", "#!/usr/bin/node\nconsole.log(1)")
                .map(|c| c.id()),
            Some("ts")
        );
        assert_eq!(reg.find_for("README.md", "# title").map(|c| c.id()), None);
    }
}
