// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Zero-allocation FNV-1a token hashing and identifier-aware query tokenization (F4).

use crate::lang::{lang_profile, LangId};
use std::collections::HashMap;

pub const FNV_OFFSET_BASIS_32: u32 = 0x811c_9dc5;
pub const FNV_PRIME_32: u32 = 0x0100_0193;

/// Compute lowercase ASCII FNV-1a 32-bit hash.
pub const fn fnv1a_32_lower(bytes: &[u8]) -> u32 {
    let mut hash = FNV_OFFSET_BASIS_32;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i].to_ascii_lowercase();
        hash ^= b as u32;
        hash = hash.wrapping_mul(FNV_PRIME_32);
        i += 1;
    }
    hash
}

/// Common English prose stopwords excluded only when scoring non-anchor prose words.
const PROSE_STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "have", "has",
    "had", "not", "but", "what", "when", "where", "who", "which", "why", "how", "can", "could",
    "should", "would", "will", "into", "onto", "upon", "about", "after", "before", "over", "under",
    "between", "through", "during", "without", "within", "there", "their", "then", "than", "also",
    "some", "such", "only", "more", "most", "other", "each", "both", "any", "all", "does", "did",
    "been", "being", "its", "out", "off", "via", "per", "use", "using", "used", "make", "makes",
    "fix", "bug", "issue", "error", "fails", "fail", "failed", "failing", "wrong", "missing",
    "return", "returns", "returned", "call", "called", "calling", "code", "file", "files",
    "function", "method", "class", "type", "case", "cases", "line", "lines", "instead", "expected",
    "actual", "behavior", "problem", "like", "just", "very", "here", "need", "needs", "want",
    "wants", "allow", "allows", "support", "supports", "add", "added", "update", "updated",
    "change", "changed", "remove", "removed", "check", "checked", "work", "works", "working",
    "broken", "seem", "seems", "appears", "appear",
];

fn is_prose_stopword(lower: &str) -> bool {
    PROSE_STOPWORDS.contains(&lower)
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Split an identifier into lowercase CamelCase and `_`-delimited sub-tokens (len >= 2).
pub fn split_ident_subtokens(ident: &str, out: &mut Vec<String>) {
    let bytes = ident.as_bytes();
    let mut start = 0usize;
    let len = bytes.len();

    let push_slice = |s: usize, e: usize, out: &mut Vec<String>| {
        if e.saturating_sub(s) >= 2 {
            let sub = &ident[s..e];
            if !sub.eq_ignore_ascii_case(ident) {
                out.push(sub.to_ascii_lowercase());
            }
        }
    };

    for i in 0..len {
        let b = bytes[i];
        if b == b'_' {
            push_slice(start, i, out);
            start = i + 1;
            continue;
        }
        if i > start {
            let prev = bytes[i - 1];
            let next_is_lower = i + 1 < len && bytes[i + 1].is_ascii_lowercase();
            // Boundary: lower -> Upper (fooBar) or ACRONYM -> Word (HTTPServer)
            let camel_split = (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_digit() && b.is_ascii_alphabetic())
                || (prev.is_ascii_uppercase() && b.is_ascii_uppercase() && next_is_lower);
            if camel_split {
                push_slice(start, i, out);
                start = i;
            }
        }
    }
    if start < len {
        push_slice(start, len, out);
    }
}

/// Single-pass ASCII identifier scanner extracting lowercase FNV-1a hashes for `postings.bin`.
///
/// Matches `[A-Za-z_][A-Za-z0-9_]{2,63}` plus CamelCase/`_` sub-tokens (len >= 2),
/// filtered by `LANG_PROFILES[lang].query_stopwords`.
/// Caller should sort & dedup `out` per file before emitting `(token_hash, file_id)`.
pub fn extract_file_token_hashes(bytes: &[u8], lang: LangId, out: &mut Vec<u32>) {
    let profile = lang_profile(lang);
    let mut i = 0usize;
    let n = bytes.len();
    let mut sub_buf: Vec<String> = Vec::with_capacity(8);

    while i < n {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < n && is_ident_cont(bytes[i]) {
            i += 1;
        }
        let tok_len = i - start;
        if !(3..=64).contains(&tok_len) {
            continue;
        }
        let slice = &bytes[start..i];
        // Safe because all bytes are verified ASCII ident bytes.
        let tok_str = unsafe { std::str::from_utf8_unchecked(slice) };
        if !profile.is_stopword(tok_str) {
            out.push(fnv1a_32_lower(slice));
        }

        // Emit CamelCase / snake_case sub-tokens when present
        sub_buf.clear();
        split_ident_subtokens(tok_str, &mut sub_buf);
        for sub in &sub_buf {
            if sub.len() >= 2 && !profile.is_stopword(sub) {
                out.push(fnv1a_32_lower(sub.as_bytes()));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct QueryToken {
    pub text: String,
    pub lower: String,
    pub hash: u32,
    pub is_code_anchor_ident: bool,
    pub is_exact_ident: bool,
    pub weight: f32,
}

/// Returns true for strong code identifier anchors:
/// CamelCase, `snake_case`, `ALL_CAPS`, qualified names (`::`, `.`, `->`), or rule codes (`F523`, `E501`, `PLC0415`).
pub fn is_code_anchor_ident(raw: &str) -> bool {
    if raw.len() < 2 {
        return false;
    }
    if raw.contains("::") || raw.contains("->") || raw.contains('_') {
        return true;
    }
    if raw.contains('.') {
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            return true;
        }
    }

    let bytes = raw.as_bytes();
    let has_upper = bytes.iter().any(|b| b.is_ascii_uppercase());
    let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
    let has_digit = bytes.iter().any(|b| b.is_ascii_digit());

    // CamelCase or PascalCase (e.g. Blueprint, ShouldBind, IntervalBuilder, getElementById)
    if has_upper && has_lower {
        // Ignore simple sentence-initial Capitalized words? Keep single-token PascalCase as anchor
        // only when it has an internal uppercase letter OR digit OR caller marks it.
        let internal_upper = bytes[1..].iter().any(|b| b.is_ascii_uppercase());
        if internal_upper || has_digit || bytes[0].is_ascii_lowercase() {
            return true;
        }
    }

    // Rule codes like F523, E501, W291, PLC0415, RUF100
    if has_upper && has_digit && !has_lower {
        let prefix_len = bytes.iter().take_while(|b| b.is_ascii_uppercase()).count();
        let rest_digits = bytes[prefix_len..].iter().all(|b| b.is_ascii_digit());
        if (1..=4).contains(&prefix_len) && rest_digits && bytes.len() - prefix_len >= 2 {
            return true;
        }
    }

    // ALL_CAPS constants (len >= 3)
    has_upper
        && !has_lower
        && raw.len() >= 3
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Extract token-level identifiers and sub-tokens from arbitrary natural-language queries (F4).
///
/// Never bails out on multi-word prose. Preserves `CamelCase`, `snake_case`, `ALL_CAPS`,
/// `qualified::name`, and rule codes (`F523`, `PLC0415`) at `2.0x` weight.
pub fn extract_query_tokens(query: &str, lang_hint: Option<LangId>) -> Vec<QueryToken> {
    let profile = lang_hint.map(lang_profile);
    let mut by_hash: HashMap<u32, QueryToken> = HashMap::new();
    let mut sub_buf: Vec<String> = Vec::with_capacity(8);

    let insert_tok =
        |map: &mut HashMap<u32, QueryToken>, tok: QueryToken| match map.get_mut(&tok.hash) {
            Some(existing) => {
                if tok.is_code_anchor_ident {
                    existing.is_code_anchor_ident = true;
                }
                if tok.is_exact_ident {
                    existing.is_exact_ident = true;
                }
                if tok.weight > existing.weight {
                    existing.weight = tok.weight;
                    existing.text = tok.text;
                    existing.lower = tok.lower;
                }
            }
            None => {
                map.insert(tok.hash, tok);
            }
        };

    for raw_piece in query.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '"'
                    | '\''
                    | '`'
                    | '?'
                    | '!'
                    | '<'
                    | '>'
                    | '='
                    | '+'
                    | '*'
                    | '/'
                    | '\\'
                    | '@'
                    | '#'
                    | '$'
                    | '%'
                    | '^'
                    | '&'
                    | '|'
                    | '~'
            )
    }) {
        let trimmed = raw_piece.trim_matches(|c: char| c == ':' || c == '.' || c == '-');
        if trimmed.len() < 2 {
            continue;
        }
        // Check if this is a qualified name (e.g. `foo::bar`, `Blueprint.route`, `a->b`).
        let is_qualified = trimmed.contains("::")
            || trimmed.contains("->")
            || (trimmed.contains('.') && is_code_anchor_ident(trimmed));
        let anchor = is_code_anchor_ident(trimmed);
        // Also treat standalone capitalized identifier inside a query (like `Blueprint`) as an exact ident candidate.
        let looks_pascal = trimmed.len() >= 3
            && trimmed.as_bytes()[0].is_ascii_uppercase()
            && trimmed
                .as_bytes()
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
            && trimmed.as_bytes().iter().any(|b| b.is_ascii_lowercase());
        let effective_anchor = anchor || looks_pascal;

        let lower = trimmed.to_ascii_lowercase();
        let skip_as_stop = !effective_anchor
            && (is_prose_stopword(&lower) || profile.is_some_and(|p| p.is_stopword(&lower)));

        if !skip_as_stop && trimmed.len() >= 2 {
            let weight = if anchor {
                2.0
            } else if looks_pascal {
                1.6
            } else {
                1.0
            };
            insert_tok(
                &mut by_hash,
                QueryToken {
                    text: trimmed.to_string(),
                    lower: lower.clone(),
                    hash: fnv1a_32_lower(trimmed.as_bytes()),
                    is_code_anchor_ident: effective_anchor,
                    is_exact_ident: effective_anchor,
                    weight,
                },
            );
        }

        // Split qualified names into individual segments so postings.bin hits them too.
        if is_qualified {
            for seg in trimmed
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|s| s.len() >= 2)
            {
                let seg_lower = seg.to_ascii_lowercase();
                let seg_anchor = is_code_anchor_ident(seg);
                let seg_stop = !seg_anchor
                    && (is_prose_stopword(&seg_lower)
                        || profile.is_some_and(|p| p.is_stopword(&seg_lower)));
                if !seg_stop {
                    insert_tok(
                        &mut by_hash,
                        QueryToken {
                            text: seg.to_string(),
                            lower: seg_lower,
                            hash: fnv1a_32_lower(seg.as_bytes()),
                            is_code_anchor_ident: true,
                            is_exact_ident: true,
                            weight: if seg_anchor { 2.0 } else { 1.5 },
                        },
                    );
                }
                sub_buf.clear();
                split_ident_subtokens(seg, &mut sub_buf);
                for sub in &sub_buf {
                    if sub.len() >= 2
                        && !is_prose_stopword(sub)
                        && !profile.is_some_and(|p| p.is_stopword(sub))
                    {
                        insert_tok(
                            &mut by_hash,
                            QueryToken {
                                text: sub.clone(),
                                lower: sub.clone(),
                                hash: fnv1a_32_lower(sub.as_bytes()),
                                is_code_anchor_ident: false,
                                is_exact_ident: false,
                                weight: 0.75,
                            },
                        );
                    }
                }
            }
        } else {
            sub_buf.clear();
            split_ident_subtokens(trimmed, &mut sub_buf);
            for sub in &sub_buf {
                if sub.len() >= 2
                    && !is_prose_stopword(sub)
                    && !profile.is_some_and(|p| p.is_stopword(sub))
                {
                    insert_tok(
                        &mut by_hash,
                        QueryToken {
                            text: sub.clone(),
                            lower: sub.clone(),
                            hash: fnv1a_32_lower(sub.as_bytes()),
                            is_code_anchor_ident: false,
                            is_exact_ident: false,
                            weight: 0.75,
                        },
                    );
                }
            }
        }
    }

    let mut out: Vec<QueryToken> = by_hash.into_values().collect();
    out.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.lower.cmp(&b.lower))
    });
    out
}
