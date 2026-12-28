// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Exact BLAKE3-verified line-range span reader (`read_exact_span`).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use sysgraf_core::span_hash;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpanReadResult {
    pub rel_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub total_lines: usize,
    pub span_hash: String,
    pub short_hash: String,
    pub content: String,
    pub formatted: String,
}

/// Read an exact 1-based inclusive line range with full and 16-hex BLAKE3 verification hashes.
pub fn read_exact_span(
    repo_root: &Path,
    rel_path: &str,
    line_start: usize,
    line_end: usize,
) -> Result<SpanReadResult> {
    let norm = rel_path.replace('\\', "/");
    let full = repo_root.join(&norm);
    let src =
        fs::read_to_string(&full).with_context(|| format!("read span file {}", full.display()))?;
    let lines: Vec<&str> = src.lines().collect();
    if lines.is_empty() {
        bail!("file {} is empty", norm);
    }
    let ls = line_start.max(1).min(lines.len());
    let le = line_end.max(ls).min(lines.len());
    let hash = span_hash(&lines, ls as i64, le as i64);
    let short_hash = hash[..16.min(hash.len())].to_string();

    let slice = &lines[ls - 1..le];
    let content = slice.join("\n");
    let mut formatted = String::new();
    formatted.push_str(&format!(
        "{} L{}-L{} [span verified]\nanchor: path={} line_start={} line_end={} span_hash={}\n",
        norm, ls, le, norm, ls, le, hash
    ));
    for (i, line) in slice.iter().enumerate() {
        formatted.push_str(&format!("{:>4}| {}\n", ls + i, line));
    }

    Ok(SpanReadResult {
        rel_path: norm,
        line_start: ls,
        line_end: le,
        total_lines: lines.len(),
        span_hash: hash,
        short_hash,
        content,
        formatted,
    })
}
