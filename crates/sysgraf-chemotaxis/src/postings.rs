// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Exact sorted binary posting table (`postings.bin`).
//!
//! 8 bytes per `(token_hash: u32, file_id: u32)` pair.
//! O(log P) binary search in < 0.05 ms with zero saturation and zero false positives (F3, F5).

use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

pub const POSTINGS_MAGIC: &[u8; 8] = b"SGPST002";
pub const POSTINGS_VERSION: u32 = 2;
pub const POSTINGS_HEADER_SIZE: usize = 32;
pub const POSTING_ENTRY_SIZE: usize = 8;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Posting {
    pub token_hash: u32,
    pub file_id: u32,
}

#[derive(Debug, Clone)]
pub struct PostingsTable {
    num_files: u32,
    postings: Vec<Posting>,
}

impl PostingsTable {
    pub fn new(num_files: u32, mut postings: Vec<Posting>) -> Self {
        postings.sort_unstable();
        postings.dedup();
        Self {
            num_files,
            postings,
        }
    }

    pub fn from_presorted(num_files: u32, postings: Vec<Posting>) -> Self {
        Self {
            num_files,
            postings,
        }
    }

    pub fn num_files(&self) -> u32 {
        self.num_files
    }

    pub fn len(&self) -> usize {
        self.postings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.postings.is_empty()
    }

    /// Binary-search exact slice of postings matching `token_hash` in O(log P).
    #[inline]
    pub fn lookup_range(&self, token_hash: u32) -> &[Posting] {
        let start = self.postings.partition_point(|p| p.token_hash < token_hash);
        if start >= self.postings.len() || self.postings[start].token_hash != token_hash {
            return &[];
        }
        let end = self.postings[start..].partition_point(|p| p.token_hash == token_hash);
        &self.postings[start..start + end]
    }

    /// Exact document frequency from `postings.bin` slice length in RAM.
    #[inline]
    pub fn df(&self, token_hash: u32) -> u32 {
        self.lookup_range(token_hash).len() as u32
    }

    /// Exact inverse document frequency: ln((N + 1) / (df(t) + 1)) (F5).
    #[inline]
    pub fn idf(&self, token_hash: u32) -> f32 {
        let n = self.num_files as f32;
        let df = self.df(token_hash) as f32;
        ((n + 1.0) / (df + 1.0)).ln()
    }

    /// Incrementally update postings for a single file (used by `upsert_web_delta` / `apply_span_patch`).
    pub fn update_file(&mut self, file_id: u32, new_hashes: &[u32], new_num_files: u32) {
        self.postings.retain(|p| p.file_id != file_id);
        self.postings.reserve(new_hashes.len());
        for &h in new_hashes {
            self.postings.push(Posting {
                token_hash: h,
                file_id,
            });
        }
        self.postings.sort_unstable();
        self.postings.dedup();
        self.num_files = new_num_files;
    }

    /// Remove all postings belonging to `file_id`.
    pub fn remove_file(&mut self, file_id: u32) {
        self.postings.retain(|p| p.file_id != file_id);
    }

    /// Atomically persist `postings.bin` via temp file + rename in the same directory.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create postings dir {}", parent.display()))?;
        }
        let tmp_path = path.with_extension("bin.tmp");
        let file = File::create(&tmp_path)
            .with_context(|| format!("create temp postings {}", tmp_path.display()))?;
        let mut w = BufWriter::with_capacity(256 * 1024, file);

        // 32-byte header
        w.write_all(POSTINGS_MAGIC)?;
        w.write_all(&POSTINGS_VERSION.to_le_bytes())?;
        w.write_all(&self.num_files.to_le_bytes())?;
        w.write_all(&(self.postings.len() as u64).to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?; // flags
        w.write_all(&0u32.to_le_bytes())?; // reserved padding (total 8+4+4+8+4+4 = 32)

        for p in &self.postings {
            w.write_all(&p.token_hash.to_le_bytes())?;
            w.write_all(&p.file_id.to_le_bytes())?;
        }
        w.flush()?;
        drop(w);

        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "rename postings {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    }

    /// Load `postings.bin` into RAM with header and length validation.
    pub fn open(path: &Path) -> Result<Self> {
        let mut file =
            File::open(path).with_context(|| format!("open postings {}", path.display()))?;
        let mut header = [0u8; POSTINGS_HEADER_SIZE];
        file.read_exact(&mut header)
            .with_context(|| format!("read postings header {}", path.display()))?;

        if &header[0..8] != POSTINGS_MAGIC {
            bail!("invalid postings magic in {}", path.display());
        }
        let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
        if version != POSTINGS_VERSION {
            bail!(
                "unsupported postings version {} in {} (expected {})",
                version,
                path.display(),
                POSTINGS_VERSION
            );
        }
        let num_files = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let num_postings = u64::from_le_bytes(header[16..24].try_into().unwrap()) as usize;

        let expected_bytes = num_postings
            .checked_mul(POSTING_ENTRY_SIZE)
            .context("postings byte length overflow")?;
        let mut body = vec![0u8; expected_bytes];
        file.read_exact(&mut body)
            .with_context(|| format!("read postings body {}", path.display()))?;

        let mut postings = Vec::with_capacity(num_postings);
        for chunk in body.as_chunks::<POSTING_ENTRY_SIZE>().0 {
            postings.push(Posting {
                token_hash: u32::from_le_bytes(chunk[0..4].try_into().unwrap()),
                file_id: u32::from_le_bytes(chunk[4..8].try_into().unwrap()),
            });
        }

        Ok(Self {
            num_files,
            postings,
        })
    }
}
