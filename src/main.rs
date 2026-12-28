// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Apature SysGraf v2.0 — Clean-Room CLI & MCP Server (`apature-sysgraf`).

mod extract;
mod mcp_v2;
mod v2;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use sysgraf_forage::ForageConfig;
use sysgraf_packet::PacketConfig;
use v2::SysGrafV2;

#[derive(Parser, Debug)]
#[command(
    name = "apature-sysgraf",
    version = "2.0.0",
    about = "Apature SysGraf v2.0 clean-room graph & MCP server"
)]
struct Cli {
    /// Repository root directory (defaults to current working directory).
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Cold-initialize `.sysgraf/postings.bin` and `.sysgraf/manifest.bin` (0 Tree-sitter calls).
    Init {
        #[arg(long, default_value_t = false)]
        ast_only: bool,
        #[arg(long, default_value_t = false)]
        hook: bool,
    },
    /// Rebuild `.sysgraf/postings.bin` and `.sysgraf/manifest.bin` (uniform cold start, detail_level = 0).
    Index {
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Start the newline-delimited JSON-RPC 2.0 MCP server over stdio.
    Serve {
        #[arg(long, default_value_t = false)]
        full_surface: bool,
    },
    /// Run Turn-1 retrieval (chemotaxis -> 1-hop pseudopod -> 3-hop wave -> <=6KB packet).
    Search {
        query: String,
        #[arg(long, default_value_t = 6000)]
        max_bytes: usize,
        #[arg(long, default_value_t = 12)]
        max_nodes: usize,
    },
    /// Read an exact BLAKE3-verified span for a node_id or file path.
    Read {
        node: String,
        #[arg(long)]
        line_start: Option<usize>,
        #[arg(long)]
        line_end: Option<usize>,
    },
    /// Re-sync `.sysgraf/postings.bin` and `.sysgraf/manifest.bin`.
    Sync,
    /// Print index statistics (files, postings, detail levels).
    Stats,
}

fn resolve_root(opt: Option<PathBuf>) -> PathBuf {
    match opt {
        Some(p) if !p.to_string_lossy().contains("${") => p,
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = resolve_root(cli.root);

    match cli.cmd {
        Cmd::Init { .. } | Cmd::Index { .. } | Cmd::Sync => {
            let (_engine, stats) = SysGrafV2::init(&root)?;
            println!(
                "sysgraf v2.0 cold init: files={} postings={} elapsed={}ms (tree_sitter_calls=0, detail_level=0)",
                stats.files_indexed, stats.postings_count, stats.elapsed_ms
            );
        }
        Cmd::Serve { .. } => {
            mcp_v2::serve(root)?;
        }
        Cmd::Search {
            query,
            max_bytes,
            max_nodes,
        } => {
            let mut engine = SysGrafV2::open_or_init(&root)?;
            let (packet, _forage, _activation) = engine.reconstruct_context(
                &query,
                &[],
                &[],
                &ForageConfig::default(),
                &PacketConfig {
                    max_bytes: max_bytes.clamp(512, 6000),
                    max_nodes: max_nodes.clamp(1, 32),
                },
            )?;
            print!("{}", packet.text);
        }
        Cmd::Read {
            node,
            line_start,
            line_end,
        } => {
            let mut engine = SysGrafV2::open_or_init(&root)?;
            let out = engine.read_span_node(&node, line_start, line_end)?;
            print!("{}", out.formatted);
        }
        Cmd::Stats => {
            let engine = SysGrafV2::open_or_init(&root)?;
            let hydrated = engine
                .index
                .manifest
                .files
                .iter()
                .filter(|f| f.detail_level >= 1)
                .count();
            println!(
                "sysgraf v2.0 stats: index_dir={} files={} postings={} hydrated={}",
                engine.index.index_dir.display(),
                engine.index.manifest.len(),
                engine.index.postings.len(),
                hydrated
            );
        }
    }

    Ok(())
}
