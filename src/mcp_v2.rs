// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Clean-room SysGraf v2.0 MCP stdio server (newline-delimited JSON-RPC 2.0).
//!
//! Exposes the 4 core tools (`reconstruct_context`, `read_exact_span`, `apply_span_patch`,
//! `upsert_web_delta`) plus F9 Native MCP Resource Sync (`capabilities.resources.subscribe`,
//! `resources/read`, `resource_link`, and `notifications/resources/updated`).

use crate::v2::{SpanPatchRequest, SysGrafV2};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use sysgraf_forage::ForageConfig;
use sysgraf_packet::PacketConfig;

const SUPPORTED_PROTOCOLS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const DEFAULT_PROTOCOL: &str = "2025-06-18";

struct ToolCallOutput {
    text: String,
    structured: Option<Value>,
    resource_links: Vec<Value>,
    updated_uris: Vec<String>,
}

impl ToolCallOutput {
    fn plain(text: String, structured: Option<Value>) -> Self {
        Self {
            text,
            structured,
            resource_links: Vec::new(),
            updated_uris: Vec::new(),
        }
    }
}

pub(crate) struct WorkspacePool {
    startup_root: PathBuf,
    mcp_root: Option<PathBuf>,
    engines: HashMap<PathBuf, SysGrafV2>,
    subscribed_uris: HashSet<String>,
}

impl WorkspacePool {
    pub(crate) fn new(startup_root: PathBuf) -> Self {
        let canonical = fs::canonicalize(&startup_root).unwrap_or(startup_root);
        Self {
            startup_root: canonical,
            mcp_root: None,
            engines: HashMap::new(),
            subscribed_uris: HashSet::new(),
        }
    }

    fn active_root(&self, override_root: Option<&str>) -> PathBuf {
        if let Some(raw) = override_root {
            let p = PathBuf::from(raw);
            if p.is_dir() {
                return fs::canonicalize(&p).unwrap_or(p);
            }
        }
        if let Some(ref r) = self.mcp_root {
            return r.clone();
        }
        self.startup_root.clone()
    }

    pub(crate) fn get_or_open(&mut self, override_root: Option<&str>) -> Result<&mut SysGrafV2> {
        let root = self.active_root(override_root);
        if !self.engines.contains_key(&root) {
            let engine = SysGrafV2::open_or_init(&root)?;
            self.engines.insert(root.clone(), engine);
        }
        Ok(self.engines.get_mut(&root).unwrap())
    }

    pub(crate) fn set_mcp_root(&mut self, path: PathBuf) {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        self.mcp_root = Some(canonical);
    }
}

fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file:///")?;
    // Handle Windows drive letter URIs like file:///C:/foo/bar.rs
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(PathBuf::from(rest))
    } else {
        Some(PathBuf::from(format!("/{rest}")))
    }
}

fn is_within_workspace(root: &Path, candidate: &Path) -> bool {
    let norm_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let norm_cand = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    norm_cand.starts_with(&norm_root)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "reconstruct_context",
            "description": "SysGraf v2.0 retrieval: chemotaxis (<0.1ms) -> 1-hop pseudopod hydration -> 3-hop spreading activation -> <=6KB BLAKE3-verified context packet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "mode": { "type": "string" },
                    "start_nodes": { "type": "array", "items": { "type": "string" } },
                    "start_paths": { "type": "array", "items": { "type": "string" } },
                    "max_tokens": { "type": "integer" },
                    "max_nodes": { "type": "integer" },
                    "max_bytes": { "type": "integer" },
                    "root": { "type": "string" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "read_exact_span",
            "description": "Read an exact 1-based inclusive line range for a node_id or path with full BLAKE3 span_hash verification.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "string" },
                    "line_start": { "type": "integer" },
                    "line_end": { "type": "integer" },
                    "context": { "type": "integer" },
                    "root": { "type": "string" }
                },
                "required": ["node_id"]
            }
        },
        {
            "name": "apply_span_patch",
            "description": "Atomic temp+rename BLAKE3-verified patch with undo snapshot, syntax-error rollback, Blast-Radius, resource_link, and notifications/resources/updated.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "string" },
                    "file_path": { "type": "string" },
                    "path": { "type": "string" },
                    "line_start": { "type": "integer" },
                    "line_end": { "type": "integer" },
                    "expected_span_hash": { "type": "string" },
                    "allow_unverified": { "type": "boolean" },
                    "new_text": { "type": "string" },
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "line_start": { "type": "integer" },
                                "line_end": { "type": "integer" },
                                "expected_span_hash": { "type": "string" },
                                "allow_unverified": { "type": "boolean" },
                                "new_text": { "type": "string" }
                            },
                            "required": ["line_start", "line_end", "new_text"]
                        }
                    },
                    "root": { "type": "string" }
                }
            }
        },
        {
            "name": "upsert_web_delta",
            "description": "Incrementally re-index modified/added files into postings.bin, manifest.bin, CsrGraph, and the lightweight SQLite node mirror.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "path": { "type": "string" },
                    "root": { "type": "string" }
                }
            }
        }
    ])
}

fn str_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn call_tool(engine: &mut SysGrafV2, name: &str, args: &Value) -> Result<ToolCallOutput> {
    match name {
        "reconstruct_context" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                bail!("reconstruct_context requires non-empty query");
            }
            let start_nodes = str_vec(args, "start_nodes");
            let start_paths = str_vec(args, "start_paths");

            let max_bytes = args
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .map(|v| (v as usize).clamp(512, 6000))
                .or_else(|| {
                    args.get("max_tokens")
                        .and_then(|v| v.as_u64())
                        .map(|t| ((t as usize) * 4).clamp(512, 6000))
                })
                .unwrap_or(6000);

            let max_nodes = args
                .get("max_nodes")
                .and_then(|v| v.as_u64())
                .map(|v| (v as usize).clamp(4, 32))
                .unwrap_or(24);

            let forage_cfg = ForageConfig::default();
            let packet_cfg = PacketConfig {
                max_bytes,
                max_nodes,
            };

            let (packet, forage, activation) = engine.reconstruct_context(
                query,
                &start_nodes,
                &start_paths,
                &forage_cfg,
                &packet_cfg,
            )?;

            let seed_ids = forage.foraged_seed_node_ids.clone();
            let selected_ids = packet.selected_node_ids.clone();
            let inline_spans: Vec<Value> = packet
                .inline_spans
                .iter()
                .map(|sp| {
                    json!({
                        "node_id": sp.node_id,
                        "file_path": sp.file_path,
                        "line_start": sp.line_start,
                        "line_end": sp.line_end,
                        "span_hash": sp.span_hash,
                        "source": sp.source,
                    })
                })
                .collect();

            let frontier_trace: Vec<Value> = activation
                .ranked
                .iter()
                .take(24)
                .filter_map(|an| {
                    let n = engine.graph.nodes.get(an.idx as usize)?;
                    Some(json!({
                        "node_id": n.id,
                        "file_path": n.file_path,
                        "score": an.final_score,
                    }))
                })
                .collect();

            let structured = json!({
                "lazy_forage_ms": (forage.chemotaxis_ms + forage.hydrate_ms),
                "chemotaxis_ms": forage.chemotaxis_ms,
                "hydrate_ms": forage.hydrate_ms,
                "activate_ms": activation.elapsed_ms,
                "seed_node_ids": seed_ids,
                "selected_node_ids": selected_ids,
                "evidence_selected_node_ids": selected_ids,
                "frontier_trace": frontier_trace,
                "inline_spans": inline_spans,
                "stop_reason": if packet.report.truncated { "byte_budget" } else { "complete" },
                "completeness": packet.report,
            });

            Ok(ToolCallOutput::plain(packet.text, Some(structured)))
        }
        "read_exact_span" => {
            let node_id = args
                .get("node_id")
                .or_else(|| args.get("path"))
                .and_then(|v| v.as_str())
                .context("read_exact_span requires node_id")?;
            let ls = args
                .get("line_start")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize);
            let le = args
                .get("line_end")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize);

            let out = engine.read_span_node(node_id, ls, le)?;
            let structured = json!({
                "node_id": out.node_id,
                "file_path": out.file_path,
                "line_start": out.line_start,
                "line_end": out.line_end,
                "span_hash": out.span_hash,
                "verified": out.verified,
                "stale": out.stale,
                "summary_stale": out.summary_stale,
            });
            Ok(ToolCallOutput::plain(out.formatted, Some(structured)))
        }
        "apply_span_patch" => {
            let req: SpanPatchRequest = serde_json::from_value(args.clone())
                .context("invalid apply_span_patch arguments")?;
            let out = engine.apply_patch_anchored(&req)?;
            let resource_link = json!({
                "type": "resource_link",
                "uri": out.file_uri,
                "name": out.rel_path,
                "mimeType": "text/plain",
            });
            Ok(ToolCallOutput {
                text: out.text,
                structured: Some(out.post_write_metadata),
                resource_links: vec![resource_link],
                updated_uris: vec![out.file_uri],
            })
        }
        "upsert_web_delta" => {
            let mut paths = str_vec(args, "paths");
            if let Some(single) = args.get("path").and_then(|v| v.as_str()) {
                paths.push(single.to_string());
            }
            let count = engine.upsert_delta(&paths)?;
            let text = format!("upserted {} file(s) into SysGraf v2.0 index\n", count);
            Ok(ToolCallOutput::plain(
                text,
                Some(json!({ "updated_files": count, "paths": paths })),
            ))
        }
        other => bail!("unknown tool: {other}"),
    }
}

pub fn serve(root: PathBuf) -> Result<()> {
    let stdout = io::stdout();
    let stdin = io::stdin();
    let mut pool = WorkspacePool::new(root.clone());
    eprintln!("apature-sysgraf ready (root={})", root.display());
    serve_io_pool(&mut pool, stdin.lock(), stdout.lock())
}

pub(crate) fn serve_io_pool<R: BufRead, W: Write>(
    pool: &mut WorkspacePool,
    reader: R,
    mut writer: W,
) -> Result<()> {
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
                continue;
            }
        };

        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id.
        if id.is_none() {
            if method == "notifications/roots/list_changed" {
                pool.mcp_root = None;
            }
            continue;
        }
        let req_id = id.unwrap();
        let mut pending_resource_updates: Vec<String> = Vec::new();

        let result: Result<Value, Value> = match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or(DEFAULT_PROTOCOL);
                let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
                    requested
                } else {
                    DEFAULT_PROTOCOL
                };
                if let Some(root_uri) = params.get("rootUri").and_then(|v| v.as_str()) {
                    if let Some(p) = file_uri_to_path(root_uri) {
                        pool.set_mcp_root(p);
                    }
                }
                Ok(json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": true, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "apature-sysgraf",
                        "version": "0.2.0"
                    }
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let req_root = args.get("root").and_then(|v| v.as_str());
                match pool
                    .get_or_open(req_root)
                    .and_then(|engine| call_tool(engine, name, &args))
                {
                    Ok(out) => {
                        let mut content = vec![json!({ "type": "text", "text": out.text })];
                        content.extend(out.resource_links);
                        pending_resource_updates.extend(out.updated_uris);
                        let mut res = json!({ "content": content, "isError": false });
                        if let Some(meta) = out.structured {
                            res["structuredContent"] = meta;
                        }
                        Ok(res)
                    }
                    Err(e) => Ok(json!({
                        "content": [{ "type": "text", "text": format!("error: {e:#}") }],
                        "isError": true
                    })),
                }
            }
            "resources/list" => Ok(json!({ "resources": [] })),
            "resources/subscribe" => {
                if let Some(uri) = params.get("uri").and_then(|v| v.as_str()) {
                    pool.subscribed_uris.insert(uri.to_string());
                }
                Ok(json!({}))
            }
            "resources/unsubscribe" => {
                if let Some(uri) = params.get("uri").and_then(|v| v.as_str()) {
                    pool.subscribed_uris.remove(uri);
                }
                Ok(json!({}))
            }
            "resources/read" => {
                let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
                let root = pool.active_root(None);
                match file_uri_to_path(uri) {
                    Some(path) if is_within_workspace(&root, &path) && path.is_file() => {
                        match fs::read_to_string(&path) {
                            Ok(text) => Ok(json!({
                                "contents": [{
                                    "uri": uri,
                                    "mimeType": "text/plain",
                                    "text": text
                                }]
                            })),
                            Err(e) => Err(
                                json!({ "code": -32000, "message": format!("read failed: {e}") }),
                            ),
                        }
                    }
                    _ => Err(
                        json!({ "code": -32002, "message": format!("resource not found or outside workspace: {uri}") }),
                    ),
                }
            }
            "prompts/list" => Ok(json!({ "prompts": [] })),
            other => {
                Err(json!({ "code": -32601, "message": format!("method not found: {other}") }))
            }
        };

        let resp = match result {
            Ok(val) => json!({ "jsonrpc": "2.0", "id": req_id, "result": val }),
            Err(err) => json!({ "jsonrpc": "2.0", "id": req_id, "error": err }),
        };
        writeln!(writer, "{resp}")?;
        writer.flush()?;

        // Emit native MCP Resource Sync notifications immediately after apply_span_patch writes (F9).
        for uri in pending_resource_updates {
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": { "uri": uri }
            });
            writeln!(writer, "{notif}")?;
            writer.flush()?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mcp_v2_end_to_end_reconstruct_read_patch_and_resource_sync() {
        let root = std::env::temp_dir().join(format!("sysgraf_mcp_v2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let file = root.join("src/engine.rs");
        fs::write(
            &file,
            "pub fn process_blueprint(val: i32) -> i32 {\n    val + 1\n}\n",
        )
        .unwrap();

        let (mut _eng, stats) = SysGrafV2::init(&root).unwrap();
        assert_eq!(stats.files_indexed, 1);
        assert!(root.join(".sysgraf/postings.bin").is_file());
        assert!(!root.join(".repo-web/index.db").exists()); // 0 SQLite at cold init!

        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reconstruct_context","arguments":{"query":"process_blueprint"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_exact_span","arguments":{"node_id":"src/engine.rs::process_blueprint","context":0}}}),
        ];
        let mut input = requests
            .iter()
            .map(|r| format!("{r}\n"))
            .collect::<String>();

        // First pass: initialize + reconstruct_context + read_exact_span
        let mut pool = WorkspacePool::new(root.clone());
        let mut out_buf = Vec::new();
        serve_io_pool(&mut pool, Cursor::new(input.as_bytes()), &mut out_buf).unwrap();
        let lines: Vec<Value> = String::from_utf8(out_buf)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0]["result"]["capabilities"]["resources"]["subscribe"],
            true
        );
        let inline_spans = lines[1]["result"]["structuredContent"]["inline_spans"]
            .as_array()
            .unwrap();
        assert!(!inline_spans.is_empty());

        let span_struct = &lines[2]["result"]["structuredContent"];
        let nid = span_struct["node_id"].as_str().unwrap();
        let ls = span_struct["line_start"].as_u64().unwrap();
        let le = span_struct["line_end"].as_u64().unwrap();
        let hash = span_struct["span_hash"].as_str().unwrap();

        // Second pass: apply_span_patch -> check resource_link + notifications/resources/updated + fresh read
        let patch_req = json!({
            "jsonrpc":"2.0",
            "id":4,
            "method":"tools/call",
            "params":{
                "name":"apply_span_patch",
                "arguments":{
                    "node_id": nid,
                    "line_start": ls,
                    "line_end": le,
                    "expected_span_hash": hash,
                    "new_text": "pub fn process_blueprint(val: i32) -> i32 {\n    val + 42\n}"
                }
            }
        });
        input = format!("{patch_req}\n");
        let mut out_buf2 = Vec::new();
        serve_io_pool(&mut pool, Cursor::new(input.as_bytes()), &mut out_buf2).unwrap();
        let lines2: Vec<Value> = String::from_utf8(out_buf2)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines2.len(), 2);
        assert_eq!(lines2[0]["result"]["content"][1]["type"], "resource_link");
        assert_eq!(lines2[1]["method"], "notifications/resources/updated");
        assert_eq!(
            lines2[1]["params"]["uri"],
            lines2[0]["result"]["content"][1]["uri"]
        );
        assert_eq!(lines2[0]["result"]["structuredContent"]["verified"], true);
        assert_eq!(lines2[0]["result"]["structuredContent"]["stale"], false);
        assert!(fs::read_to_string(&file).unwrap().contains("val + 42"));

        let _ = fs::remove_dir_all(&root);
    }
}
