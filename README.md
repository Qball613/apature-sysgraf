# Apature SysGraf (`apature-sysgraf`)

A local code-memory kernel in Rust with an MCP interface. Indexes repos in milliseconds, runs spreading activation over a `u32` code graph, and enforces BLAKE3-verified edits, zero embeddings, zero cloud.

[![Latest Release](https://img.shields.io/github/v/release/Qball613/apature-sysgraf?label=release)](https://github.com/Qball613/apature-sysgraf/releases/latest)
[![CI](https://github.com/Qball613/apature-sysgraf/actions/workflows/rust.yml/badge.svg)](https://github.com/Qball613/apature-sysgraf/actions/workflows/rust.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-blue.svg)](LICENSE.md)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/Qball613/apature-sysgraf/releases/latest)

Ships as a single CPU-only binary (`<= 128 MB` RAM) with a standalone CLI and MCP server for Claude Code, Cursor, VS Code, and Antigravity.

## Why It's Different

- **No Vector DB, No Upfront AST Wait (Chemotaxis + On-Demand Foraging):** Most code MCP servers either shell out to slow `grep` or spend minutes embedding chunks into a vector database. `apature-sysgraf` builds a tiny zero-AST identifier gradient (`postings.bin`) in milliseconds, then lazily Tree-sitter parses *only* the files and 1-hop imports, modules, and interfaces along your query's path.
- **Spreading Activation, Not Cosine Similarity:** Energy flows across a typed `u32` code graph (`CALLS`, `IMPLEMENTS`, `READS`, `WRITES`, `IMPORTS`), following call chains through thin wrappers, damping noisy utility hubs, and reinforcing frequently traversed paths.
- **Hash-Locked Atomic Edits with Blast Radius:** Every `<= 6 KB` packet anchors each snippet with a 16-hex BLAKE3 `span_hash`. Edits through `apply_span_patch` verify the bytes on disk before an atomic write, roll back automatically on Tree-sitter syntax errors, and return a 3-tier Blast-Radius report (`WILL BREAK`, `LIKELY AFFECTED`, `MAY NEED TESTING`).

## Quick Start (60 Seconds)

### 1. Download a Prebuilt Binary

No Rust or C++ toolchain required. Grab the archive for your OS from [**Releases**](https://github.com/Qball613/apature-sysgraf/releases/latest), or install from the terminal:

**Windows (PowerShell)**
```powershell
$r = Invoke-RestMethod "https://api.github.com/repos/Qball613/apature-sysgraf/releases/latest"
$a = $r.assets | Where-Object { $_.name -like "*windows-x86_64.zip" } | Select-Object -First 1
Invoke-WebRequest $a.browser_download_url -OutFile apature-sysgraf.zip
Expand-Archive apature-sysgraf.zip -DestinationPath "$HOME\.local\bin" -Force
```

**macOS / Linux**
```bash
# Replace OS/ARCH with linux-x86_64, linux-arm64, macos-arm64, or macos-x86_64
curl -fsSL "https://github.com/Qball613/apature-sysgraf/releases/latest/download/apature-sysgraf-v0.2.0-macos-arm64.tar.gz" | tar -xz
sudo mv apature-sysgraf-*/apature-sysgraf /usr/local/bin/
```

**Or via Cargo**
```bash
cargo install --git https://github.com/Qball613/apature-sysgraf
```

### 2. Index Your Repo (Optional)

You can skip this and let the MCP server index on first connect, or run it once upfront:

```bash
echo ".sysgraf/" >> .gitignore
apature-sysgraf --root /path/to/repo init
apature-sysgraf --root /path/to/repo hook-install
```

### 3. Connect Your MCP Host

**Claude Code**
```bash
claude mcp add apature-sysgraf -- /path/to/apature-sysgraf --root /path/to/repo serve
```

**Cursor (`.cursor/mcp.json`)**
```json
{
  "mcpServers": {
    "apature-sysgraf": {
      "command": "/path/to/apature-sysgraf",
      "args": ["--root", "/path/to/repo", "serve"]
    }
  }
}
```

**VS Code / Antigravity (`mcp_config.json`)**
```json
{
  "mcpServers": {
    "apature-sysgraf": {
      "command": "/path/to/apature-sysgraf",
      "args": ["serve"]
    }
  }
}
```

Omit `--root` to let your host supply the active workspace dynamically via MCP `roots/list` (or set `SYSGRAF_ROOT`).

<details>
<summary><b>See what the agent actually receives (sample <code>reconstruct_context</code> packet)</b></summary>

````text
# Context Packet (4,812 bytes | 3 files | 142 ms)

## src/flask/blueprints.py (lines 1-14: imports deduped)
[symbol] src/flask/blueprints.py::BlueprintSetupState::add_url_rule
  span: L84-L108  hash: 9f3c2a11d8e04b72
  ```python
  def add_url_rule(self, rule, endpoint=None, view_func=None, **options):
      if self.url_prefix is not None:
          ...
  ```
  out: CALLS Blueprint.add_url_rule | in: CALLED_BY register_route

---
CompletenessReport:
  budget_bytes: 4812 / 6000
  hydrated_files: 3 | truncated_spans: 0
  anchors_verified: 100% (BLAKE3)
````

Every edit passes `expected_span_hash` back to `apply_span_patch`, which verifies the bytes on disk before writing atomically and rolls back automatically if Tree-sitter detects a syntax error.

</details>

## How It Works

Instead of parsing your entire repository upfront, `apature-sysgraf` does only the work the current question needs:

![Apature SysGraf pipeline](assets/architecture.svg)

- **Local & private:** Runs 100% on CPU in `<= 128 MB` RAM. Nothing leaves your machine.
- **Fast on big repos:** Cold-indexes typical repos in 18–85 ms and 80k-file monorepos (`ruff`, `babel`) in under 600 ms.
- **Safe edits:** Every inline snippet is anchored with a 16-hex BLAKE3 hash and comes with a 3-tier blast-radius check (`WILL BREAK`, `LIKELY AFFECTED`, `MAY NEED TESTING`).

| Crate / Module | What it does |
| --- | --- |
| `sysgraf-core` | Shared `CsrGraph`, BLAKE3 hashing, language rules, and `.sysgraf/` storage. |
| `sysgraf-chemotaxis` | Fast parallel file walk and flat inverted identifier index (`postings.bin`). |
| `sysgraf-forage` | On-demand Tree-sitter AST parsing for Rust, C/C++, Python, TS/JS, Go, and Java. |
| `sysgraf-activate` | Continuous spreading activation with hub damping and edge-flux reinforcement. |
| `sysgraf-packet` | `<= 6 KB` packet renderer, `read_exact_span`, atomic `apply_span_patch`, and blast radius. |
| `src/mcp_v2.rs` & `src/main.rs` | Standalone CLI and synchronous JSON-RPC 2.0 MCP server over stdio. |

## 6-Language Benchmark (v0.2.0)

Tested on 6 real-world repos across Python (`pallets/flask`), TypeScript (`vuejs/core`), Go (`gin-gonic/gin`), Java (`google/gson`), Rust (`burntsushi/ripgrep`), and C/C++ (`jqlang/jq`):

- **6/6 across the board:** target file hit, exact symbol selected, verified inline span rendered, atomic BLAKE3 patch applied, and post-write index freshness verified.
- **Speed:** 18–346 ms cold indexing, 138–498 ms Turn-1 context packet.
- **Token footprint:** 11,042 input / 2,936 output tokens total across all 6 tasks (~1,840 in / ~489 out per task).

**Verify locally:** Run `cargo test --workspace` for the full unit/integration suite, or run [`scripts/smoke-mcp.ps1`](scripts/smoke-mcp.ps1) against your release binary to exercise the live MCP stdio loop (`initialize` → `reconstruct_context` → `read_exact_span` → `apply_span_patch`).

## CLI & MCP Reference

### CLI Commands

```text
apature-sysgraf [--root <PATH>] <COMMAND>
```

| Command | Description |
| --- | --- |
| `init [--force]` | Build the zero-AST pre-index (`.sysgraf/postings.bin` + `.sysgraf/index.db`). |
| `serve` | Sync changes and run the MCP server over stdio. |
| `overview [--max-tokens 400]` | Compact repo map (counts, pillars, central symbols). |
| `search <QUERY> [--max-tokens 1200]` | Run spreading-activation search and print the context packet. |
| `traverse <NODE> [--depth 1..3] [--direction both\|out\|in]` | Walk typed relationships around a symbol. |
| `read <NODE> [--context 0]` | Print a symbol's BLAKE3-verified line span from disk. |
| `sync` | Re-index modified files incrementally. |
| `hook-install` | Install a `.git/hooks/post-commit` hook to keep the index fresh. |
| `stats` | Compare raw repo tokens against compressed graph size. |

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `reconstruct_context` | Single-call `<= 6 KB` context packet with verified inline spans and `CompletenessReport`. |
| `search_web` | Ranked symbol and relationship search. |
| `get_web_overview` | Session-start repository overview. |
| `traverse_node` | Multi-hop typed graph walk (`CALLS`, `DEFINES`, `IMPLEMENTS`, `READS`, `WRITES`, `IMPORTS`, etc.). |
| `read_exact_span` | Verified line span with `node_id`, `line_start`, `line_end`, `span_hash`, and blast radius. |
| `apply_span_patch` | Hash-locked atomic write with undo snapshot, syntax check, and automatic rollback. |
| `upsert_web_delta` | Persist agent-authored summaries, invariants, or concept edges. |
| `sync_index` | Incremental BLAKE3 sync across modified files. |

## Building from Source

Only needed if you aren't using a prebuilt release binary.

**Prerequisites:** Rust 1.75+ (`rustup`).

```bash
cargo test --workspace
cargo build --release
```

Outputs a single stripped binary: `target\release\apature-sysgraf.exe` (Windows) or `target/release/apature-sysgraf` (Linux/macOS).

<details>
<summary><b>Updating while an MCP host holds <code>apature-sysgraf.exe</code> open (Windows)</b></summary>

```powershell
cargo build --release --target-dir target-stage
Move-Item target\release\apature-sysgraf.exe target\release\apature-sysgraf.old.exe -Force
Copy-Item target-stage\release\apature-sysgraf.exe target\release\apature-sysgraf.exe -Force
Remove-Item -Recurse -Force target-stage
```

</details>

## Licensing & Commercial Support

**TL;DR:** Individual developers and open-source projects can use `apature-sysgraf` completely free under `AGPL-3.0-only`. Proprietary internal team use, IDE/CLI bundling, or hosted SaaS integrations require a commercial license via GitHub Sponsors.

- **Open Source (`AGPL-3.0-only`):** [LICENSE.md](LICENSE.md)
- **Commercial (`LicenseRef-Commercial`):** [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) (tiers start at \$19/mo Solo and \$99/mo Team)
- **Release History:** [CHANGELOG.md](CHANGELOG.md)

Copyright (c) 2026 Quinn Riding. All rights reserved.
