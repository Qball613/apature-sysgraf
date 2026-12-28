# Changelog

All notable changes to Apature SysGraf (`apature-sysgraf`) are documented in this file.

## v0.2.0 — Public Release (2026-12-27)

- **Clean-room modular workspace:** Split into `sysgraf-core`, `sysgraf-chemotaxis`, `sysgraf-forage`, `sysgraf-activate`, `sysgraf-packet`, and per-language Tree-sitter crates (`python`, `go`, `java`, `ts`, `rust`, `cpp`).
- **Prebuilt cross-platform binaries:** Automated GitHub Actions releases for Windows (`x86_64`), Linux (`x86_64`, `arm64`), and macOS (`arm64`, `x86_64`).
- **Verified 6-language benchmark:** 6/6 file hit, symbol selection, inline span, atomic BLAKE3 patch, and post-write freshness across Python, TypeScript, Go, Java, Rust, and C/C++.
- **Repository history note:** Earlier private development commits were squashed into the single `v0.2.0` public release commit (`release: Apature SysGraf v0.2.0 (Apature SysGraf)`).

---

## Earlier Development — Sections 2 & 3 (Polyglot Extractor Completeness, Traversal Policy, Co-Change Accuracy & Benchmark Integrity)

### Fixed — Dead Code & C++ Preprocessor-Split `ERROR` Recovery (`src/extract_cpp.rs`)
- Wired `Cx::item`'s `"ERROR"` arm to `self.recover_error_definitions(item, scope)`, replacing the older inline stopgap loop from commit `5a47c73`.
- Eliminated unused-method warnings for `recover_error_definitions`, `recover_split_header`, and `lines_row_of_byte` while ensuring forward prototypes (`declaration`, `field_declaration`) inside tree-sitter `ERROR` blocks are never emitted as `fn` definitions.
- Added regression test `extract_cpp::tests::cpp_error_recovery_extracts_split_headers_and_skips_prototypes`.
- Confirmed `src/query.rs` remains warning-free across `bin` and `test` targets.

### Added / Changed — Section 2: Polyglot Spans, Fields, Assignments, Assertions & Interprocedural Edges

#### Go (`src/extract_go.rs`)
- **Per-`type_spec` spans:** Grouped `type ( ... )` blocks now push each `type_spec` using `spec` instead of the outer `type_declaration` node. `leading_docs` falls back to the parent `type_declaration`'s comments only for ungrouped declarations starting on the same row.
- **Struct field nodes:** `struct_type` bodies now emit `kind = "field"` nodes (supporting multi-name `X, Y int` declarations and embedded fields such as `*pkg.Logger`) with `CONTAINS` edges from the owning struct so `READS`/`WRITES` and `@field:Owner::Name` resolve.
- **Parameters, locals & `call_arguments`:** Extracts 0-based `param#N` formal `parameter` nodes (`parameter_declaration`, including multi-name groups, and `variadic_parameter_declaration`) and block-scoped `var` bindings (`short_var_declaration`, `var_spec`). Populates `CallArgumentEvidence` JSON on `CALLS` refs (stopping at `variadic_argument`, skipping comments).
- **No false LHS `READS`:** Plain `=` assignments emit `WRITES` only; compound assignments (`+=`, `-=`, etc.) and `inc_statement`/`dec_statement` emit both `WRITES` and `READS`. Receiver-method call callees (`recv.Method()`) no longer emit false `READS` on `Method`.
- Added end-to-end test `extract_go::tests::go_grouped_type_spans_struct_fields_assignments_and_arg_to_param`.

#### Java (`src/extract_java.rs`)
- **Per-declarator field spans:** Multi-field `field_declaration` statements now push each `variable_declarator` using `decl` instead of the outer `item` node.
- **Parameters, locals & `call_arguments`:** Extracts 0-based `param#N` formal `parameter` nodes (`formal_parameter`, `spread_parameter`, skipping `receiver_parameter`) and block-scoped `local_variable_declaration` `var` nodes. Populates `CallArgumentEvidence` JSON on `method_invocation` refs.
- **No false LHS `READS`:** Plain `=` assignments emit `WRITES` only; compound assignments and `update_expression` emit both `WRITES` and `READS` on `this.<field>`.
- Added end-to-end test `extract_java::tests::java_multi_field_spans_assignments_and_arg_to_param`.

#### TypeScript / TSX / JavaScript (`src/extract_ts.rs`)
- **Per-declarator spans & signatures:** Multi-declarator `lexical_declaration` / `variable_declaration` items now push each `variable_declarator` using `decl` (for both function-valued declarators and `UPPER_CASE` constants), trimming multi-line arrow/function signatures before their `statement_block` body.
- **Parameters, locals & `call_arguments`:** Extracts 0-based `param#N` formal `parameter` nodes across all four callable forms (declarations, methods/signatures, function-valued declarators, and assigned function expressions), supporting both TypeScript (`required_parameter`/`optional_parameter`, skipping explicit `this`) and JavaScript (`assignment_pattern`, `rest_pattern`, single-arg arrow `parameter`). Collects block-scoped `var` bindings and populates `CallArgumentEvidence` JSON (stopping at `spread_element`).
- **No false LHS `READS`:** Plain assignments emit `WRITES` only; `augmented_assignment_expression` and `update_expression` emit both `WRITES` and `READS` on `this.<prop>`. Call callees (`this.method()`) no longer emit false `READS`.
- Added end-to-end test `extract_ts::tests::ts_multi_declarator_spans_assignments_and_arg_to_param`.

#### Python (`src/extract_py.rs`)
- **Deduplicated `field` nodes:** Class-body annotated/assigned variables (`count: int`, `count: int = 0`, tuple/chained assignments) and method `self.<attr>` assignment targets emit deduplicated `kind = "field"` nodes keyed by `(class_id, attr_name)` with `CONTAINS` edges from the owning class.
- **Assignment & augmented-assignment discipline:** Plain `assignment` LHS targets emit `WRITES` only (no false `READS`). `augmented_assignment` (`+=`, `-=`, etc.) emits both `WRITES` and `READS` on `self.<attr>`. Call callees (`self.method()`) no longer emit false `READS`.
- **Target-based `ASSERTS` edges:** `assert_statement` extracts deduplicated `ASSERTS` edges to referenced identifiers, bound parameters/locals, and attributes inside the condition expression instead of emitting discarded `src_id -> src_id` self-edges.
- **Parameters, locals & `call_arguments`:** Extracts 0-based `param#N` formal `parameter` nodes (skipping leading `self`/`cls` on non-`@staticmethod` methods), function-scoped `var` bindings, and `CallArgumentEvidence` JSON (stopping at keyword/splat arguments).
- **Clippy cleanup:** Tupled `(lhs, stmt)` in `PyCx::collect_py_lhs_targets` to stay within `clippy::too_many_arguments` under `-D warnings`.
- Added end-to-end test `extract_py::tests::py_fields_augmented_assign_assert_targets_and_arg_to_param`.

### Added / Changed — Section 3: Traversal Policy, Co-Change Accuracy & Benchmark Integrity

#### Retrieval (`src/retrieval.rs`)
- **`IMPORTS` traversal policy:** Added `"IMPORTS"` to `relationship_policy` (`weight: 0.62`, `traversal_cost: 0.016`, `allow_ast: true`, `allow_semantic: false`, `max_fanout: 32`), added incoming cues in `prefers_incoming_direction`, and added `("IMPORTS", true, false)` with exact parameter assertions to `relationship_policy_covers_extractor_and_semantic_edge_inventory`.
- **Intent-aware example/benchmark penalty:** Added token-based `query_mentions_example_or_bench` (matching `example`/`examples`/`sample`/`samples`/`demo`/`demos`/`benchmark`/`benchmarks`/`bench`/`benches`/`benchmarking` without false substring hits on words like `"resample"`). Gated the `-0.18` `is_example_or_bench_path` penalty in both `seed_relevance_score` and `seed_relevance_score_csr` (via `CompiledQuery::mentions_example_or_bench`).
- Added tests `imports_edges_traverse_end_to_end_from_indexed_files` and `example_and_bench_penalty_applies_only_without_explicit_query_intent`.

#### Indexing & Git Co-Change Mining (`src/index.rs`)
- **True Jaccard denominator:** `mine_git_cochanges` now increments `file_commits` for every indexed authored file touched in a commit (including single-file commits) before filtering pair emission to `2..=25`-file commits.
- **Git `HEAD` tracking:** Added `current_git_head` and persisted `meta['git_head']` in SQLite. `index_repo` now re-runs `mine_git_cochanges` whenever `HEAD` advances even if `stats.changed == 0 && stats.removed == 0`, while performing zero SQLite mutations on true no-op runs so the `CsrGraph` cache stays warm.
- **Pre-sorted formal parameters:** `resolve_refs` now parses `param:` / `param#` leading integer positions and sorts each `Vec` in `params_by_callee` once immediately after preload, eliminating per-call sorting and `Vec` cloning inside the `CALLS` loop.
- Added test `index::tests::cochange_jaccard_counts_single_file_commits_and_refreshes_on_head_change`.

#### Benchmarks (`src/benchmark.rs`)
- **Structured relationship coverage:** `evaluate_facets` now checks `active_rels.iter().any(|r| r == rel)` exclusively, removing the `|| raw_output.contains(rel.as_str())` text fallback and the unused `raw_output` parameter to prevent prose false positives.
- Added test `benchmark::tests::evaluate_facets_uses_active_relationships_not_raw_output_text`.

### Verification Gate
- `cargo clippy --all-targets -- -D warnings`: 0 warnings, 0 errors.
- `cargo test --bin repo-web`: 161 passed, 0 failed.
- `cargo build --release`: succeeded cleanly.

---

## `e39f28d` — Section 1: Patch Atomicity, Workspace Confinement & C++ ERROR Recovery
- Made `apply_span_patch` writes atomic (`atomic_write` temp file + sync + rename) with mandatory undo snapshots in `.repo-web/undo/` and automatic rollback on re-index failure.
- Added `normalize_patch_rel` and `resolve_confined_target` to reject NUL bytes, Windows drive/UNC prefixes, `..` traversal, and symlinks escaping the canonical repository root.
- Enforced mandatory exact-range BLAKE3 `expected_span_hash` (unless `allow_unverified = true`), removed enclosing-node/child-node hash fallbacks, fixed `line_end`-without-`line_start` range resolution, and scoped substring idempotence checks to the anchored node span.
- Added `Cx::recover_error_definitions`, `Cx::recover_split_header`, and `Cx::lines_row_of_byte` in `src/extract_cpp.rs` (wired in `Unreleased` above).
