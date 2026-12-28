// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Go structural extraction via tree-sitter-go.
//!
//! Key extraction invariants:
//! - Grouped `type ( ... )` declarations emit one node per `type_spec` using
//!   the spec's own line span (falling back to the outer `type_declaration`'s
//!   leading doc comment only when ungrouped on the same starting row).
//! - `struct_type` bodies emit `kind = "field"` nodes (including multi-name
//!   `X, Y int` declarations and embedded struct fields) with `CONTAINS` edges
//!   from the owning struct so `READS`, `WRITES`, and `@field:Owner::Name`
//!   argument references resolve in `index::resolve_refs`.
//! - Formal parameters are emitted as `{fn_id}::parameter::{name}` with
//!   0-based `param#N` signature prefixes (receivers live under `receiver`, so
//!   formal parameters align 1:1 with positional call arguments). Local
//!   bindings from `short_var_declaration` and `var_spec` are emitted as
//!   `kind = "var"` nodes, and positional `CallArgumentEvidence` JSON is
//!   attached to `CALLS` refs to enable `ARGUMENT_TO_PARAMETER` stitching.
//! - Assignment LHS targets emit `WRITES` only for plain `=`, and both
//!   `WRITES` and `READS` for compound assignments (`+=`, `-=`, etc.) and
//!   `inc_statement` / `dec_statement`. Receiver-method call callees
//!   (`recv.Method()`) never emit false `READS` on `Method`.

use std::collections::{HashMap, HashSet};
use sysgraf_core::compact;
use sysgraf_core::{
    file_node, first_sentence, reference_with_evidence, span_hash, CallArgumentEvidence,
    EvidenceSpan, ExNode, Extraction,
};
use tree_sitter::Node;

struct LocalBinding {
    name: String,
    id: String,
    type_name: Option<String>,
    visible_from: usize,
    visible_until: usize,
}

struct GoCx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    imported_pkgs: HashSet<String>,
    out: Extraction,
}

impl<'a> GoCx<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn unique_id(&mut self, base: String) -> String {
        if !self.used.contains_key(&base) {
            self.used.insert(base.clone(), 1);
            return base;
        }
        let mut c = self.used.get(&base).copied().unwrap_or(1) + 1;
        loop {
            let cand = format!("{base}#{c}");
            if !self.used.contains_key(&cand) {
                self.used.insert(base, c);
                self.used.insert(cand.clone(), 1);
                return cand;
            }
            c += 1;
        }
    }

    fn leading_docs(&self, item: Node) -> (String, i64) {
        let mut docs = Vec::new();
        let mut start = item.start_position().row as i64 + 1;
        let mut cur = item.prev_sibling();
        while let Some(p) = cur {
            if p.kind() == "comment" && p.end_position().row + 1 >= (start - 1) as usize {
                let raw = self.text(p).trim();
                let cleaned = raw
                    .trim_start_matches("//")
                    .trim_start_matches("/*")
                    .trim_end_matches("*/")
                    .trim();
                if !cleaned.is_empty() {
                    docs.push(cleaned.to_string());
                }
                start = p.start_position().row as i64 + 1;
                cur = p.prev_sibling();
            } else {
                break;
            }
        }
        if docs.is_empty() && item.kind() == "type_spec" {
            if let Some(parent) = item.parent().filter(|p| {
                p.kind() == "type_declaration"
                    && p.start_position().row == item.start_position().row
            }) {
                let mut cur = parent.prev_sibling();
                let mut pstart = parent.start_position().row as i64 + 1;
                while let Some(p) = cur {
                    if p.kind() == "comment" && p.end_position().row + 1 >= (pstart - 1) as usize {
                        let raw = self.text(p).trim();
                        let cleaned = raw
                            .trim_start_matches("//")
                            .trim_start_matches("/*")
                            .trim_end_matches("*/")
                            .trim();
                        if !cleaned.is_empty() {
                            docs.push(cleaned.to_string());
                        }
                        pstart = p.start_position().row as i64 + 1;
                        start = pstart;
                        cur = p.prev_sibling();
                    } else {
                        break;
                    }
                }
            }
        }
        docs.reverse();
        (first_sentence(&docs.join(" "), 240), start)
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches(['{', ' ', '\n', '\r']), 200)
    }

    fn push_node(
        &mut self,
        item: Node,
        base_id: String,
        name: String,
        kind: &str,
        parent_name: String,
    ) -> String {
        let (summary, start) = self.leading_docs(item);
        let end = item.end_position().row as i64 + 1;
        let id = self.unique_id(base_id);
        self.out.nodes.push(ExNode {
            id: id.clone(),
            name,
            kind: kind.into(),
            line_start: start,
            line_end: end,
            span_hash: span_hash(&self.lines, start, end),
            parent_name,
            signature: self.signature(item),
            summary,
        });
        id
    }

    fn add_ref(
        &mut self,
        src: &str,
        target: &str,
        qual: &str,
        rel: &'static str,
        exact: bool,
        node: Node,
    ) {
        if src.is_empty() || target.is_empty() {
            return;
        }
        let s = node.start_position().row as i64 + 1;
        let e = node.end_position().row as i64 + 1;
        self.out.refs.push(reference_with_evidence(
            src,
            target,
            qual,
            rel,
            exact,
            &self.lines,
            EvidenceSpan::new(s, e),
        ));
    }

    fn add_call_ref(
        &mut self,
        src: &str,
        target: &str,
        qual: &str,
        rel: &'static str,
        node: Node,
        call_arguments: String,
    ) {
        if src.is_empty() || target.is_empty() {
            return;
        }
        let s = node.start_position().row as i64 + 1;
        let e = node.end_position().row as i64 + 1;
        let mut r = reference_with_evidence(
            src,
            target,
            qual,
            rel,
            false,
            &self.lines,
            EvidenceSpan::new(s, e),
        );
        r.call_arguments = call_arguments;
        self.out.refs.push(r);
    }

    fn binding_for_node<'b>(
        &self,
        node: Node,
        bindings: &'b [LocalBinding],
    ) -> Option<&'b LocalBinding> {
        if node.kind() != "identifier" {
            return None;
        }
        let name = self.text(node);
        bindings
            .iter()
            .filter(|b| {
                b.name == name
                    && node.start_byte() >= b.visible_from
                    && node.start_byte() <= b.visible_until
            })
            .max_by_key(|b| b.visible_from)
    }

    fn enclosing_block_end(&self, node: Node, body: Node) -> usize {
        let mut cur = node.parent();
        while let Some(p) = cur {
            if p.kind() == "block" {
                return p.end_byte();
            }
            if p.id() == body.id() {
                break;
            }
            cur = p.parent();
        }
        body.end_byte()
    }

    /// Extracts 0-based formal `parameter` nodes (`param#N ...`) from a Go
    /// function or method's `parameter_list`, expanding multi-name parameter
    /// declarations (`a, b int`) and variadic parameters into ordered
    /// `LocalBinding` entries. Receiver parameters are excluded because they
    /// occupy the separate `receiver` field in tree-sitter-go.
    fn extract_parameters(
        &mut self,
        fn_item: Node,
        fn_id: &str,
        body: Option<Node>,
        bindings: &mut Vec<LocalBinding>,
    ) {
        let Some(params) = fn_item.child_by_field_name("parameters") else {
            return;
        };
        let (vis_from, vis_until) = body
            .map(|b| (b.start_byte(), b.end_byte()))
            .unwrap_or((fn_item.end_byte(), fn_item.end_byte()));
        let mut param_idx = 0usize;
        let mut c = params.walk();
        for param in params.named_children(&mut c) {
            match param.kind() {
                "parameter_declaration" => {
                    let param_type = param.child_by_field_name("type").and_then(|t| {
                        let raw = self.text(t).trim().trim_start_matches('*');
                        let base = raw.split(['[', '{']).next().unwrap_or(raw).trim();
                        (!base.is_empty() && !base.contains(' ')).then(|| base.to_string())
                    });
                    let mut nc = param.walk();
                    let names: Vec<Node> = param.children_by_field_name("name", &mut nc).collect();
                    for name_node in names {
                        let pname = self.text(name_node).trim().to_string();
                        if pname.is_empty() || pname == "_" {
                            param_idx += 1;
                            continue;
                        }
                        let span_node = if param.start_position().row == param.end_position().row {
                            param
                        } else {
                            name_node
                        };
                        let pid = self.push_node(
                            span_node,
                            format!("{fn_id}::parameter::{pname}"),
                            pname.clone(),
                            "parameter",
                            fn_id.to_string(),
                        );
                        if let Some(n) = self.out.nodes.last_mut() {
                            n.signature = format!("param#{param_idx} {}", n.signature);
                        }
                        self.add_ref(fn_id, &pid, "", "CONTAINS", true, span_node);
                        bindings.push(LocalBinding {
                            name: pname,
                            id: pid,
                            type_name: param_type.clone(),
                            visible_from: vis_from,
                            visible_until: vis_until,
                        });
                        param_idx += 1;
                    }
                }
                "variadic_parameter_declaration" => {
                    if let Some(name_node) = param.child_by_field_name("name") {
                        let pname = self.text(name_node).trim().to_string();
                        if !pname.is_empty() && pname != "_" {
                            let span_node =
                                if param.start_position().row == param.end_position().row {
                                    param
                                } else {
                                    name_node
                                };
                            let pid = self.push_node(
                                span_node,
                                format!("{fn_id}::parameter::{pname}"),
                                pname.clone(),
                                "parameter",
                                fn_id.to_string(),
                            );
                            if let Some(n) = self.out.nodes.last_mut() {
                                n.signature = format!("param#{param_idx} {}", n.signature);
                            }
                            self.add_ref(fn_id, &pid, "", "CONTAINS", true, span_node);
                            bindings.push(LocalBinding {
                                name: pname,
                                id: pid,
                                type_name: None,
                                visible_from: vis_from,
                                visible_until: vis_until,
                            });
                        }
                    }
                    param_idx += 1;
                }
                _ => {}
            }
        }
    }

    /// Collects block-scoped local `var` bindings from `short_var_declaration`
    /// and `var_spec` nodes inside a function body (without descending into
    /// nested `func_literal` closures) so call arguments can resolve to exact
    /// local node IDs.
    fn collect_local_bindings(
        &mut self,
        node: Node,
        body: Node,
        fn_id: &str,
        bindings: &mut Vec<LocalBinding>,
    ) {
        if node.kind() == "func_literal" {
            return;
        }
        match node.kind() {
            "short_var_declaration" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let vis_until = self.enclosing_block_end(node, body);
                    let mut c = left.walk();
                    let targets: Vec<Node> = left.named_children(&mut c).collect();
                    for lhs in targets {
                        if lhs.kind() == "identifier" {
                            let name = self.text(lhs).trim().to_string();
                            if name.is_empty() || name == "_" {
                                continue;
                            }
                            let already = bindings.iter().any(|b| {
                                b.name == name
                                    && node.start_byte() >= b.visible_from
                                    && node.start_byte() <= b.visible_until
                            });
                            if !already {
                                let span_node =
                                    if node.start_position().row == node.end_position().row {
                                        node
                                    } else {
                                        lhs
                                    };
                                let lid = self.push_node(
                                    span_node,
                                    format!("{fn_id}::local::{name}"),
                                    name.clone(),
                                    "var",
                                    fn_id.to_string(),
                                );
                                self.add_ref(fn_id, &lid, "", "CONTAINS", true, span_node);
                                bindings.push(LocalBinding {
                                    name,
                                    id: lid,
                                    type_name: None,
                                    visible_from: node.end_byte(),
                                    visible_until: vis_until,
                                });
                            }
                        }
                    }
                }
            }
            "var_spec" => {
                let vis_until = self.enclosing_block_end(node, body);
                let var_type = node.child_by_field_name("type").and_then(|t| {
                    let raw = self.text(t).trim().trim_start_matches('*');
                    let base = raw.split(['[', '{']).next().unwrap_or(raw).trim();
                    (!base.is_empty() && !base.contains(' ')).then(|| base.to_string())
                });
                let mut c = node.walk();
                let names: Vec<Node> = node.children_by_field_name("name", &mut c).collect();
                for name_node in names {
                    let name = self.text(name_node).trim().to_string();
                    if name.is_empty() || name == "_" {
                        continue;
                    }
                    let span_node = if node.start_position().row == node.end_position().row {
                        node
                    } else {
                        name_node
                    };
                    let lid = self.push_node(
                        span_node,
                        format!("{fn_id}::local::{name}"),
                        name.clone(),
                        "var",
                        fn_id.to_string(),
                    );
                    self.add_ref(fn_id, &lid, "", "CONTAINS", true, span_node);
                    bindings.push(LocalBinding {
                        name,
                        id: lid,
                        type_name: var_type.clone(),
                        visible_from: node.end_byte(),
                        visible_until: vis_until,
                    });
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        let kids: Vec<Node> = node.named_children(&mut c).collect();
        for kid in kids {
            self.collect_local_bindings(kid, body, fn_id, bindings);
        }
    }

    /// Extracts positional argument evidence (`@field:Owner::Field`, exact
    /// `LocalBinding` ID, or `@constant:TOKEN`) from a call argument subtree,
    /// stopping at nested `call_expression` or `func_literal` boundaries.
    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        recv_var: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
        if node.kind() == "selector_expression" {
            if !recv_var.is_empty() && !owner.is_empty() {
                let op = node
                    .child_by_field_name("operand")
                    .map(|o| self.text(o).trim())
                    .unwrap_or("");
                if op == recv_var {
                    if let Some(field) = node.child_by_field_name("field") {
                        let start = field.start_position().row as i64 + 1;
                        let end = field.end_position().row as i64 + 1;
                        out.push(CallArgumentEvidence {
                            source: format!("@field:{owner}::{}", self.text(field)),
                            line_start: start,
                            line_end: end,
                            span_hash: span_hash(&self.lines, start, end),
                        });
                    }
                }
            }
            return;
        }
        if node.kind() == "identifier" {
            let source = if let Some(binding) = self.binding_for_node(node, bindings) {
                Some(binding.id.clone())
            } else {
                let token = self.text(node);
                let upper = token.chars().any(|ch| ch.is_ascii_alphabetic())
                    && token
                        .chars()
                        .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
                upper.then(|| format!("@constant:{token}"))
            };
            if let Some(source) = source {
                let start = node.start_position().row as i64 + 1;
                let end = node.end_position().row as i64 + 1;
                out.push(CallArgumentEvidence {
                    source,
                    line_start: start,
                    line_end: end,
                    span_hash: span_hash(&self.lines, start, end),
                });
            }
            return;
        }
        if matches!(node.kind(), "call_expression" | "func_literal") {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_call_argument_sources(child, bindings, owner, recv_var, out);
        }
    }

    /// Extracts `kind = "field"` nodes for a Go `struct_type`, handling both
    /// multi-name `field_declaration`s (`X, Y int`) and embedded struct fields
    /// (`*pkg.Logger`), and links each field to its owning struct via `CONTAINS`.
    fn extract_struct_fields(&mut self, struct_node: Node, struct_id: &str, struct_name: &str) {
        let mut c = struct_node.walk();
        let Some(field_list) = struct_node
            .named_children(&mut c)
            .find(|n| n.kind() == "field_declaration_list")
        else {
            return;
        };
        let mut fc = field_list.walk();
        let decls: Vec<Node> = field_list
            .named_children(&mut fc)
            .filter(|n| n.kind() == "field_declaration")
            .collect();
        for fdecl in decls {
            let mut nc = fdecl.walk();
            let names: Vec<Node> = fdecl.children_by_field_name("name", &mut nc).collect();
            if !names.is_empty() {
                for name_node in names {
                    let fname = self.text(name_node).trim().to_string();
                    if fname.is_empty() {
                        continue;
                    }
                    let fid = self.push_node(
                        fdecl,
                        format!("{struct_id}::{fname}"),
                        fname,
                        "field",
                        struct_name.to_string(),
                    );
                    self.add_ref(struct_id, &fid, "", "CONTAINS", true, fdecl);
                }
            } else if let Some(ty) = fdecl.child_by_field_name("type") {
                let raw = self.text(ty).trim().trim_start_matches('*');
                let no_generics = raw.split('[').next().unwrap_or(raw).trim();
                let embedded = no_generics.rsplit('.').next().unwrap_or(no_generics).trim();
                if !embedded.is_empty() {
                    let fid = self.push_node(
                        fdecl,
                        format!("{struct_id}::{embedded}"),
                        embedded.to_string(),
                        "field",
                        struct_name.to_string(),
                    );
                    self.add_ref(struct_id, &fid, "", "CONTAINS", true, fdecl);
                }
            }
        }
    }

    fn extract_interface_methods(&mut self, iface: Node, iface_id: &str, iface_name: &str) {
        let mut cursor = iface.walk();
        for ch in iface.named_children(&mut cursor) {
            if matches!(ch.kind(), "method_elem" | "method_spec") {
                let Some(name_node) = ch.child_by_field_name("name") else {
                    continue;
                };
                let mname = self.text(name_node).trim().to_string();
                if mname.is_empty() {
                    continue;
                }
                let mid = self.push_node(
                    ch,
                    format!("{}::{iface_name}::{mname}", self.path),
                    mname,
                    "method",
                    iface_name.to_string(),
                );
                self.add_ref(&mid, iface_id, "", "METHOD_OF", true, ch);
            }
        }
    }

    fn receiver_type(&self, item: Node) -> Option<(String, String)> {
        let recv = item.child_by_field_name("receiver")?;
        let mut cursor = recv.walk();
        for param in recv.named_children(&mut cursor) {
            if param.kind() == "parameter_declaration" {
                let recv_var = param
                    .child_by_field_name("name")
                    .map(|n| self.text(n).trim().to_string())
                    .unwrap_or_default();
                if let Some(ty) = param.child_by_field_name("type") {
                    let t = self.text(ty).trim().trim_start_matches('*');
                    let base = t.split('[').next().unwrap_or(t).trim();
                    if !base.is_empty() {
                        return Some((base.to_string(), recv_var));
                    }
                }
            }
        }
        None
    }

    fn walk(&mut self, root_node: Node) {
        let file_id = self.path.to_string();
        let mut cursor = root_node.walk();
        for item in root_node.named_children(&mut cursor) {
            match item.kind() {
                "import_declaration" => {
                    let mut stack = vec![item];
                    while let Some(cur) = stack.pop() {
                        if cur.kind() == "import_spec" {
                            let alias = cur
                                .child_by_field_name("name")
                                .map(|n| self.text(n).trim().to_string());
                            if let Some(path_node) = cur.child_by_field_name("path") {
                                let pkg = self.text(path_node).trim_matches('"');
                                if !pkg.is_empty() {
                                    self.add_ref(&file_id, pkg, "", "IMPORTS", false, path_node);
                                    if let Some(short) =
                                        pkg.rsplit('/').next().filter(|s| !s.is_empty())
                                    {
                                        self.add_ref(
                                            &file_id, short, "", "IMPORTS", false, path_node,
                                        );
                                        if let Some(a) =
                                            alias.filter(|a| !a.is_empty() && a != "_" && a != ".")
                                        {
                                            self.imported_pkgs.insert(a);
                                        } else {
                                            self.imported_pkgs.insert(short.to_string());
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if cur.kind() == "interpreted_string_literal" {
                            let pkg = self.text(cur).trim_matches('"');
                            if !pkg.is_empty() {
                                self.add_ref(&file_id, pkg, "", "IMPORTS", false, cur);
                                if let Some(short) =
                                    pkg.rsplit('/').next().filter(|s| !s.is_empty())
                                {
                                    self.add_ref(&file_id, short, "", "IMPORTS", false, cur);
                                    self.imported_pkgs.insert(short.to_string());
                                }
                            }
                        }
                        let mut c = cur.walk();
                        for kid in cur.named_children(&mut c) {
                            stack.push(kid);
                        }
                    }
                }
                "type_declaration" => {
                    let mut c = item.walk();
                    for spec in item.named_children(&mut c) {
                        if spec.kind() == "type_spec" {
                            let Some(name_node) = spec.child_by_field_name("name") else {
                                continue;
                            };
                            let name = self.text(name_node).to_string();
                            let ty_node = spec.child_by_field_name("type");
                            let kind = ty_node
                                .map(|t| match t.kind() {
                                    "struct_type" => "struct",
                                    "interface_type" => "interface",
                                    _ => "type",
                                })
                                .unwrap_or("type");
                            let id = self.push_node(
                                spec,
                                format!("{}::{name}", self.path),
                                name.clone(),
                                kind,
                                String::new(),
                            );
                            self.add_ref(&file_id, &id, "", "CONTAINS", true, spec);
                            if let Some(t) = ty_node.filter(|t| t.kind() == "struct_type") {
                                self.extract_struct_fields(t, &id, &name);
                            } else if let Some(t) = ty_node.filter(|t| t.kind() == "interface_type")
                            {
                                self.extract_interface_methods(t, &id, &name);
                            }
                        }
                    }
                }
                "const_declaration" | "var_declaration" => {
                    let kind = if item.kind() == "const_declaration" {
                        "const"
                    } else {
                        "var"
                    };
                    let mut c = item.walk();
                    for spec in item.named_children(&mut c) {
                        if matches!(spec.kind(), "const_spec" | "var_spec") {
                            if let Some(name_node) = spec.child_by_field_name("name") {
                                let name = self.text(name_node).to_string();
                                if !name.is_empty() {
                                    let id = self.push_node(
                                        spec,
                                        format!("{}::{name}", self.path),
                                        name,
                                        kind,
                                        String::new(),
                                    );
                                    self.add_ref(&file_id, &id, "", "CONTAINS", true, spec);
                                }
                            }
                        }
                    }
                }
                "function_declaration" => {
                    let Some(name_node) = item.child_by_field_name("name") else {
                        continue;
                    };
                    let name = self.text(name_node).to_string();
                    let is_test = self.path.ends_with("_test.go")
                        && (name.starts_with("Test") || name.starts_with("Benchmark"));
                    let kind = if is_test { "test" } else { "fn" };
                    let id = self.push_node(
                        item,
                        format!("{}::{name}", self.path),
                        name,
                        kind,
                        String::new(),
                    );
                    self.add_ref(&file_id, &id, "", "CONTAINS", true, item);
                    let body = item.child_by_field_name("body");
                    let mut bindings = Vec::new();
                    self.extract_parameters(item, &id, body, &mut bindings);
                    if let Some(body) = body {
                        self.collect_local_bindings(body, body, &id, &mut bindings);
                        self.collect_body_refs(body, &id, "", "", &bindings, is_test);
                    }
                }
                "method_declaration" => {
                    let Some(name_node) = item.child_by_field_name("name") else {
                        continue;
                    };
                    let name = self.text(name_node).to_string();
                    let (owner, recv_var) = self.receiver_type(item).unwrap_or_default();
                    let base_id = if owner.is_empty() {
                        format!("{}::{name}", self.path)
                    } else {
                        format!("{}::{owner}::{name}", self.path)
                    };
                    let id = self.push_node(item, base_id, name, "method", owner.clone());
                    if !owner.is_empty() {
                        self.add_ref(&id, &owner, "", "METHOD_OF", false, item);
                    } else {
                        self.add_ref(&file_id, &id, "", "CONTAINS", true, item);
                    }
                    let body = item.child_by_field_name("body");
                    let mut bindings = Vec::new();
                    self.extract_parameters(item, &id, body, &mut bindings);
                    if let Some(body) = body {
                        self.collect_local_bindings(body, body, &id, &mut bindings);
                        self.collect_body_refs(body, &id, &owner, &recv_var, &bindings, false);
                    }
                }
                _ => {}
            }
        }
    }

    /// Walks a Go function/method body to emit `CALLS`/`TESTS` (with positional
    /// `call_arguments`), `WRITES`, and `READS` references without descending
    /// into nested `func_literal` closures. Plain `=` assignment LHS targets
    /// emit `WRITES` only; compound assignments and `++`/`--` emit both
    /// `WRITES` and `READS`.
    fn collect_body_refs(
        &mut self,
        node: Node,
        src_id: &str,
        owner: &str,
        recv_var: &str,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        match node.kind() {
            "func_literal" => return,
            "call_expression" => {
                let mut call_arguments = Vec::<Vec<CallArgumentEvidence>>::new();
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for arg in args.named_children(&mut c) {
                        if matches!(arg.kind(), "comment" | "line_comment" | "block_comment") {
                            continue;
                        }
                        if arg.kind() == "variadic_argument" {
                            break;
                        }
                        let mut sources = Vec::new();
                        self.collect_call_argument_sources(
                            arg,
                            bindings,
                            owner,
                            recv_var,
                            &mut sources,
                        );
                        call_arguments.push(sources);
                    }
                }
                let call_args_json = serde_json::to_string(&call_arguments).unwrap_or_default();
                if let Some(func) = node.child_by_field_name("function") {
                    let (callee, qual) = match func.kind() {
                        "identifier" => (self.text(func).to_string(), String::new()),
                        "selector_expression" => {
                            let field = func
                                .child_by_field_name("field")
                                .map(|f| self.text(f))
                                .unwrap_or("");
                            let op_node = func.child_by_field_name("operand");
                            let op = op_node.map(|o| self.text(o).trim()).unwrap_or("");
                            let q = if !recv_var.is_empty() && op == recv_var {
                                owner.to_string()
                            } else if !op.is_empty() && self.imported_pkgs.contains(op) {
                                op.to_string()
                            } else if let Some(binding) =
                                op_node.and_then(|o| self.binding_for_node(o, bindings))
                            {
                                binding
                                    .type_name
                                    .clone()
                                    .unwrap_or_else(|| "@local".to_string())
                            } else {
                                String::new()
                            };
                            (field.to_string(), q)
                        }
                        _ => (String::new(), String::new()),
                    };
                    if !callee.is_empty() {
                        let rel = if is_test { "TESTS" } else { "CALLS" };
                        self.add_call_ref(src_id, &callee, &qual, rel, func, call_args_json);
                    }
                    if func.kind() == "selector_expression" {
                        if let Some(op_node) = func.child_by_field_name("operand") {
                            self.collect_body_refs(
                                op_node, src_id, owner, recv_var, bindings, is_test,
                            );
                        }
                    } else {
                        self.collect_body_refs(func, src_id, owner, recv_var, bindings, is_test);
                    }
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    self.collect_body_refs(args, src_id, owner, recv_var, bindings, is_test);
                }
                return;
            }
            "assignment_statement" => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o).trim().to_string())
                    .or_else(|| {
                        let (l, r) = (left?, right?);
                        std::str::from_utf8(self.src.get(l.end_byte()..r.start_byte())?)
                            .ok()
                            .map(|s| s.trim().to_string())
                    })
                    .unwrap_or_else(|| "=".to_string());
                let is_compound = op != "=";
                if let Some(left) = left {
                    let mut c = left.walk();
                    let targets: Vec<Node> = left.named_children(&mut c).collect();
                    for lhs in targets {
                        if lhs.kind() == "selector_expression" {
                            let op_node = lhs.child_by_field_name("operand");
                            let op_text = op_node.map(|o| self.text(o).trim()).unwrap_or("");
                            if !recv_var.is_empty() && op_text == recv_var {
                                if let Some(field) = lhs.child_by_field_name("field") {
                                    self.add_ref(
                                        src_id,
                                        self.text(field),
                                        owner,
                                        "WRITES",
                                        false,
                                        field,
                                    );
                                    if is_compound {
                                        self.add_ref(
                                            src_id,
                                            self.text(field),
                                            owner,
                                            "READS",
                                            false,
                                            field,
                                        );
                                    }
                                }
                            } else if let Some(op_node) = op_node {
                                self.collect_body_refs(
                                    op_node, src_id, owner, recv_var, bindings, is_test,
                                );
                            }
                        } else if lhs.kind() == "index_expression" {
                            self.collect_body_refs(lhs, src_id, owner, recv_var, bindings, is_test);
                        }
                    }
                }
                if let Some(right) = right {
                    self.collect_body_refs(right, src_id, owner, recv_var, bindings, is_test);
                }
                return;
            }
            "inc_statement" | "dec_statement" => {
                if let Some(target) = node.named_child(0) {
                    if target.kind() == "selector_expression" && !recv_var.is_empty() {
                        let op_text = target
                            .child_by_field_name("operand")
                            .map(|o| self.text(o).trim())
                            .unwrap_or("");
                        if op_text == recv_var {
                            if let Some(field) = target.child_by_field_name("field") {
                                self.add_ref(
                                    src_id,
                                    self.text(field),
                                    owner,
                                    "WRITES",
                                    false,
                                    field,
                                );
                                self.add_ref(
                                    src_id,
                                    self.text(field),
                                    owner,
                                    "READS",
                                    false,
                                    field,
                                );
                            }
                            return;
                        }
                    }
                }
            }
            "selector_expression" if !recv_var.is_empty() => {
                let op = node
                    .child_by_field_name("operand")
                    .map(|o| self.text(o).trim())
                    .unwrap_or("");
                if op == recv_var {
                    if let Some(field) = node.child_by_field_name("field") {
                        self.add_ref(src_id, self.text(field), owner, "READS", false, field);
                    }
                }
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_body_refs(child, src_id, owner, recv_var, bindings, is_test);
        }
    }
}

pub fn extract_go(path: &str, src: &str) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Extraction::default();
    let Some(tree) = sysgraf_core::parse_with_language("go", tree_sitter_go::LANGUAGE.into(), src)
    else {
        out.nodes.push(file_node(
            path,
            &lines,
            String::new(),
            format!("{} lines", lines.len()),
        ));
        return out;
    };
    let mut cx = GoCx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        imported_pkgs: HashSet::new(),
        out,
    };
    let file_summary = tree
        .root_node()
        .named_child(0)
        .map(|first| cx.leading_docs(first).0)
        .unwrap_or_default();
    cx.out.nodes.push(file_node(
        path,
        &cx.lines,
        file_summary,
        format!("{} lines", cx.lines.len()),
    ));
    cx.walk(tree.root_node());
    cx.out
}

pub struct GoCipher;

impl sysgraf_core::LanguageCipher for GoCipher {
    fn id(&self) -> &'static str {
        "go"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["go"]
    }

    fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
        sysgraf_core::syntax_error_line_with_language("go", tree_sitter_go::LANGUAGE.into(), src)
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        extract_go(path, src)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_go_interface_methods_with_parent_name() {
        let src = r#"package binding
type Binding interface {
    Name() string
    Bind(*http.Request, any) error
}
"#;
        let ex = extract_go("binding/binding.go", src);
        let iface = ex
            .nodes
            .iter()
            .find(|n| n.name == "Binding" && n.kind == "interface")
            .expect("Binding interface node");
        assert_eq!(iface.id, "binding/binding.go::Binding");

        let name_m = ex
            .nodes
            .iter()
            .find(|n| n.id == "binding/binding.go::Binding::Name")
            .expect("Binding::Name method");
        assert_eq!(name_m.kind, "method");
        assert_eq!(name_m.parent_name, "Binding");

        let bind_m = ex
            .nodes
            .iter()
            .find(|n| n.id == "binding/binding.go::Binding::Bind")
            .expect("Binding::Bind method");
        assert_eq!(bind_m.kind, "method");
        assert_eq!(bind_m.parent_name, "Binding");
    }
}
