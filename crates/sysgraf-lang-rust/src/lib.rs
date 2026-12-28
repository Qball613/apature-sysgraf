// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Rust LanguageCipher for SysGraf.

use std::collections::HashMap;
use sysgraf_core::{
    compact, file_node, first_sentence, reference_with_context, reference_with_evidence, span_hash,
    CallArgumentEvidence, EvidenceSpan, ExNode, ExtractedCall, Extraction,
};
use tree_sitter::Node;
// ---------------------------------------------------------------- Rust ----

struct RustCx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    out: Extraction,
}

#[derive(Clone)]
struct Scope {
    prefix: String,    // id prefix, e.g. "src/db.rs" or "src/db.rs::inner"
    parent_id: String, // node that CONTAINS items in this scope
    owner: Option<(String, Option<String>)>, // (owner name, exact owner id) for impl/trait members
}

#[derive(Debug, Clone)]
struct LocalBinding {
    name: String,
    id: String,
    visible_from: usize,
    visible_until: usize,
}

impl<'a> RustCx<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn unique_id(&mut self, base: String) -> String {
        let c = self.used.entry(base.clone()).or_insert(0);
        *c += 1;
        if *c == 1 {
            base
        } else {
            format!("{base}#{c}")
        }
    }

    /// Doc comments + attributes directly above an item: (doc text, first line).
    fn leading_docs(&self, item: Node) -> (String, i64) {
        let mut docs: Vec<String> = Vec::new();
        let mut start = item.start_position().row as i64 + 1;
        let mut cur = item.prev_sibling();
        while let Some(p) = cur {
            match p.kind() {
                "attribute_item" => start = p.start_position().row as i64 + 1,
                "line_comment" => {
                    let t = self.text(p).trim();
                    if t.starts_with("///") && !t.starts_with("////") {
                        docs.push(t.trim_start_matches('/').trim().to_string());
                        start = p.start_position().row as i64 + 1;
                    } else {
                        break;
                    }
                }
                "block_comment" => {
                    let t = self.text(p).trim();
                    if t.starts_with("/**") {
                        docs.push(
                            t.trim_start_matches("/**")
                                .trim_end_matches("*/")
                                .replace('*', " "),
                        );
                        start = p.start_position().row as i64 + 1;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
            cur = p.prev_sibling();
        }
        docs.reverse();
        (docs.join(" "), start)
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches(['{', ' ', '\n', '\r', '=']), 200)
    }

    fn push(
        &mut self,
        item: Node,
        base_id: String,
        name: String,
        kind: &str,
        parent_name: String,
    ) -> String {
        let (doc, start) = self.leading_docs(item);
        let end = item.end_position().row as i64 + 1;
        let id = self.unique_id(base_id);
        let node = ExNode {
            id: id.clone(),
            name,
            kind: kind.into(),
            line_start: start,
            line_end: end,
            span_hash: span_hash(&self.lines, start, end),
            parent_name,
            signature: self.signature(item),
            summary: first_sentence(&doc, 240),
        };
        self.out.nodes.push(node);
        self.collect_cfg_attributes(item, &id);
        id
    }

    fn add_ref(
        &mut self,
        src: &str,
        target: &str,
        qualifier: &str,
        rel: &'static str,
        exact: bool,
    ) {
        if target.is_empty() {
            return;
        }
        let evidence = self.out.nodes.iter().find(|node| node.id == src);
        let (line_start, line_end) = evidence
            .map(|node| (node.line_start, node.line_end))
            .unwrap_or((0, 0));
        self.out.refs.push(reference_with_evidence(
            src,
            target,
            qualifier,
            rel,
            exact,
            &self.lines,
            EvidenceSpan::new(line_start, line_end),
        ));
    }

    fn add_ref_at_lines(
        &mut self,
        src: &str,
        target: &str,
        qualifier: &str,
        rel: &'static str,
        exact: bool,
        span: EvidenceSpan,
    ) {
        if target.is_empty() {
            return;
        }
        self.out.refs.push(reference_with_evidence(
            src,
            target,
            qualifier,
            rel,
            exact,
            &self.lines,
            span,
        ));
    }

    /// Attach the nearest enclosing branch and build context to a data-flow
    /// occurrence. The function node is only a boundary for ancestry search;
    /// logical graph identity remains unchanged.
    fn add_ref_at_node(
        &mut self,
        src: &str,
        target: &str,
        qualifier: &str,
        rel: &'static str,
        exact: bool,
        site: Node,
    ) {
        if target.is_empty() {
            return;
        }
        let mut current = site;
        let mut boundary = None;
        while let Some(parent) = current.parent() {
            if matches!(parent.kind(), "function_item" | "function_signature_item") {
                boundary = Some(parent);
                break;
            }
            current = parent;
        }
        let span = EvidenceSpan::new(
            site.start_position().row as i64 + 1,
            site.end_position().row as i64 + 1,
        );
        if let Some(boundary) = boundary {
            let (guard, polarity, build_predicate) = self.control_context(site, boundary);
            self.out.refs.push(reference_with_context(
                src,
                target,
                qualifier,
                rel,
                exact,
                &self.lines,
                span,
                &guard,
                &polarity,
                &build_predicate,
            ));
        } else {
            self.add_ref_at_lines(src, target, qualifier, rel, exact, span);
        }
    }

    fn walk_items(&mut self, container: Node, scope: &Scope) {
        let mut cursor = container.walk();
        let children: Vec<Node> = container.named_children(&mut cursor).collect();
        for item in children {
            self.item(item, scope);
        }
    }

    fn item(&mut self, item: Node, scope: &Scope) {
        let kind = item.kind();
        let name_of = |cx: &Self| {
            item.child_by_field_name("name")
                .map(|n| cx.text(n).to_string())
                .unwrap_or_default()
        };
        match kind {
            "function_item" | "function_signature_item" => {
                let name = name_of(self);
                let in_test_path = self
                    .path
                    .replace('\\', "/")
                    .split('/')
                    .any(|part| matches!(part, "test" | "tests"))
                    || scope.prefix.contains("::tests::")
                    || scope.prefix.ends_with("::tests");
                let test_function = in_test_path || self.has_attribute(item, "test");
                let fixture_function = self.has_attribute(item, "fixture")
                    || name.to_ascii_lowercase().contains("fixture")
                    || (in_test_path && matches!(name.as_str(), "setup" | "set_up" | "setUp"));
                let (base_kind, parent) = match &scope.owner {
                    Some((owner, _)) => ("method", owner.clone()),
                    None => ("fn", String::new()),
                };
                let kind = if fixture_function {
                    "fixture"
                } else if test_function {
                    "test"
                } else {
                    base_kind
                };
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name,
                    kind,
                    parent.clone(),
                );
                match &scope.owner {
                    Some((o, Some(owner_id))) => {
                        let o = o.clone();
                        let owner_id = owner_id.clone();
                        self.add_ref(&id, &owner_id, "", "METHOD_OF", true);
                        let _ = o;
                    }
                    Some((o, None)) => {
                        let o = o.clone();
                        self.add_ref(&id, &o, "", "METHOD_OF", false);
                    }
                    None => self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true),
                }
                if let Some(params) = item.child_by_field_name("parameters") {
                    self.collect_types(params, &id);
                }
                if let Some(ret) = item.child_by_field_name("return_type") {
                    self.collect_types(ret, &id);
                }
                if let Some(body) = item.child_by_field_name("body") {
                    let mut local_bindings = Vec::new();
                    if let Some(params) = item.child_by_field_name("parameters") {
                        self.collect_local_bindings(
                            params,
                            body,
                            &id,
                            &parent,
                            &mut local_bindings,
                        );
                    }
                    self.collect_local_bindings(body, body, &id, &parent, &mut local_bindings);
                    let mut calls = Vec::new();
                    self.collect_calls(body, &parent, item, &id, &local_bindings, &mut calls);
                    calls.sort_by(|left, right| {
                        (left.line_start, left.line_end, &left.name, &left.qualifier).cmp(&(
                            right.line_start,
                            right.line_end,
                            &right.name,
                            &right.qualifier,
                        ))
                    });
                    for call in calls {
                        let ExtractedCall {
                            name,
                            qualifier,
                            line_start,
                            line_end,
                            guard_condition,
                            guard_polarity,
                            build_predicate,
                            call_arguments,
                            call_result_target,
                        } = call;
                        let relation = if test_function {
                            if name.to_ascii_lowercase().contains("fixture")
                                || matches!(name.as_str(), "setup" | "set_up" | "setUp")
                            {
                                "FIXTURES"
                            } else {
                                "TESTS"
                            }
                        } else {
                            "CALLS"
                        };
                        let mut reference = reference_with_context(
                            &id,
                            &name,
                            &qualifier,
                            relation,
                            false,
                            &self.lines,
                            EvidenceSpan::new(line_start, line_end),
                            &guard_condition,
                            &guard_polarity,
                            &build_predicate,
                        );
                        reference.call_arguments = call_arguments;
                        reference.call_result_target = call_result_target;
                        self.out.refs.push(reference);
                    }
                    self.collect_member_accesses(body, &id, &parent, false, &local_bindings);
                    self.collect_control_dependencies(body, &id, &parent, &local_bindings);
                    let body_children = body.named_child_count();
                    if body_children > 0 {
                        if let Some(tail) = body.named_child(body_children - 1) {
                            if tail.kind() == "expression_statement" {
                                // Rust's implicit return value is wrapped in an
                                // expression_statement; only a trailing expression
                                // without a semicolon is a return contract.
                                if !self.text(tail).trim_end().ends_with(';') {
                                    if let Some(value) = tail.named_child(0) {
                                        self.collect_value_dependencies(
                                            value,
                                            &id,
                                            &parent,
                                            &local_bindings,
                                            "RETURNS",
                                        );
                                    }
                                }
                            } else if !matches!(
                                tail.kind(),
                                "return_expression" | "let_declaration"
                            ) {
                                self.collect_value_dependencies(
                                    tail,
                                    &id,
                                    &parent,
                                    &local_bindings,
                                    "RETURNS",
                                );
                            }
                        }
                    }
                    self.collect_assertions(body, &id);
                    self.collect_config_reads(body, &id);
                }
            }
            "struct_item" | "enum_item" | "union_item" | "type_item" | "const_item"
            | "static_item" | "macro_definition" => {
                let name = name_of(self);
                if name.is_empty() {
                    return;
                }
                let k = match kind {
                    "struct_item" => "struct",
                    "enum_item" => "enum",
                    "union_item" => "union",
                    "type_item" => "type",
                    "const_item" => "const",
                    "static_item" => "static",
                    _ => "macro",
                };
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name,
                    k,
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if matches!(k, "const" | "static") {
                    if let Some(value) = item.child_by_field_name("value") {
                        self.collect_config_reads(value, &id);
                    }
                }
                if matches!(k, "struct" | "union") {
                    if let Some(body) = item.child_by_field_name("body") {
                        let inner = Scope {
                            prefix: id.clone(),
                            parent_id: id.clone(),
                            owner: Some((
                                self.out
                                    .nodes
                                    .last()
                                    .map(|node| node.name.clone())
                                    .unwrap_or_default(),
                                Some(id.clone()),
                            )),
                        };
                        self.walk_items(body, &inner);
                    }
                } else if k == "enum" {
                    if let Some(body) = item.child_by_field_name("body") {
                        self.collect_types(body, &id);
                    }
                }
            }
            "field_declaration" | "ordered_field_declaration" => {
                let name_node = item.child_by_field_name("name");
                let name = name_node
                    .map(|node| self.text(node).to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    return;
                }
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name,
                    "field",
                    scope
                        .owner
                        .as_ref()
                        .map(|owner| owner.0.clone())
                        .unwrap_or_default(),
                );
                if let Some(name_node) = name_node {
                    self.add_ref_at_lines(
                        &scope.parent_id,
                        &id,
                        "",
                        "CONTAINS",
                        true,
                        EvidenceSpan::new(
                            name_node.start_position().row as i64 + 1,
                            name_node.end_position().row as i64 + 1,
                        ),
                    );
                }
                if let Some(ty) = item.child_by_field_name("type") {
                    self.collect_types(ty, &id);
                }
            }
            "trait_item" => {
                let name = name_of(self);
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name.clone(),
                    "trait",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if let Some(body) = item.child_by_field_name("body") {
                    let inner = Scope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        owner: Some((name, Some(id.clone()))),
                    };
                    self.walk_items(body, &inner);
                }
            }
            "impl_item" => {
                let ty = item
                    .child_by_field_name("type")
                    .map(|n| base_type_name(self.text(n)))
                    .unwrap_or_default();
                let tr = item
                    .child_by_field_name("trait")
                    .map(|n| base_type_name(self.text(n)));
                let (label, prefix) = match &tr {
                    Some(t) => (format!("impl {t} for {ty}"), format!("<{ty} as {t}>")),
                    None => (format!("impl {ty}"), ty.clone()),
                };
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, label),
                    ty.clone(),
                    "impl",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                self.add_ref(&id, &ty, "", "IMPL_OF", false);
                if let Some(t) = &tr {
                    self.add_ref(&id, t, "", "IMPLEMENTS", false);
                }
                if let Some(body) = item.child_by_field_name("body") {
                    let inner = Scope {
                        prefix: format!("{}::{}", scope.prefix, prefix),
                        parent_id: id.clone(),
                        owner: Some((ty, None)),
                    };
                    self.walk_items(body, &inner);
                }
            }
            "use_declaration" => {
                let mut cursor = item.walk();
                let is_pub = item
                    .children(&mut cursor)
                    .any(|ch| ch.kind() == "visibility_modifier");
                let rel = if is_pub { "REEXPORTS" } else { "IMPORTS" };
                if let Some(arg) = item.child_by_field_name("argument") {
                    let mut paths = Vec::new();
                    self.collect_use_paths(arg, "", &mut paths);
                    for path in paths {
                        if !path.is_empty() {
                            self.add_ref(&scope.parent_id.clone(), &path, "", rel, false);
                        }
                    }
                }
            }
            "mod_item" => {
                let name = name_of(self);
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name.clone(),
                    "mod",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if let Some(body) = item.child_by_field_name("body") {
                    let inner = Scope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        owner: None,
                    };
                    self.walk_items(body, &inner);
                } else if !name.is_empty() {
                    self.add_ref(&scope.parent_id.clone(), &name, "", "INCLUDES_MOD", false);
                }
            }
            _ => {}
        }
    }

    fn collect_use_paths(&self, node: Node, prefix: &str, out: &mut Vec<String>) {
        fn join_use(prefix: &str, seg: &str) -> String {
            let cleaned = seg
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("::");
            if cleaned.is_empty() || cleaned == "self" {
                prefix.to_string()
            } else if prefix.is_empty() {
                cleaned
            } else {
                format!("{prefix}::{cleaned}")
            }
        }
        match node.kind() {
            "use_as_clause" => {
                if let Some(p) = node.child_by_field_name("path") {
                    self.collect_use_paths(p, prefix, out);
                }
            }
            "use_wildcard" => {
                let mut found = false;
                let mut cursor = node.walk();
                for ch in node.named_children(&mut cursor) {
                    let joined = join_use(prefix, self.text(ch).trim());
                    if !joined.is_empty() {
                        out.push(format!("{joined}::*"));
                    } else {
                        out.push("*".to_string());
                    }
                    found = true;
                }
                if !found && !prefix.is_empty() {
                    out.push(format!("{prefix}::*"));
                }
            }
            "scoped_use_list" => {
                let next_prefix = if let Some(p) = node.child_by_field_name("path") {
                    join_use(prefix, self.text(p).trim())
                } else {
                    prefix.to_string()
                };
                if let Some(list) = node.child_by_field_name("list") {
                    self.collect_use_paths(list, &next_prefix, out);
                }
            }
            "use_list" => {
                let mut cursor = node.walk();
                let children: Vec<Node> = node.named_children(&mut cursor).collect();
                for ch in children {
                    self.collect_use_paths(ch, prefix, out);
                }
            }
            "scoped_identifier" | "identifier" | "crate" | "super" | "self" | "metavariable" => {
                let joined = join_use(prefix, self.text(node).trim());
                if !joined.is_empty() {
                    out.push(joined);
                }
            }
            _ => {
                let raw = self.text(node).trim();
                if !raw.is_empty() && !raw.contains('{') {
                    let joined = join_use(prefix, raw);
                    if !joined.is_empty() {
                        out.push(joined);
                    }
                }
            }
        }
    }

    fn has_attribute(&self, item: Node, needle: &str) -> bool {
        let mut sibling = item.prev_sibling();
        while let Some(node) = sibling {
            if node.kind() == "attribute_item" {
                if self.text(node).contains(needle) {
                    return true;
                }
                sibling = node.prev_sibling();
            } else if matches!(node.kind(), "line_comment" | "block_comment") {
                sibling = node.prev_sibling();
            } else {
                break;
            }
        }
        false
    }

    fn simple_identifier_node<'b>(&self, node: Node<'b>) -> Option<Node<'b>> {
        match node.kind() {
            "identifier" => Some(node),
            "mut_pattern" => node
                .named_child(0)
                .and_then(|child| self.simple_identifier_node(child)),
            _ => None,
        }
    }

    fn is_binding_pattern_node(&self, node: Node) -> bool {
        let mut current = node;
        while let Some(parent) = current.parent() {
            if matches!(parent.kind(), "let_declaration" | "parameter") {
                return parent
                    .child_by_field_name("pattern")
                    .map(|pattern| pattern.id() == current.id())
                    .unwrap_or(false);
            }
            if parent.kind() == "mut_pattern" {
                current = parent;
            } else {
                return false;
            }
        }
        false
    }

    fn binding_for_node<'b>(
        &self,
        node: Node,
        bindings: &'b [LocalBinding],
    ) -> Option<&'b LocalBinding> {
        let name = self.text(self.simple_identifier_node(node)?);
        bindings
            .iter()
            .filter(|binding| {
                binding.name == name
                    && node.start_byte() >= binding.visible_from
                    && node.start_byte() <= binding.visible_until
            })
            .max_by_key(|binding| binding.visible_from)
    }

    fn collect_value_dependencies(
        &mut self,
        node: Node,
        target_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
        relationship: &'static str,
    ) {
        if node.kind() == "field_expression" {
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !is_call_callee {
                if let Some(field) = node.child_by_field_name("field") {
                    let base = node.child_by_field_name("value");
                    let self_base = base
                        .map(|value| self.text(value).trim() == "self")
                        .unwrap_or(false);
                    let relation = if relationship == "RETURNS" {
                        "RETURNS_FROM"
                    } else {
                        "READS_FROM"
                    };
                    self.add_ref_at_node(
                        target_id,
                        self.text(field),
                        if self_base { owner } else { "" },
                        relation,
                        false,
                        field,
                    );
                    if let Some(base) = base.filter(|_| !self_base) {
                        self.collect_value_dependencies(
                            base,
                            target_id,
                            owner,
                            bindings,
                            relationship,
                        );
                    }
                }
            }
            return;
        }
        if matches!(node.kind(), "call_expression" | "macro_invocation") {
            // Call results need a resolved callee/return contract. Do not
            // claim that an argument is the value returned by the call.
            return;
        }
        if node.kind() == "identifier" {
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !is_call_callee {
                if let Some(source) = self
                    .binding_for_node(node, bindings)
                    .filter(|binding| binding.id != target_id)
                {
                    let from = source.id.clone();
                    self.add_ref_at_node(&from, target_id, "", relationship, true, node);
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_value_dependencies(child, target_id, owner, bindings, relationship);
        }
    }

    /// Record local values flowing into a proven owner field. Arbitrary
    /// receiver fields are intentionally left unresolved by the index resolver.
    fn collect_value_sources_to_member(
        &mut self,
        node: Node,
        field: &str,
        owner: &str,
        bindings: &[LocalBinding],
    ) {
        if matches!(
            node.kind(),
            "call_expression" | "field_expression" | "macro_invocation"
        ) {
            return;
        }
        if node.kind() == "identifier" {
            if let Some(source) = self.binding_for_node(node, bindings) {
                let from = source.id.clone();
                self.add_ref_at_node(&from, field, owner, "FLOWS_TO", false, node);
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_value_sources_to_member(child, field, owner, bindings);
        }
    }

    fn collect_guard_references(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
    ) {
        if node.kind() == "field_expression" {
            if let Some(field) = node.child_by_field_name("field") {
                let base = node.child_by_field_name("value");
                let self_base = base
                    .map(|value| self.text(value).trim() == "self")
                    .unwrap_or(false);
                if self_base {
                    self.add_ref_at_lines(
                        source_id,
                        self.text(field),
                        owner,
                        "GUARDED_BY",
                        false,
                        EvidenceSpan::new(
                            field.start_position().row as i64 + 1,
                            field.end_position().row as i64 + 1,
                        ),
                    );
                } else if let Some(base) = base {
                    self.collect_guard_references(base, source_id, owner, bindings);
                }
            }
            return;
        }
        if node.kind() == "identifier" {
            if let Some(binding) = self.binding_for_node(node, bindings) {
                let target = binding.id.clone();
                self.add_ref_at_lines(
                    source_id,
                    &target,
                    "",
                    "GUARDED_BY",
                    true,
                    EvidenceSpan::new(
                        node.start_position().row as i64 + 1,
                        node.end_position().row as i64 + 1,
                    ),
                );
            } else {
                let token = self.text(node);
                let letters = token.chars().filter(|c| c.is_ascii_alphabetic()).count();
                if letters > 0
                    && token
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    self.add_ref_at_lines(
                        source_id,
                        token,
                        "",
                        "FEATURE_GATED_BY",
                        false,
                        EvidenceSpan::new(
                            node.start_position().row as i64 + 1,
                            node.end_position().row as i64 + 1,
                        ),
                    );
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_guard_references(child, source_id, owner, bindings);
        }
    }

    fn collect_control_dependencies(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
    ) {
        if matches!(
            node.kind(),
            "if_expression" | "while_expression" | "for_expression" | "match_expression"
        ) {
            if let Some(condition) = node
                .child_by_field_name("condition")
                .or_else(|| node.child_by_field_name("value"))
                .or_else(|| node.named_child(0))
            {
                self.collect_guard_references(condition, source_id, owner, bindings);
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_control_dependencies(child, source_id, owner, bindings);
        }
    }

    fn collect_cfg_attributes(&mut self, item: Node, source_id: &str) {
        let mut sibling = item.prev_sibling();
        while let Some(node) = sibling {
            if node.kind() == "attribute_item" {
                let attribute = self.text(node);
                if attribute.contains("cfg") && attribute.contains("feature") {
                    if let Some(feature) = attribute
                        .split('"')
                        .nth(1)
                        .filter(|value| !value.is_empty())
                    {
                        self.add_ref_at_lines(
                            source_id,
                            feature,
                            "",
                            "FEATURE_GATED_BY",
                            false,
                            EvidenceSpan::new(
                                node.start_position().row as i64 + 1,
                                node.end_position().row as i64 + 1,
                            ),
                        );
                    }
                }
                sibling = node.prev_sibling();
            } else if matches!(node.kind(), "line_comment" | "block_comment") {
                sibling = node.prev_sibling();
            } else {
                break;
            }
        }
    }

    fn register_local_binding(
        &mut self,
        declaration: Node,
        pattern: Node,
        function_body: Node,
        source_context: (&str, &str),
        parameter: bool,
        bindings: &mut Vec<LocalBinding>,
    ) {
        let (source_id, owner) = source_context;
        let Some(name_node) = self.simple_identifier_node(pattern) else {
            return;
        };
        let name = self.text(name_node).to_string();
        if name.is_empty() {
            return;
        }

        let (visible_from, visible_until) = if parameter {
            (function_body.start_byte(), function_body.end_byte())
        } else {
            let mut scope = declaration.parent();
            let mut end = function_body.end_byte();
            while let Some(parent) = scope {
                if parent.kind() == "block" {
                    end = parent.end_byte();
                    break;
                }
                scope = parent.parent();
            }
            (declaration.end_byte(), end)
        };
        let parameter_index = if parameter {
            Some(
                bindings
                    .iter()
                    .filter(|binding| binding.id.contains("::parameter::"))
                    .count(),
            )
        } else {
            None
        };
        let kind = if parameter { "parameter" } else { "var" };
        let local_id = self.push(
            declaration,
            format!(
                "{source_id}::{}::{name}",
                if parameter { "parameter" } else { "local" }
            ),
            name.clone(),
            kind,
            source_id.to_string(),
        );
        if let Some(index) = parameter_index {
            if let Some(node) = self.out.nodes.last_mut() {
                node.signature = format!("param#{index} {}", node.signature);
            }
        }
        self.add_ref_at_lines(
            source_id,
            &local_id,
            "",
            "CONTAINS",
            true,
            EvidenceSpan::new(
                declaration.start_position().row as i64 + 1,
                declaration.end_position().row as i64 + 1,
            ),
        );
        bindings.push(LocalBinding {
            name,
            id: local_id.clone(),
            visible_from,
            visible_until,
        });

        if !parameter {
            if let Some(value) = declaration.child_by_field_name("value") {
                self.add_ref_at_lines(
                    source_id,
                    &local_id,
                    "",
                    "WRITES",
                    true,
                    EvidenceSpan::new(
                        declaration.start_position().row as i64 + 1,
                        declaration.end_position().row as i64 + 1,
                    ),
                );
                self.collect_value_dependencies(value, &local_id, owner, bindings, "FLOWS_TO");
            }
        }
    }

    fn collect_local_bindings(
        &mut self,
        node: Node,
        function_body: Node,
        source_id: &str,
        owner: &str,
        bindings: &mut Vec<LocalBinding>,
    ) {
        // Nested functions and closures own their own local namespace. We do
        // not merge their variables or infer capture/alias relationships here.
        if matches!(
            node.kind(),
            "closure_expression" | "function_item" | "function_signature_item"
        ) {
            return;
        }
        if node.kind() == "parameter" {
            if let Some(pattern) = node.child_by_field_name("pattern") {
                self.register_local_binding(
                    node,
                    pattern,
                    function_body,
                    (source_id, owner),
                    true,
                    bindings,
                );
            }
        } else if node.kind() == "let_declaration" {
            if let Some(pattern) = node.child_by_field_name("pattern") {
                self.register_local_binding(
                    node,
                    pattern,
                    function_body,
                    (source_id, owner),
                    false,
                    bindings,
                );
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_local_bindings(child, function_body, source_id, owner, bindings);
        }
    }

    fn collect_member_accesses(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        write: bool,
        bindings: &[LocalBinding],
    ) {
        if matches!(
            node.kind(),
            "closure_expression" | "function_item" | "function_signature_item"
        ) {
            return;
        }
        if node.kind() == "assignment_expression" {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                self.collect_member_accesses(left, source_id, owner, true, bindings);
                self.collect_member_accesses(right, source_id, owner, false, bindings);
                if let Some(target) = self.binding_for_node(left, bindings) {
                    let to = target.id.clone();
                    self.collect_value_dependencies(right, &to, owner, bindings, "FLOWS_TO");
                } else if left.kind() == "field_expression" {
                    if let Some(field) = left.child_by_field_name("field") {
                        let base = left.child_by_field_name("value");
                        if base
                            .map(|value| self.text(value).trim() == "self")
                            .unwrap_or(false)
                        {
                            self.collect_value_sources_to_member(
                                right,
                                self.text(field),
                                owner,
                                bindings,
                            );
                        }
                    }
                }
            }
            return;
        }
        if node.kind() == "compound_assignment_expr" {
            if let Some(left) = node.child_by_field_name("left") {
                self.collect_member_accesses(left, source_id, owner, true, bindings);
                self.collect_member_accesses(left, source_id, owner, false, bindings);
            }
            if let Some(right) = node.child_by_field_name("right") {
                self.collect_member_accesses(right, source_id, owner, false, bindings);
                if let Some(target) = node
                    .child_by_field_name("left")
                    .and_then(|left| self.binding_for_node(left, bindings))
                {
                    let to = target.id.clone();
                    self.collect_value_dependencies(right, &to, owner, bindings, "FLOWS_TO");
                } else if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "field_expression" {
                        if let Some(field) = left.child_by_field_name("field") {
                            let base = left.child_by_field_name("value");
                            if base
                                .map(|value| self.text(value).trim() == "self")
                                .unwrap_or(false)
                            {
                                self.collect_value_sources_to_member(
                                    right,
                                    self.text(field),
                                    owner,
                                    bindings,
                                );
                            }
                        }
                    }
                }
            }
            return;
        }
        if node.kind() == "return_expression" {
            if let Some(value) = node.named_child(0) {
                self.collect_value_dependencies(value, source_id, owner, bindings, "RETURNS");
            }
        }
        if node.kind() == "identifier" {
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !is_call_callee && !self.is_binding_pattern_node(node) {
                if let Some(binding) = self.binding_for_node(node, bindings) {
                    let target = binding.id.clone();
                    self.add_ref_at_node(
                        source_id,
                        &target,
                        "",
                        if write { "WRITES" } else { "READS" },
                        true,
                        node,
                    );
                    return;
                }
            }
        }
        if node.kind() == "field_expression" {
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !is_call_callee {
                if let Some(field) = node.child_by_field_name("field") {
                    let base = node.child_by_field_name("value");
                    let self_base = base
                        .map(|value| self.text(value).trim() == "self")
                        .unwrap_or(false);
                    self.add_ref_at_node(
                        source_id,
                        self.text(field),
                        if self_base { owner } else { "" },
                        if write { "WRITES" } else { "READS" },
                        false,
                        field,
                    );
                    if let Some(base) = base.filter(|_| !self_base) {
                        self.collect_member_accesses(base, source_id, owner, false, bindings);
                    }
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_member_accesses(child, source_id, owner, write, bindings);
        }
    }

    fn collect_assertions(&mut self, node: Node, source_id: &str) {
        if node.kind() == "macro_invocation" {
            let invocation = self.text(node);
            let name = invocation.split('!').next().unwrap_or("").trim();
            if name.ends_with("assert")
                || name.ends_with("assert_eq")
                || name.ends_with("assert_ne")
            {
                let mut stack = vec![node];
                while let Some(current) = stack.pop() {
                    if matches!(
                        current.kind(),
                        "identifier" | "field_identifier" | "type_identifier"
                    ) {
                        let target = self.text(current);
                        if !matches!(target, "assert" | "assert_eq" | "assert_ne") {
                            self.add_ref_at_lines(
                                source_id,
                                target,
                                "",
                                "ASSERTS",
                                false,
                                EvidenceSpan::new(
                                    current.start_position().row as i64 + 1,
                                    current.end_position().row as i64 + 1,
                                ),
                            );
                        }
                    }
                    let mut cursor = current.walk();
                    for child in current.named_children(&mut cursor) {
                        stack.push(child);
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_assertions(child, source_id);
        }
    }

    fn collect_config_reads(&mut self, node: Node, source_id: &str) {
        if node.kind() == "call_expression" {
            if let Some(function) = node.child_by_field_name("function") {
                if let Some((name, qualifier, _)) = self.callee(function, "") {
                    if matches!(name.as_str(), "var" | "var_os") && qualifier == "env" {
                        if let Some(arguments) = node.child_by_field_name("arguments") {
                            let mut stack = vec![arguments];
                            while let Some(current) = stack.pop() {
                                if current.kind() == "string_literal" {
                                    let key =
                                        self.text(current).trim_matches('"').trim_matches('\'');
                                    if !key.is_empty() {
                                        self.add_ref_at_lines(
                                            source_id,
                                            key,
                                            "",
                                            "CONFIGURED_BY",
                                            false,
                                            EvidenceSpan::new(
                                                current.start_position().row as i64 + 1,
                                                current.end_position().row as i64 + 1,
                                            ),
                                        );
                                    }
                                }
                                let mut cursor = current.walk();
                                for child in current.named_children(&mut cursor) {
                                    stack.push(child);
                                }
                            }
                        }
                    }
                }
            }
        }
        if node.kind() == "identifier" {
            let token = self.text(node);
            let has_letter = token.chars().any(|c| c.is_ascii_alphabetic());
            let upper_like = has_letter
                && token
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if upper_like {
                self.add_ref_at_lines(
                    source_id,
                    token,
                    "",
                    "USES_CONSTANT",
                    false,
                    EvidenceSpan::new(
                        node.start_position().row as i64 + 1,
                        node.end_position().row as i64 + 1,
                    ),
                );
            }
        }
        if node.kind() == "macro_invocation" {
            let invocation = self.text(node);
            let name = invocation.split('!').next().unwrap_or("").trim();
            let environment_read = name.ends_with("env") || name.ends_with("option_env");
            let feature_check = name.ends_with("cfg") && invocation.contains("feature");
            if environment_read || feature_check {
                let relationship = if feature_check {
                    "FEATURE_GATED_BY"
                } else {
                    "CONFIGURED_BY"
                };
                let mut stack = vec![node];
                while let Some(current) = stack.pop() {
                    if current.kind() == "string_literal" {
                        let key = self.text(current).trim_matches('"').trim_matches('\'');
                        if !key.is_empty() {
                            self.add_ref_at_lines(
                                source_id,
                                key,
                                "",
                                relationship,
                                false,
                                EvidenceSpan::new(
                                    current.start_position().row as i64 + 1,
                                    current.end_position().row as i64 + 1,
                                ),
                            );
                        }
                    }
                    let mut cursor = current.walk();
                    for child in current.named_children(&mut cursor) {
                        stack.push(child);
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_config_reads(child, source_id);
        }
    }

    fn control_context(&self, site: Node, boundary: Node) -> (String, String, String) {
        let mut guards = Vec::new();
        let mut polarities = Vec::new();
        let mut current = site;
        while let Some(parent) = current.parent() {
            if parent.kind() == "if_expression" {
                let condition = parent
                    .child_by_field_name("condition")
                    .or_else(|| parent.named_child(0));
                let consequence = parent.child_by_field_name("consequence");
                let alternative = parent.child_by_field_name("alternative");
                let (branch, polarity) = if consequence
                    .map(|branch| {
                        current.start_byte() >= branch.start_byte()
                            && current.end_byte() <= branch.end_byte()
                    })
                    .unwrap_or(false)
                {
                    (condition, "true")
                } else if alternative
                    .map(|branch| {
                        current.start_byte() >= branch.start_byte()
                            && current.end_byte() <= branch.end_byte()
                    })
                    .unwrap_or(false)
                {
                    (condition, "false")
                } else {
                    (None, "")
                };
                if let Some(condition) = branch {
                    let text = compact(self.text(condition).trim(), 160);
                    if !text.is_empty() {
                        guards.push(text);
                        polarities.push(polarity.to_string());
                    }
                }
            } else if parent.kind() == "match_arm" {
                let pattern = parent
                    .child_by_field_name("pattern")
                    .or_else(|| parent.named_child(0));
                let body = parent.named_child(parent.named_child_count().saturating_sub(1));
                if body
                    .map(|body| {
                        current.start_byte() >= body.start_byte()
                            && current.end_byte() <= body.end_byte()
                    })
                    .unwrap_or(false)
                {
                    if let Some(pattern) = pattern {
                        let text = compact(self.text(pattern).trim(), 120);
                        if !text.is_empty() {
                            guards.push(format!("match {text}"));
                            polarities.push("true".to_string());
                        }
                    }
                }
            }
            if parent.id() == boundary.id() {
                break;
            }
            current = parent;
        }
        guards.reverse();
        polarities.reverse();
        let mut cfg = Vec::new();
        let mut sibling = boundary.prev_sibling();
        while let Some(node) = sibling {
            if node.kind() == "attribute_item" {
                let text = self.text(node).trim();
                if text.starts_with("#[cfg") {
                    cfg.push(text.to_string());
                }
                sibling = node.prev_sibling();
            } else if matches!(node.kind(), "line_comment" | "block_comment") {
                sibling = node.prev_sibling();
            } else {
                break;
            }
        }
        cfg.reverse();
        (
            guards.join(" && "),
            polarities.join(" && "),
            cfg.join(" && "),
        )
    }

    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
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
        if node.kind() == "field_expression" {
            let base = node.child_by_field_name("value");
            let field = node.child_by_field_name("field");
            if base
                .map(|value| self.text(value).trim() == "self")
                .unwrap_or(false)
            {
                if let Some(field) = field.filter(|_| !owner.is_empty()) {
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
            return;
        }
        if matches!(node.kind(), "call_expression" | "macro_invocation") {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_call_argument_sources(child, bindings, owner, out);
        }
    }

    fn call_result_target(
        &self,
        site: Node,
        boundary: Node,
        source_id: &str,
        bindings: &[LocalBinding],
        owner: &str,
    ) -> String {
        let mut current = site;
        while let Some(parent) = current.parent() {
            if parent.kind() == "let_declaration"
                && parent
                    .child_by_field_name("value")
                    .map(|value| {
                        site.start_byte() >= value.start_byte()
                            && site.end_byte() <= value.end_byte()
                    })
                    .unwrap_or(false)
            {
                if let Some(pattern) = parent.child_by_field_name("pattern") {
                    if let Some(name) = self
                        .simple_identifier_node(pattern)
                        .map(|node| self.text(node))
                    {
                        if let Some(binding) = bindings
                            .iter()
                            .filter(|binding| {
                                binding.name == name && binding.visible_from >= site.end_byte()
                            })
                            .min_by_key(|binding| binding.visible_from)
                        {
                            return binding.id.clone();
                        }
                    }
                }
            }
            if parent.kind() == "assignment_expression"
                && parent
                    .child_by_field_name("right")
                    .map(|right| {
                        site.start_byte() >= right.start_byte()
                            && site.end_byte() <= right.end_byte()
                    })
                    .unwrap_or(false)
            {
                if let Some(left) = parent.child_by_field_name("left") {
                    if let Some(binding) = self.binding_for_node(left, bindings) {
                        return binding.id.clone();
                    }
                    if left.kind() == "field_expression" {
                        let base = left.child_by_field_name("value");
                        let field = left.child_by_field_name("field");
                        if base
                            .map(|value| self.text(value).trim() == "self")
                            .unwrap_or(false)
                        {
                            if let Some(field) = field.filter(|_| !owner.is_empty()) {
                                return format!("@field:{owner}::{}", self.text(field));
                            }
                        }
                    }
                }
            }
            if parent.kind() == "return_expression"
                && parent
                    .named_child(0)
                    .map(|value| {
                        site.start_byte() >= value.start_byte()
                            && site.end_byte() <= value.end_byte()
                    })
                    .unwrap_or(false)
            {
                return format!("@return:{source_id}");
            }
            if parent.id() == boundary.id() {
                break;
            }
            current = parent;
        }
        String::new()
    }

    fn collect_calls(
        &self,
        n: Node,
        self_ty: &str,
        boundary: Node,
        source_id: &str,
        bindings: &[LocalBinding],
        out: &mut Vec<ExtractedCall>,
    ) {
        if n.kind() == "call_expression" {
            if let Some(f) = n.child_by_field_name("function") {
                if let Some((name, mut qualifier, evidence)) = self.callee(f, self_ty) {
                    if f.kind() == "identifier" && self.binding_for_node(f, bindings).is_some() {
                        qualifier = "unresolved_dispatch".to_string();
                    } else if f.kind() == "field_expression" {
                        let base = f.child_by_field_name("value");
                        if base
                            .map(|value| self.text(value).trim() == "self")
                            .unwrap_or(false)
                        {
                            qualifier = self_ty.to_string();
                        } else {
                            qualifier = "unresolved_dispatch".to_string();
                        }
                    }
                    let (guard, polarity, build_predicate) = self.control_context(n, boundary);
                    let mut call_arguments = Vec::<Vec<CallArgumentEvidence>>::new();
                    if let Some(arguments) = n.child_by_field_name("arguments") {
                        let mut cursor = arguments.walk();
                        for argument in arguments.named_children(&mut cursor) {
                            let mut sources = Vec::new();
                            self.collect_call_argument_sources(
                                argument,
                                bindings,
                                self_ty,
                                &mut sources,
                            );
                            call_arguments.push(sources);
                        }
                    }
                    let call_arguments = serde_json::to_string(&call_arguments).unwrap_or_default();
                    let call_result_target =
                        self.call_result_target(n, boundary, source_id, bindings, self_ty);
                    out.push(ExtractedCall {
                        name,
                        qualifier,
                        line_start: evidence.start_position().row as i64 + 1,
                        line_end: evidence.end_position().row as i64 + 1,
                        guard_condition: guard,
                        guard_polarity: polarity,
                        build_predicate,
                        call_arguments,
                        call_result_target,
                    });
                }
            }
        }
        // Don't descend into nested item definitions.
        if n.kind() == "function_item" || n.kind() == "impl_item" || n.kind() == "mod_item" {
            return;
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            self.collect_calls(c, self_ty, boundary, source_id, bindings, out);
        }
    }

    fn callee<'tree>(
        &self,
        f: Node<'tree>,
        self_ty: &str,
    ) -> Option<(String, String, Node<'tree>)> {
        match f.kind() {
            "identifier" => Some((self.text(f).to_string(), String::new(), f)),
            "field_expression" => f
                .child_by_field_name("field")
                .map(|x| (self.text(x).to_string(), String::new(), x)),
            "scoped_identifier" => {
                let name = self.text(f.child_by_field_name("name")?).to_string();
                let q = f
                    .child_by_field_name("path")
                    .map(|p| {
                        let t = self.text(p);
                        let last = t.rsplit("::").next().unwrap_or(t);
                        base_type_name(last)
                    })
                    .unwrap_or_default();
                let q = if q == "Self" { self_ty.to_string() } else { q };
                let evidence = f.child_by_field_name("name")?;
                Some((name, q, evidence))
            }
            "generic_function" => self.callee(f.child_by_field_name("function")?, self_ty),
            _ => None,
        }
    }

    fn collect_types(&mut self, n: Node, src_id: &str) {
        let mut stack = vec![n];
        let mut references = Vec::new();
        while let Some(x) = stack.pop() {
            if x.kind() == "type_identifier" {
                references.push((
                    self.text(x).to_string(),
                    x.start_position().row as i64 + 1,
                    x.end_position().row as i64 + 1,
                ));
            }
            let mut cursor = x.walk();
            for c in x.named_children(&mut cursor) {
                stack.push(c);
            }
        }
        references.sort_by_key(|(name, start, end)| (*start, *end, name.clone()));
        for (name, start, end) in references {
            self.add_ref_at_lines(
                src_id,
                &name,
                "",
                "USES",
                false,
                EvidenceSpan::new(start, end),
            );
        }
    }
}

/// "crate::foo::Bar<T>" -> "Bar", "&'a mut Foo<T>" -> "Foo", "&'a M" -> "M".
fn base_type_name(t: &str) -> String {
    let mut s = t.trim();
    loop {
        if let Some(rest) = s.strip_prefix(['&', '*']) {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix('\'') {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            s = rest[end..].trim_start();
            continue;
        }
        if let Some(rest) = s
            .strip_prefix("mut")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s
            .strip_prefix("dyn")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    let s = s.split('<').next().unwrap_or(s);
    let s = s.rsplit("::").next().unwrap_or(s);
    s.trim().to_string()
}

pub fn extract_rust(path: &str, src: &str) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    // Inner doc comments (`//!`) at the top describe the file/module.
    let inner: Vec<&str> = lines
        .iter()
        .map(|l| l.trim())
        .skip_while(|l| l.is_empty() || (l.starts_with("//") && !l.starts_with("//!")))
        .take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!").trim())
        .collect();
    let file_summary = first_sentence(&inner.join(" "), 240);
    let mut out = Extraction::default();
    out.nodes.push(file_node(
        path,
        &lines,
        file_summary,
        format!("{} lines", lines.len()),
    ));

    let Some(tree) =
        sysgraf_core::parse_with_language("rust", tree_sitter_rust::LANGUAGE.into(), src)
    else {
        return out;
    };
    let mut cx = RustCx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        out,
    };
    let scope = Scope {
        prefix: path.to_string(),
        parent_id: path.to_string(),
        owner: None,
    };
    cx.walk_items(tree.root_node(), &scope);
    let _ = cx.path;
    cx.out
}

pub struct RustCipher;

impl sysgraf_core::LanguageCipher for RustCipher {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["rs"]
    }

    fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
        sysgraf_core::syntax_error_line_with_language(
            "rust",
            tree_sitter_rust::LANGUAGE.into(),
            src,
        )
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        extract_rust(path, src)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs_of<'a>(ex: &'a Extraction, rel: &str) -> Vec<&'a str> {
        ex.refs
            .iter()
            .filter(|r| r.rel == rel)
            .map(|r| r.target.as_str())
            .collect()
    }

    #[test]
    fn extracts_rust_use_reexports_and_nested_lists() {
        let src = r#"
use super::super::fixes::{a, b};
pub use foo::{self, bar};
use baz::qux as q;
use wild::*;
"#;
        let ex = extract_rust("src/rules/strings.rs", src);
        let imports = refs_of(&ex, "IMPORTS");
        let reexports = refs_of(&ex, "REEXPORTS");

        assert!(
            imports.contains(&"super::super::fixes::a"),
            "imports={imports:?}"
        );
        assert!(
            imports.contains(&"super::super::fixes::b"),
            "imports={imports:?}"
        );
        assert!(imports.contains(&"baz::qux"), "imports={imports:?}");
        assert!(imports.contains(&"wild::*"), "imports={imports:?}");
        assert!(reexports.contains(&"foo"), "reexports={reexports:?}");
        assert!(reexports.contains(&"foo::bar"), "reexports={reexports:?}");
    }

    #[test]
    fn extracts_external_mod_only_as_includes_mod() {
        let src = r#"
mod util;
mod tests {
    fn it_works() {}
}
"#;
        let ex = extract_rust("src/lib.rs", src);
        let mods = refs_of(&ex, "INCLUDES_MOD");
        assert_eq!(mods, vec!["util"]);
    }

    #[test]
    fn impl_for_lifetime_ref_uses_inner_type_as_parent_name() {
        let src = r#"
impl<'a, M: Matcher> Matcher for &'a M {
    fn is_match(&self) -> bool { true }
}
"#;
        let ex = extract_rust("src/matcher.rs", src);
        let is_match = ex
            .nodes
            .iter()
            .find(|n| n.name == "is_match")
            .expect("is_match method extracted");
        assert_eq!(is_match.parent_name, "M");
        assert_eq!(base_type_name("&'a M"), "M");
        assert_eq!(base_type_name("&'a mut Foo<T>"), "Foo");
    }
}
