// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! TypeScript, TSX, and JavaScript structural extraction via tree-sitter.
//!
//! Key extraction invariants:
//! - Multi-declarator `lexical_declaration` / `variable_declaration` items
//!   emit one node per `variable_declarator` using the declarator's own line
//!   span (for both function-valued declarators and `UPPER_CASE` constants),
//!   trimming arrow/function-expression signatures before their block body.
//! - Formal 0-based `param#N` `parameter` nodes are extracted across all four
//!   callable forms (declarations, methods/signatures, function-valued
//!   declarators, and assigned function expressions), supporting both TS
//!   (`required_parameter`/`optional_parameter`, skipping `this`) and JS
//!   (`assignment_pattern`, `rest_pattern`, single-arg arrow `parameter`).
//! - Block-scoped local `var` bindings and positional `CallArgumentEvidence`
//!   JSON (stopping at `spread_element`) enable `ARGUMENT_TO_PARAMETER`
//!   resolution in `index::resolve_refs`.
//! - Plain assignment LHS targets emit `WRITES` only (no false `READS`);
//!   `augmented_assignment_expression` and `update_expression` emit both
//!   `WRITES` and `READS` on `this.<prop>`. Call callees (`this.method()`)
//!   never emit false `READS` on `method`.

use std::collections::HashMap;
use sysgraf_core::compact;
use sysgraf_core::{
    file_node, first_sentence, reference_with_evidence, span_hash, CallArgumentEvidence,
    EvidenceSpan, ExNode, Extraction,
};
use tree_sitter::Node;

struct LocalBinding {
    name: String,
    id: String,
    visible_from: usize,
    visible_until: usize,
}

struct TsCx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    out: Extraction,
}

#[derive(Clone)]
struct TsScope {
    prefix: String,
    parent_id: String,
    class: Option<(String, String)>,
}

impl<'a> TsCx<'a> {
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

    fn leading_jsdoc(&self, item: Node) -> (String, i64) {
        let target = if item
            .parent()
            .is_some_and(|p| p.kind() == "export_statement")
        {
            item.parent().unwrap()
        } else {
            item
        };
        let mut docs = Vec::new();
        let mut start = target.start_position().row as i64 + 1;
        let mut cur = target.prev_sibling();
        while let Some(p) = cur {
            if p.kind() == "comment" {
                let raw = self.text(p).trim();
                let cleaned = raw
                    .trim_start_matches("/**")
                    .trim_start_matches("/*")
                    .trim_end_matches("*/")
                    .lines()
                    .map(|l| {
                        l.trim()
                            .trim_start_matches('*')
                            .trim_start_matches("//")
                            .trim()
                    })
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !cleaned.is_empty() {
                    docs.push(cleaned);
                }
                start = p.start_position().row as i64 + 1;
                cur = p.prev_sibling();
            } else {
                break;
            }
        }
        docs.reverse();
        (first_sentence(&docs.join(" "), 240), start)
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .or_else(|| {
                if item.kind() == "variable_declarator" {
                    item.child_by_field_name("value")
                        .filter(|v| {
                            matches!(
                                v.kind(),
                                "arrow_function" | "function_expression" | "function"
                            )
                        })
                        .and_then(|v| v.child_by_field_name("body"))
                        .filter(|b| b.kind() == "statement_block")
                } else {
                    None
                }
            })
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches(['{', ';', ' ', '\n', '\r']), 200)
    }

    fn push_node(
        &mut self,
        item: Node,
        base_id: String,
        name: String,
        kind: &str,
        parent_name: String,
    ) -> String {
        let (summary, start) = self.leading_jsdoc(item);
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
            if p.kind() == "statement_block" {
                return p.end_byte();
            }
            if p.id() == body.id() {
                break;
            }
            cur = p.parent();
        }
        body.end_byte()
    }

    /// Resolves a TypeScript or JavaScript parameter AST node to its bound
    /// `identifier` node, skipping TS explicit `this` receiver annotations.
    fn extract_param_ident<'t>(&self, node: Node<'t>) -> Option<Node<'t>> {
        match node.kind() {
            "identifier" => Some(node),
            "rest_pattern" => {
                let mut c = node.walk();
                let found = node
                    .named_children(&mut c)
                    .find(|n| n.kind() == "identifier");
                found
            }
            "assignment_pattern" => node
                .child_by_field_name("left")
                .and_then(|l| self.extract_param_ident(l)),
            "required_parameter" | "optional_parameter" => {
                let pat = node
                    .child_by_field_name("pattern")
                    .or_else(|| node.child_by_field_name("name"))?;
                if pat.kind() == "this" {
                    return None;
                }
                self.extract_param_ident(pat)
            }
            _ => None,
        }
    }

    /// Extracts 0-based formal `parameter` nodes (`param#N ...`) from a TS/JS
    /// callable, handling unparenthesized single-arg arrow `parameter` nodes
    /// as well as `formal_parameters` lists.
    fn extract_parameters(
        &mut self,
        fn_node: Node,
        fn_id: &str,
        body: Option<Node>,
        bindings: &mut Vec<LocalBinding>,
    ) {
        let (vis_from, vis_until) = body
            .map(|b| (b.start_byte(), b.end_byte()))
            .unwrap_or((fn_node.end_byte(), fn_node.end_byte()));
        let mut param_nodes: Vec<(Node, Node)> = Vec::new();
        if let Some(single) = fn_node.child_by_field_name("parameter") {
            if single.kind() == "identifier" {
                param_nodes.push((single, single));
            }
        } else if let Some(params) = fn_node.child_by_field_name("parameters") {
            let mut c = params.walk();
            for p in params.named_children(&mut c) {
                if matches!(p.kind(), "comment") {
                    continue;
                }
                if let Some(ident) = self.extract_param_ident(p) {
                    param_nodes.push((p, ident));
                }
            }
        }
        for (idx, (pnode, ident)) in param_nodes.into_iter().enumerate() {
            let pname = self.text(ident).trim().to_string();
            if pname.is_empty() || pname == "_" {
                continue;
            }
            let pid = self.push_node(
                pnode,
                format!("{fn_id}::parameter::{pname}"),
                pname.clone(),
                "parameter",
                fn_id.to_string(),
            );
            if let Some(n) = self.out.nodes.last_mut() {
                n.signature = format!("param#{idx} {}", n.signature);
            }
            self.add_ref(fn_id, &pid, "", "CONTAINS", true, pnode);
            bindings.push(LocalBinding {
                name: pname,
                id: pid,
                visible_from: vis_from,
                visible_until: vis_until,
            });
        }
    }

    /// Collects block-scoped local `var` bindings from `lexical_declaration`
    /// and `variable_declaration` items without descending into nested
    /// functions, arrows, or classes.
    fn collect_local_bindings(
        &mut self,
        node: Node,
        body: Node,
        fn_id: &str,
        bindings: &mut Vec<LocalBinding>,
    ) {
        if matches!(
            node.kind(),
            "function_declaration"
                | "generator_function_declaration"
                | "class_declaration"
                | "abstract_class_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "function"
        ) {
            return;
        }
        if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
            let vis_until = self.enclosing_block_end(node, body);
            let mut c = node.walk();
            let decls: Vec<Node> = node
                .named_children(&mut c)
                .filter(|n| n.kind() == "variable_declarator")
                .collect();
            for decl in decls {
                if let Some(name_node) = decl.child_by_field_name("name") {
                    if name_node.kind() == "identifier" {
                        let vname = self.text(name_node).trim().to_string();
                        if !vname.is_empty() && vname != "_" {
                            let lid = self.push_node(
                                decl,
                                format!("{fn_id}::local::{vname}"),
                                vname.clone(),
                                "var",
                                fn_id.to_string(),
                            );
                            self.add_ref(fn_id, &lid, "", "CONTAINS", true, decl);
                            bindings.push(LocalBinding {
                                name: vname,
                                id: lid,
                                visible_from: decl.end_byte(),
                                visible_until: vis_until,
                            });
                        }
                    }
                }
            }
        }
        let mut c = node.walk();
        let kids: Vec<Node> = node.named_children(&mut c).collect();
        for kid in kids {
            self.collect_local_bindings(kid, body, fn_id, bindings);
        }
    }

    /// Extracts positional argument evidence (`@field:Owner::Prop`, exact
    /// `LocalBinding` ID, or `@constant:TOKEN`) from a TS/JS call argument
    /// subtree, stopping at nested calls and function expressions.
    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
        if node.kind() == "member_expression" {
            let obj = node
                .child_by_field_name("object")
                .map(|o| self.text(o).trim())
                .unwrap_or("");
            if obj == "this" && !owner.is_empty() {
                if let Some(prop) = node.child_by_field_name("property") {
                    let start = prop.start_position().row as i64 + 1;
                    let end = prop.end_position().row as i64 + 1;
                    out.push(CallArgumentEvidence {
                        source: format!("@field:{owner}::{}", self.text(prop)),
                        line_start: start,
                        line_end: end,
                        span_hash: span_hash(&self.lines, start, end),
                    });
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
        if matches!(
            node.kind(),
            "call_expression" | "arrow_function" | "function_expression" | "function"
        ) {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_call_argument_sources(child, bindings, owner, out);
        }
    }

    /// Handles TS/JS assignment LHS targets (unwrapping parens, non-null
    /// assertions, `as` casts, and destructuring patterns). Emits `WRITES` on
    /// `this.<prop>` and emits `READS` only when `is_augmented` is true.
    fn collect_lhs_targets(
        &mut self,
        lhs: Node,
        src_id: &str,
        owner: &str,
        is_augmented: bool,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        match lhs.kind() {
            "parenthesized_expression" | "non_null_expression" | "as_expression" => {
                if let Some(inner) = lhs.named_child(0) {
                    self.collect_lhs_targets(inner, src_id, owner, is_augmented, bindings, is_test);
                }
            }
            "array_pattern" | "object_pattern" => {
                let mut c = lhs.walk();
                let kids: Vec<Node> = lhs.named_children(&mut c).collect();
                for kid in kids {
                    self.collect_lhs_targets(kid, src_id, owner, is_augmented, bindings, is_test);
                }
            }
            "member_expression" => {
                let obj_node = lhs.child_by_field_name("object");
                let obj = obj_node.map(|o| self.text(o).trim()).unwrap_or("");
                if obj == "this" && !owner.is_empty() {
                    if let Some(prop) = lhs.child_by_field_name("property") {
                        self.add_ref(src_id, self.text(prop), owner, "WRITES", false, prop);
                        if is_augmented {
                            self.add_ref(src_id, self.text(prop), owner, "READS", false, prop);
                        }
                    }
                } else if let Some(obj_node) = obj_node {
                    self.collect_body_refs(obj_node, src_id, owner, bindings, is_test);
                }
            }
            "subscript_expression" => {
                self.collect_body_refs(lhs, src_id, owner, bindings, is_test);
            }
            _ => {}
        }
    }

    /// Extract handler methods from exported factory callbacks returning plugin/config
    /// objects with nested method-map properties (e.g. `export default declare(() => ({ visitor: { ... } }))`).
    fn visit_factory_call(&mut self, call: Node, scope: &TsScope) {
        let Some(args) = call.child_by_field_name("arguments") else {
            return;
        };
        let mut ac = args.walk();
        for arg in args.named_children(&mut ac) {
            if !matches!(
                arg.kind(),
                "arrow_function" | "function_expression" | "function"
            ) {
                continue;
            }
            let Some(body) = arg.child_by_field_name("body") else {
                continue;
            };
            let obj = match body.kind() {
                "object" => Some(body),
                "parenthesized_expression" => {
                    let mut pc = body.walk();
                    let found = body.named_children(&mut pc).find(|n| n.kind() == "object");
                    found
                }
                "statement_block" => {
                    let mut bc = body.walk();
                    let ret = body
                        .named_children(&mut bc)
                        .find(|n| n.kind() == "return_statement");
                    ret.and_then(|r| {
                        let mut rc = r.walk();
                        let found = r.named_children(&mut rc).find(|n| n.kind() == "object");
                        found
                    })
                }
                _ => None,
            };
            let Some(obj) = obj else { continue };
            let mut oc = obj.walk();
            for prop in obj.named_children(&mut oc) {
                if prop.kind() != "pair" {
                    continue;
                }
                let Some(val) = prop.child_by_field_name("value") else {
                    continue;
                };
                if val.kind() != "object" {
                    continue;
                }
                // Extract direct handler methods inside nested objects (e.g. `visitor: { Foo(path) {} }`).
                let mut vc = val.walk();
                for member in val.named_children(&mut vc) {
                    match member.kind() {
                        "method_definition" => self.visit_item(member, scope),
                        "pair" => {
                            let Some(mname_node) = member.child_by_field_name("key") else {
                                continue;
                            };
                            let mname = self.text(mname_node).trim_matches(['"', '\'']).to_string();
                            let Some(mval) = member.child_by_field_name("value") else {
                                continue;
                            };
                            if mval.kind() == "object" {
                                let mut sub_c = mval.walk();
                                for sub in mval.named_children(&mut sub_c) {
                                    if sub.kind() == "method_definition" {
                                        if let Some(sname_node) = sub.child_by_field_name("name") {
                                            let sname = self.text(sname_node).to_string();
                                            let id = self.push_node(
                                                sub,
                                                format!("{}::{mname}::{sname}", scope.prefix),
                                                mname.clone(),
                                                "method",
                                                String::new(),
                                            );
                                            self.add_ref(
                                                &scope.parent_id,
                                                &id,
                                                "",
                                                "CONTAINS",
                                                true,
                                                sub,
                                            );
                                            let sbody = sub.child_by_field_name("body");
                                            let mut bindings = Vec::new();
                                            self.extract_parameters(sub, &id, sbody, &mut bindings);
                                            if let Some(sbody) = sbody {
                                                self.collect_local_bindings(
                                                    sbody,
                                                    sbody,
                                                    &id,
                                                    &mut bindings,
                                                );
                                                self.collect_body_refs(
                                                    sbody, &id, "", &bindings, false,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn walk(&mut self, container: Node, scope: &TsScope) {
        let mut cursor = container.walk();
        for child in container.named_children(&mut cursor) {
            self.visit_item(child, scope);
        }
    }

    fn visit_item(&mut self, item: Node, scope: &TsScope) {
        match item.kind() {
            "export_statement" => {
                if let Some(decl) = item.child_by_field_name("declaration") {
                    self.visit_item(decl, scope);
                } else {
                    let mut c = item.walk();
                    let kids: Vec<Node> = item.named_children(&mut c).collect();
                    for k in kids {
                        if k.kind() == "call_expression" {
                            self.visit_factory_call(k, scope);
                        } else {
                            self.visit_item(k, scope);
                        }
                    }
                }
            }
            "import_statement" => {
                if let Some(src_node) = item.child_by_field_name("source") {
                    let mod_path = self.text(src_node).trim_matches(['"', '\'']);
                    if !mod_path.is_empty() {
                        self.add_ref(&scope.parent_id, mod_path, "", "IMPORTS", false, src_node);
                    }
                }
                let mut cursor = item.walk();
                for child in item.named_children(&mut cursor) {
                    if child.kind() == "import_clause" {
                        for tok in self
                            .text(child)
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        {
                            if !tok.is_empty() && !matches!(tok, "type" | "as" | "from" | "default")
                            {
                                self.add_ref(&scope.parent_id, tok, "", "IMPORTS", false, child);
                            }
                        }
                    }
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name.clone(),
                    "class",
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
                self.collect_heritage(item, &id);
                if let Some(body) = item.child_by_field_name("body") {
                    let inner = TsScope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        class: Some((name, id)),
                    };
                    self.walk(body, &inner);
                }
            }
            "interface_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name.clone(),
                    "interface",
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
                self.collect_heritage(item, &id);
                if let Some(body) = item.child_by_field_name("body") {
                    let inner = TsScope {
                        prefix: id.clone(),
                        parent_id: id.clone(),
                        class: Some((name, id)),
                    };
                    self.walk(body, &inner);
                }
            }
            "type_alias_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    "type",
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
            }
            "enum_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    "enum",
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
            }
            "function_declaration" | "generator_function_declaration" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let is_test =
                    self.is_test_file() && (name.starts_with("test") || name.starts_with("it"));
                let kind = if is_test { "test" } else { "fn" };
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    kind,
                    String::new(),
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
                let body = item.child_by_field_name("body");
                let mut bindings = Vec::new();
                self.extract_parameters(item, &id, body, &mut bindings);
                if let Some(body) = body {
                    self.collect_local_bindings(body, body, &id, &mut bindings);
                    self.collect_body_refs(body, &id, "", &bindings, is_test);
                }
            }
            "method_definition" | "method_signature" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let owner = scope
                    .class
                    .as_ref()
                    .map(|(c, _)| c.clone())
                    .unwrap_or_default();
                let kind = if item.kind() == "method_signature" {
                    "decl"
                } else {
                    "method"
                };
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    kind,
                    owner.clone(),
                );
                if let Some((_, cid)) = &scope.class {
                    let cid = cid.clone();
                    self.add_ref(&id, &cid, "", "METHOD_OF", true, item);
                } else {
                    self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
                }
                let body = item.child_by_field_name("body");
                let mut bindings = Vec::new();
                self.extract_parameters(item, &id, body, &mut bindings);
                if let Some(body) = body {
                    self.collect_local_bindings(body, body, &id, &mut bindings);
                    self.collect_body_refs(body, &id, &owner, &bindings, false);
                }
            }
            "public_field_definition" | "property_signature" => {
                let Some(name_node) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(name_node).to_string();
                let owner = scope
                    .class
                    .as_ref()
                    .map(|(c, _)| c.clone())
                    .unwrap_or_default();
                let id = self.push_node(
                    item,
                    format!("{}::{name}", scope.prefix),
                    name,
                    "field",
                    owner,
                );
                self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, item);
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = item.walk();
                for decl in item.named_children(&mut cursor) {
                    if decl.kind() == "variable_declarator" {
                        let Some(name_node) = decl.child_by_field_name("name") else {
                            continue;
                        };
                        let Some(val_node) = decl.child_by_field_name("value") else {
                            continue;
                        };
                        let name = self.text(name_node).to_string();
                        if matches!(
                            val_node.kind(),
                            "arrow_function" | "function_expression" | "function"
                        ) {
                            let id = self.push_node(
                                decl,
                                format!("{}::{name}", scope.prefix),
                                name,
                                "fn",
                                String::new(),
                            );
                            self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, decl);
                            let body = val_node.child_by_field_name("body");
                            let mut bindings = Vec::new();
                            self.extract_parameters(val_node, &id, body, &mut bindings);
                            if let Some(body) = body {
                                self.collect_local_bindings(body, body, &id, &mut bindings);
                                self.collect_body_refs(body, &id, "", &bindings, false);
                            }
                        } else if !name.is_empty()
                            && name
                                .chars()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        {
                            let id = self.push_node(
                                decl,
                                format!("{}::{name}", scope.prefix),
                                name,
                                "const",
                                String::new(),
                            );
                            self.add_ref(&scope.parent_id, &id, "", "CONTAINS", true, decl);
                        }
                    }
                }
            }
            "expression_statement" => {
                let mut extracted_fn = false;
                if let Some(expr) = item.named_child(0) {
                    if expr.kind() == "assignment_expression" {
                        if let (Some(left), Some(right)) = (
                            expr.child_by_field_name("left"),
                            expr.child_by_field_name("right"),
                        ) {
                            if matches!(
                                right.kind(),
                                "arrow_function" | "function_expression" | "function"
                            ) {
                                let (owner_name, sym_name, kind) =
                                    if left.kind() == "member_expression" {
                                        let prop = left
                                            .child_by_field_name("property")
                                            .map(|p| self.text(p).trim().to_string())
                                            .unwrap_or_default();
                                        let obj = left
                                            .child_by_field_name("object")
                                            .map(|o| self.text(o).trim().to_string())
                                            .unwrap_or_default();
                                        let fn_ident = right
                                            .child_by_field_name("name")
                                            .map(|n| self.text(n).trim().to_string())
                                            .unwrap_or_default();
                                        if matches!(obj.as_str(), "module" | "exports")
                                            && matches!(prop.as_str(), "exports" | "default")
                                            && !fn_ident.is_empty()
                                        {
                                            (String::new(), fn_ident, "fn")
                                        } else {
                                            let owner = obj
                                                .strip_suffix(".prototype")
                                                .unwrap_or(&obj)
                                                .rsplit('.')
                                                .next()
                                                .unwrap_or("")
                                                .to_string();
                                            (owner, prop, "method")
                                        }
                                    } else {
                                        (String::new(), self.text(left).trim().to_string(), "fn")
                                    };
                                if !sym_name.is_empty()
                                    && sym_name
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                                {
                                    let id = self.push_node(
                                        item,
                                        format!("{}::{sym_name}", scope.prefix),
                                        sym_name,
                                        kind,
                                        owner_name.clone(),
                                    );
                                    self.add_ref(
                                        &scope.parent_id.clone(),
                                        &id,
                                        "",
                                        "CONTAINS",
                                        true,
                                        item,
                                    );
                                    let body = right.child_by_field_name("body");
                                    let mut bindings = Vec::new();
                                    self.extract_parameters(right, &id, body, &mut bindings);
                                    if let Some(body) = body {
                                        self.collect_local_bindings(body, body, &id, &mut bindings);
                                        self.collect_body_refs(
                                            body,
                                            &id,
                                            &owner_name,
                                            &bindings,
                                            self.is_test_file(),
                                        );
                                    }
                                    extracted_fn = true;
                                }
                            }
                        }
                    }
                }
                if !extracted_fn {
                    self.collect_body_refs(item, &scope.parent_id, "", &[], self.is_test_file());
                }
            }
            _ => {}
        }
    }

    fn is_test_file(&self) -> bool {
        let lower = self.path.replace('\\', "/").to_ascii_lowercase();
        lower.contains(".test.")
            || lower.contains(".spec.")
            || lower
                .split('/')
                .any(|p| p == "tests" || p == "test" || p == "__tests__")
    }

    fn collect_heritage(&mut self, item: Node, class_id: &str) {
        let mut cursor = item.walk();
        for child in item.named_children(&mut cursor) {
            if matches!(
                child.kind(),
                "class_heritage" | "extends_clause" | "implements_clause" | "extends_type_clause"
            ) {
                let mut inner = child.walk();
                for sub in child.named_children(&mut inner) {
                    let raw = self.text(sub);
                    for tok in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                        if !tok.is_empty() && !matches!(tok, "extends" | "implements") {
                            self.add_ref(class_id, tok, "", "IMPLEMENTS", false, sub);
                        }
                    }
                }
            }
        }
    }

    /// Walks a TS/JS callable body to emit `CALLS`/`TESTS`/`ASSERTS` (with
    /// positional `call_arguments`), `WRITES`, and `READS` references without
    /// descending into nested functions or classes.
    fn collect_body_refs(
        &mut self,
        node: Node,
        src_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
        is_test: bool,
    ) {
        match node.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "function" => return,
            "call_expression" => {
                let mut call_arguments = Vec::<Vec<CallArgumentEvidence>>::new();
                if let Some(args) = node.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for arg in args.named_children(&mut c) {
                        if matches!(arg.kind(), "comment") {
                            continue;
                        }
                        if arg.kind() == "spread_element" {
                            break;
                        }
                        let mut sources = Vec::new();
                        self.collect_call_argument_sources(arg, bindings, owner, &mut sources);
                        call_arguments.push(sources);
                    }
                }
                let call_args_json = serde_json::to_string(&call_arguments).unwrap_or_default();
                if let Some(func) = node.child_by_field_name("function") {
                    let (callee, qual) = match func.kind() {
                        "identifier" => (self.text(func).to_string(), String::new()),
                        "member_expression" => {
                            let prop = func
                                .child_by_field_name("property")
                                .map(|p| self.text(p))
                                .unwrap_or("");
                            let obj = func
                                .child_by_field_name("object")
                                .map(|o| self.text(o).trim())
                                .unwrap_or("");
                            let q = if obj == "this" {
                                owner.to_string()
                            } else {
                                String::new()
                            };
                            (prop.to_string(), q)
                        }
                        _ => (String::new(), String::new()),
                    };
                    if !callee.is_empty() {
                        let rel = if is_test || matches!(callee.as_str(), "expect" | "assert") {
                            if matches!(callee.as_str(), "expect" | "assert") {
                                "ASSERTS"
                            } else {
                                "TESTS"
                            }
                        } else {
                            "CALLS"
                        };
                        self.add_call_ref(src_id, &callee, &qual, rel, func, call_args_json);
                    }
                    if func.kind() == "member_expression" {
                        if let Some(obj_node) = func.child_by_field_name("object") {
                            self.collect_body_refs(obj_node, src_id, owner, bindings, is_test);
                        }
                    } else {
                        self.collect_body_refs(func, src_id, owner, bindings, is_test);
                    }
                }
                if let Some(args) = node.child_by_field_name("arguments") {
                    self.collect_body_refs(args, src_id, owner, bindings, is_test);
                }
                return;
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                let is_augmented = node.kind() == "augmented_assignment_expression";
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_lhs_targets(left, src_id, owner, is_augmented, bindings, is_test);
                }
                if let Some(right) = node.child_by_field_name("right") {
                    self.collect_body_refs(right, src_id, owner, bindings, is_test);
                }
                return;
            }
            "update_expression" => {
                if let Some(target) = node
                    .child_by_field_name("argument")
                    .or_else(|| node.named_child(0))
                {
                    if target.kind() == "member_expression" && !owner.is_empty() {
                        let obj = target
                            .child_by_field_name("object")
                            .map(|o| self.text(o).trim())
                            .unwrap_or("");
                        if obj == "this" {
                            if let Some(prop) = target.child_by_field_name("property") {
                                self.add_ref(src_id, self.text(prop), owner, "WRITES", false, prop);
                                self.add_ref(src_id, self.text(prop), owner, "READS", false, prop);
                            }
                            return;
                        }
                    }
                }
            }
            "member_expression" => {
                let obj = node
                    .child_by_field_name("object")
                    .map(|o| self.text(o).trim())
                    .unwrap_or("");
                if obj == "this" && !owner.is_empty() {
                    if let Some(prop) = node.child_by_field_name("property") {
                        self.add_ref(src_id, self.text(prop), owner, "READS", false, prop);
                    }
                }
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_body_refs(child, src_id, owner, bindings, is_test);
        }
    }
}

fn extract_with_lang(path: &str, src: &str, lang: TsParserLang) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Extraction::default();
    let Some(tree) = parse_ts_lang(lang, src) else {
        out.nodes.push(file_node(
            path,
            &lines,
            String::new(),
            format!("{} lines", lines.len()),
        ));
        return out;
    };
    let mut cx = TsCx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        out,
    };
    let file_summary = tree
        .root_node()
        .named_child(0)
        .map(|first| cx.leading_jsdoc(first).0)
        .unwrap_or_default();
    cx.out.nodes.push(file_node(
        path,
        &cx.lines,
        file_summary,
        format!("{} lines", cx.lines.len()),
    ));
    let scope = TsScope {
        prefix: path.to_string(),
        parent_id: path.to_string(),
        class: None,
    };
    cx.walk(tree.root_node(), &scope);
    cx.out
}

pub fn extract_typescript(path: &str, src: &str, is_tsx: bool) -> Extraction {
    let lang = if is_tsx {
        TsParserLang::Tsx
    } else {
        TsParserLang::TypeScript
    };
    extract_with_lang(path, src, lang)
}

pub fn extract_javascript(path: &str, src: &str) -> Extraction {
    extract_with_lang(path, src, TsParserLang::JavaScript)
}

#[derive(Clone, Copy)]
enum TsParserLang {
    TypeScript,
    Tsx,
    JavaScript,
}

fn parse_ts_lang(lang: TsParserLang, src: &str) -> Option<tree_sitter::Tree> {
    let (key, grammar): (&'static str, tree_sitter::Language) = match lang {
        TsParserLang::TypeScript => (
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ),
        TsParserLang::Tsx => ("tsx", tree_sitter_typescript::LANGUAGE_TSX.into()),
        TsParserLang::JavaScript => ("javascript", tree_sitter_javascript::LANGUAGE.into()),
    };
    sysgraf_core::parse_with_language(key, grammar, src)
}

pub struct TypeScriptCipher;

impl sysgraf_core::LanguageCipher for TypeScriptCipher {
    fn id(&self) -> &'static str {
        "ts"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["ts", "tsx", "js", "jsx", "mjs", "cjs"]
    }

    fn shebangs(&self) -> &'static [&'static str] {
        &["node", "deno", "bun", "ts-node"]
    }

    fn syntax_error_line(&self, path: &str, src: &str) -> Option<usize> {
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let (key, grammar): (&'static str, tree_sitter::Language) = match ext.as_str() {
            "tsx" => ("tsx", tree_sitter_typescript::LANGUAGE_TSX.into()),
            "ts" => (
                "typescript",
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            ),
            _ => ("javascript", tree_sitter_javascript::LANGUAGE.into()),
        };
        sysgraf_core::syntax_error_line_with_language(key, grammar, src)
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        match ext.as_str() {
            "tsx" => extract_typescript(path, src, true),
            "ts" => extract_typescript(path, src, false),
            _ => extract_javascript(path, src),
        }
    }
}
