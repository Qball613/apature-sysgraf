// Copyright (c) 2026 Quinn. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! C / C++ / Arduino structural extraction via tree-sitter-cpp.
//!
//! Emits: classes/structs/unions/enums, namespaces, free functions, methods
//! (inline in class bodies or out-of-line `Foo::bar`), header declarations
//! (`decl`, linked from definitions via DEFINES), typedefs, valued `#define`s,
//! and file-scope variables. Refs: CONTAINS, CALLS, METHOD_OF, USES, DEFINES.

use std::collections::HashMap;
use sysgraf_core::compact;
use sysgraf_core::{
    file_node, first_sentence, reference_with_context, reference_with_evidence, span_hash,
    CallArgumentEvidence, EvidenceSpan, ExNode, ExSpan, ExtractedCall, Extraction,
};
use tree_sitter::Node;

struct Cx<'a> {
    path: &'a str,
    src: &'a [u8],
    lines: Vec<&'a str>,
    used: HashMap<String, usize>,
    tparams: Vec<Vec<(String, Option<String>)>>,
    out: Extraction,
}

#[derive(Clone)]
struct Scope {
    prefix: String,
    parent_id: String,
    class: Option<(String, String)>, // (class name, class node id)
}

#[derive(Debug, Clone)]
struct LocalBinding {
    name: String,
    id: String,
    type_name: Option<String>,
    visible_from: usize,
    visible_until: usize,
}

fn is_cpp_noise_symbol_name(name: &str) -> bool {
    matches!(
        name,
        "std"
            | "namespace"
            | "noexcept"
            | "override"
            | "final"
            | "constexpr"
            | "consteval"
            | "constinit"
            | "inline"
            | "extern"
            | "static"
            | "virtual"
            | "explicit"
            | "FMT_NOEXCEPT"
            | "FMT_CONSTEXPR"
            | "FMT_CONSTEXPR20"
            | "FMT_ENABLE_IF"
            | "FMT_INLINE"
            | "FMT_OVERRIDE"
            | "FMT_NODISCARD"
            | "FMT_EXPORT"
            | "FMT_API"
            | "FMT_NORETURN"
            | "FMT_THROW"
            | "FMT_DEPRECATED"
            | "FMT_BEGIN_NAMESPACE"
            | "FMT_END_NAMESPACE"
    )
}

impl<'a> Cx<'a> {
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

    /// Comments directly above (adjacent lines) or trailing on the same line.
    fn leading_docs(&self, item: Node) -> (String, i64) {
        let mut docs = Vec::new();
        let mut start_row = item.start_position().row;
        let mut cur = item.prev_sibling();
        while let Some(p) = cur {
            if p.kind() != "comment" || p.end_position().row + 1 < start_row {
                break;
            }
            // Skip a trailing comment that belongs to the previous statement.
            if let Some(pp) = p.prev_sibling() {
                if pp.end_position().row == p.start_position().row && pp.kind() != "comment" {
                    break;
                }
            }
            docs.push(clean_comment(self.text(p)));
            start_row = p.start_position().row;
            cur = p.prev_sibling();
        }
        docs.reverse();
        (docs.join(" "), start_row as i64 + 1)
    }

    fn signature(&self, item: Node) -> String {
        let end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let s = std::str::from_utf8(&self.src[item.start_byte()..end]).unwrap_or("");
        compact(s.trim_end_matches(['{', ' ', '\n', '\r', ';']), 200)
    }

    fn push(
        &mut self,
        item: Node,
        base: String,
        name: String,
        kind: &str,
        parent: String,
    ) -> String {
        if matches!(kind, "fn" | "method" | "decl" | "var" | "field")
            && is_cpp_noise_symbol_name(&name)
        {
            return String::new();
        }
        let (doc, start) = self.leading_docs(item);
        let end = item.end_position().row as i64 + 1;
        let id = self.unique_id(base);
        let sig = self.signature(item);
        self.out.nodes.push(ExNode {
            id: id.clone(),
            name,
            kind: kind.into(),
            line_start: start,
            line_end: end,
            span_hash: span_hash(&self.lines, start, end),
            parent_name: parent,
            signature: sig,
            summary: first_sentence(&doc, 240),
        });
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
        if target.is_empty() || src.is_empty() {
            return;
        }
        let evidence = self.out.nodes.iter().find(|node| node.id == src);
        let (start, end) = evidence
            .map(|node| (node.line_start, node.line_end))
            .unwrap_or((0, 0));
        self.out.refs.push(reference_with_evidence(
            src,
            target,
            qualifier,
            rel,
            exact,
            &self.lines,
            EvidenceSpan::new(start, end),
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
        if target.is_empty() || src.is_empty() {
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

    /// Preserve the guard and preprocessor context of each state/data-flow
    /// source occurrence without creating a separate node for each branch.
    fn add_ref_at_node(
        &mut self,
        src: &str,
        target: &str,
        qualifier: &str,
        rel: &'static str,
        exact: bool,
        site: Node,
    ) {
        if target.is_empty() || src.is_empty() {
            return;
        }
        let mut current = site;
        let mut boundary = None;
        while let Some(parent) = current.parent() {
            if parent.kind() == "function_definition" {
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

    fn walk(&mut self, container: Node, scope: &Scope) {
        let mut c = container.walk();
        let kids: Vec<Node> = container.named_children(&mut c).collect();
        for k in kids {
            self.item(k, scope);
        }
    }

    fn item(&mut self, item: Node, scope: &Scope) {
        match item.kind() {
            // Transparent containers.
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" => {
                self.collect_feature_guards(item, &scope.parent_id);
                self.walk(item, scope);
            }
            "preproc_else" => self.walk(item, scope),
            "linkage_specification" => {
                if let Some(b) = item.child_by_field_name("body") {
                    if b.kind() == "declaration_list" {
                        self.walk(b, scope);
                    } else {
                        self.item(b, scope);
                    }
                }
            }
            "template_declaration" => {
                let mut default_types: Vec<String> = Vec::new();
                let mut frame_tparams: Vec<(String, Option<String>)> = Vec::new();
                let mut c = item.walk();
                let inner: Vec<Node> = item.named_children(&mut c).collect();
                for k in &inner {
                    if k.kind() == "template_parameter_list" {
                        let mut pc = k.walk();
                        for p in k.named_children(&mut pc) {
                            let param_name = if matches!(
                                p.kind(),
                                "type_parameter_declaration"
                                    | "optional_type_parameter_declaration"
                            ) {
                                p.child_by_field_name("name")
                                    .or_else(|| {
                                        let mut dc = p.walk();
                                        let found = p
                                            .named_children(&mut dc)
                                            .find(|ch| ch.kind() == "type_identifier");
                                        found
                                    })
                                    .map(|n| self.text(n).trim().to_string())
                                    .filter(|s| !s.is_empty())
                            } else {
                                None
                            };
                            let def = p.child_by_field_name("default_type").or_else(|| {
                                (p.kind() == "optional_type_parameter_declaration")
                                    .then(|| {
                                        let mut dc = p.walk();
                                        let found = p
                                            .named_children(&mut dc)
                                            .filter(|ch| ch.kind() != "type_identifier")
                                            .last();
                                        found
                                    })
                                    .flatten()
                            });
                            let default_clean = def.and_then(|def| {
                                let raw = self.text(def);
                                let clean = raw
                                    .split('<')
                                    .next()
                                    .unwrap_or(raw)
                                    .rsplit("::")
                                    .next()
                                    .unwrap_or("")
                                    .trim();
                                (!clean.is_empty() && !is_cpp_noise_symbol_name(clean))
                                    .then(|| clean.to_string())
                            });
                            if let Some(ref clean) = default_clean {
                                default_types.push(clean.clone());
                            }
                            if let Some(pname) = param_name {
                                frame_tparams.push((pname, default_clean));
                            }
                        }
                    }
                }
                self.tparams.push(frame_tparams);
                let nodes_before = self.out.nodes.len();
                for k in inner {
                    if !matches!(k.kind(), "template_parameter_list") {
                        self.item(k, scope);
                    }
                }
                self.tparams.pop();
                if !default_types.is_empty() && self.out.nodes.len() > nodes_before {
                    if let Some(src_node) = self.out.nodes[nodes_before..].iter().find(|n| {
                        matches!(
                            n.kind.as_str(),
                            "fn" | "method" | "decl" | "class" | "struct"
                        )
                    }) {
                        let src_id = src_node.id.clone();
                        let span = EvidenceSpan::new(src_node.line_start, src_node.line_end);
                        for ty in default_types {
                            self.add_ref_at_lines(&src_id, &ty, "", "USES", false, span);
                        }
                    }
                }
            }
            "namespace_definition" => {
                let name = item
                    .child_by_field_name("name")
                    .map(|n| self.text(n).to_string())
                    .unwrap_or_else(|| "(anonymous)".into());
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name,
                    "namespace",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if let Some(b) = item.child_by_field_name("body") {
                    let s = Scope {
                        prefix: id.clone(),
                        parent_id: id,
                        class: None,
                    };
                    self.walk(b, &s);
                }
            }
            "function_definition" => self.function(item, scope, true),
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier" => {
                self.type_spec(item, scope, None);
            }
            "type_definition" => self.typedef(item, scope),
            "alias_declaration" => self.alias_decl(item, scope),
            "declaration" | "field_declaration" => self.declaration(item, scope),
            "preproc_def" | "preproc_function_def" => {
                let Some(n) = item.child_by_field_name("name") else {
                    return;
                };
                let name = self.text(n).to_string();
                let has_value = item.child_by_field_name("value").is_some()
                    || item.kind() == "preproc_function_def";
                let feature_flag = name.starts_with("FEATURE_")
                    || name.starts_with("ENABLE_")
                    || name.starts_with("USE_")
                    || name.starts_with("HAS_")
                    || name.starts_with("SUPPORT_");
                if !has_value && !feature_flag {
                    return; // ordinary include guards are not independent config features
                }
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name,
                    "macro",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if let Some(value) = item.child_by_field_name("value") {
                    let replacement = self.text(value).to_string();
                    let line = value.start_position().row as i64 + 1;
                    let mut seen = std::collections::HashSet::new();
                    for token in
                        replacement.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    {
                        if is_constant_like_token(token) && seen.insert(token) {
                            self.add_ref_at_lines(
                                &id,
                                token,
                                "",
                                "USES_CONSTANT",
                                false,
                                EvidenceSpan::new(line, line),
                            );
                        }
                    }
                }
            }
            "ERROR" => self.recover_error_definitions(item, scope),
            "access_specifier" | "comment" => {}
            _ => {}
        }
    }

    /// Recovers function definitions and preprocessor-split headers inside
    /// tree-sitter `ERROR` nodes (e.g. `#ifdef` / `#else` / `#endif` around a
    /// function signature). Complete `function_definition`s with a
    /// `compound_statement` body are routed through `self.function`; split
    /// `function_declarator` headers are reconstructed with brace-matched line
    /// spans via `recover_split_header`. Forward prototypes (`declaration`,
    /// `field_declaration`) are intentionally skipped.
    fn recover_error_definitions(&mut self, error: Node, scope: &Scope) {
        let mut seen_names = std::collections::HashSet::new();
        let mut stack = vec![error];
        while let Some(cur) = stack.pop() {
            match cur.kind() {
                // Forward prototypes / member declarations are not definitions.
                "declaration" | "field_declaration" => continue,
                "function_definition" => {
                    let has_body = cur
                        .child_by_field_name("body")
                        .is_some_and(|b| b.kind() == "compound_statement");
                    if has_body {
                        if let Some((name, qual, _)) = cur
                            .child_by_field_name("declarator")
                            .and_then(|d| self.declarator_name(d))
                        {
                            seen_names.insert((qual, name));
                        }
                        self.function(cur, scope, true);
                    }
                    continue;
                }
                "function_declarator" => {
                    self.recover_split_header(cur, error, scope, &mut seen_names);
                    continue;
                }
                _ => {}
            }
            let mut c = cur.walk();
            let kids: Vec<Node> = cur.named_children(&mut c).collect();
            for kid in kids.into_iter().rev() {
                stack.push(kid);
            }
        }
    }

    /// Recover a function header whose `{` body was split by the preprocessor
    /// (e.g. `int umain(...) { #else int main(...) { #endif ... }`).
    fn recover_split_header(
        &mut self,
        declarator: Node,
        error: Node,
        scope: &Scope,
        seen_names: &mut std::collections::HashSet<(String, String)>,
    ) {
        let Some(open) = declarator.next_sibling().filter(|n| n.kind() == "{") else {
            return;
        };
        let Some((name, qual, _)) = self.declarator_name(declarator) else {
            return;
        };
        if name.is_empty() || !seen_names.insert((qual.clone(), name.clone())) {
            return;
        }
        // Header starts at the leading type/specifier tokens on the same line.
        let mut header_start = declarator;
        let mut prev = declarator.prev_named_sibling();
        while let Some(p) = prev {
            let type_like = matches!(
                p.kind(),
                "primitive_type"
                    | "type_identifier"
                    | "sized_type_specifier"
                    | "qualified_identifier"
                    | "template_type"
                    | "storage_class_specifier"
                    | "type_qualifier"
                    | "attribute_specifier"
                    | "ms_declspec_modifier"
                    | "virtual"
                    | "placeholder_type_specifier"
            );
            if !type_like || p.end_position().row + 1 < header_start.start_position().row {
                break;
            }
            header_start = p;
            prev = p.prev_named_sibling();
        }
        // Body end: matching `}` by brace depth within the ERROR node; if the
        // body is unterminated there (shared with an #else header), fall back
        // to the next recovered definition's body end, then the ERROR end.
        let bytes = self.src;
        let limit = error.end_byte().min(bytes.len());
        let mut depth = 0i64;
        let mut close: Option<usize> = None;
        let mut i = open.start_byte();
        while i < limit {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    while i < limit && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i + 1 < limit && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                        i += 1;
                    }
                    i += 1;
                }
                b'"' | b'\'' => {
                    let quote = bytes[i];
                    i += 1;
                    while i < limit && bytes[i] != quote && bytes[i] != b'\n' {
                        if bytes[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let end_row = if let Some(close) = close {
            self.lines_row_of_byte(close)
        } else {
            let mut next = open.next_named_sibling();
            let mut fallback = error.end_position().row;
            while let Some(n) = next {
                if n.kind() == "function_definition" {
                    if let Some(body) = n.child_by_field_name("body") {
                        fallback = body.end_position().row;
                        break;
                    }
                }
                next = n.next_named_sibling();
            }
            fallback
        };
        let start = header_start.start_position().row as i64 + 1;
        let end = (end_row as i64 + 1).max(start);
        let signature = compact(
            std::str::from_utf8(
                self.src
                    .get(header_start.start_byte()..open.start_byte())
                    .unwrap_or(b""),
            )
            .unwrap_or("")
            .trim(),
            200,
        );
        let (base_kind, owner) = match (&scope.class, qual.is_empty()) {
            (Some((cname, _)), _) => ("method", cname.clone()),
            (None, false) => ("method", qual.clone()),
            (None, true) => ("fn", String::new()),
        };
        let base = if owner.is_empty() || scope.class.is_some() {
            format!("{}::{}", scope.prefix, name)
        } else {
            format!("{}::{}::{}", scope.prefix, owner, name)
        };
        let id = self.unique_id(base);
        self.out.nodes.push(ExNode {
            id: id.clone(),
            name,
            kind: base_kind.into(),
            line_start: start,
            line_end: end,
            span_hash: span_hash(&self.lines, start, end),
            parent_name: owner,
            signature,
            summary: String::new(),
        });
        self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
    }

    fn lines_row_of_byte(&self, byte: usize) -> usize {
        self.src[..byte.min(self.src.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
    }

    /// Resolve a (possibly nested) declarator to (name, qualifier, function_declarator?).
    fn declarator_name<'t>(&self, d: Node<'t>) -> Option<(String, String, Option<Node<'t>>)> {
        let mut cur = d;
        let mut func: Option<Node> = None;
        loop {
            match cur.kind() {
                "function_declarator" => {
                    func = Some(cur);
                    cur = cur.child_by_field_name("declarator")?;
                }
                "pointer_declarator"
                | "reference_declarator"
                | "array_declarator"
                | "init_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator" => {
                    cur = cur
                        .child_by_field_name("declarator")
                        .or_else(|| cur.named_child(cur.named_child_count().saturating_sub(1)))?;
                }
                "qualified_identifier" => {
                    let scope = cur
                        .child_by_field_name("scope")
                        .map(|s| self.text(s))
                        .unwrap_or("");
                    let name_node = cur.child_by_field_name("name")?;
                    if name_node.kind() == "qualified_identifier" {
                        // a::b::c -> recurse, keeping the innermost scope as qualifier
                        let (n, q, _) = self.declarator_name(name_node)?;
                        let q = if q.is_empty() { base_name(scope) } else { q };
                        return Some((n, q, func));
                    }
                    let scope = scope.split('<').next().unwrap_or(scope);
                    let q = scope.rsplit("::").next().unwrap_or(scope).to_string();
                    return Some((self.text(name_node).to_string(), q, func));
                }
                "identifier" | "field_identifier" | "destructor_name" | "operator_name"
                | "type_identifier" => {
                    return Some((self.text(cur).to_string(), String::new(), func));
                }
                _ => return None,
            }
        }
    }

    fn function(&mut self, item: Node, scope: &Scope, has_body: bool) {
        let Some(decl) = item.child_by_field_name("declarator") else {
            return;
        };
        let Some((mut name, qual, func_decl)) = self.declarator_name(decl) else {
            return;
        };
        // tree-sitter-cpp can misparse macro-preceded `namespace foo { ... }`
        // (e.g. `FMT_BEGIN_NAMESPACE\nnamespace detail {`) as a `function_definition`
        // named `namespace`. Recover by walking its body inside the current scope
        // instead of emitting a bogus `fn ::namespace` that swallows inner symbols.
        if has_body && name == "namespace" {
            if let Some(body) = item.child_by_field_name("body") {
                self.walk(body, scope);
            }
            return;
        }
        if name.is_empty() || is_cpp_noise_symbol_name(&name) {
            return;
        }
        let header_end = item
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or(item.end_byte());
        let header_text =
            std::str::from_utf8(self.src.get(item.start_byte()..header_end).unwrap_or(b""))
                .unwrap_or("");
        let isr_vector = if has_body && matches!(name.as_str(), "ISR" | "SIGNAL") {
            func_decl
                .and_then(|fd| fd.child_by_field_name("parameters"))
                .and_then(|params| {
                    let mut c = params.walk();
                    let vec_name = params.named_children(&mut c).next().map(|first| {
                        self.text(first)
                            .trim()
                            .trim_matches(['(', ')'])
                            .split(',')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    });
                    vec_name
                })
                .filter(|v| !v.is_empty())
        } else {
            None
        };
        if let Some(ref vec_name) = isr_vector {
            name = format!("{name}({vec_name})");
        }
        let (base_kind, owner) = match (&scope.class, qual.is_empty()) {
            (Some((cname, _)), _) => ("method", cname.clone()),
            (None, false) => ("method", qual.clone()),
            (None, true) => ("fn", String::new()),
        };
        let in_test_path = self
            .path
            .replace('\\', "/")
            .split('/')
            .any(|part| matches!(part, "test" | "tests"));
        let is_test =
            has_body && (in_test_path || name.starts_with("test_") || name.starts_with("TEST_"));
        let is_fixture = has_body
            && (name.to_ascii_lowercase().contains("fixture")
                || matches!(name.as_str(), "SetUp" | "setUp" | "setup"));
        let kind = if !has_body {
            "decl"
        } else if is_fixture {
            "fixture"
        } else if is_test {
            "test"
        } else {
            base_kind
        };
        let base = if owner.is_empty() || scope.class.is_some() {
            format!("{}::{}", scope.prefix, name)
        } else {
            format!("{}::{}::{}", scope.prefix, owner, name)
        };
        let id = self.push(item, base, name.clone(), kind, owner.clone());
        let isr_attr = if has_body {
            if let Some(ref vec_name) = isr_vector {
                Some((
                    if name.starts_with("SIGNAL(") {
                        "SIGNAL"
                    } else {
                        "ISR"
                    },
                    vec_name.clone(),
                ))
            } else {
                detect_isr_attribute(header_text).map(|attr| (attr, name.clone()))
            }
        } else {
            None
        };
        if let Some((attr, subject)) = isr_attr {
            let fn_start = item.start_position().row as i64 + 1;
            let fn_end = item.end_position().row as i64 + 1;
            let (build_predicate, build_polarity) = self.preprocessor_context(item);
            self.push_span(
                &id,
                fn_start,
                fn_end,
                "critical_section",
                "isr_definition",
                attr.to_string(),
                subject,
                String::new(),
                build_polarity,
                build_predicate,
            );
        }
        match &scope.class {
            Some((_, cid)) => {
                let cid = cid.clone();
                self.add_ref(&id, &cid, "", "METHOD_OF", true);
            }
            None => {
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if !owner.is_empty() {
                    self.add_ref(&id, &owner, "", "METHOD_OF", false);
                }
            }
        }
        if has_body {
            // Link definition -> its declaration (header prototype / in-class decl).
            self.add_ref(&id, &name, &owner, "DEFINES", false);
        }
        if let Some(params) = find_child(decl, "function_declarator")
            .and_then(|f| f.child_by_field_name("parameters"))
        {
            self.collect_types(params, &id);
        }
        if let Some(t) = item.child_by_field_name("type") {
            self.collect_types(t, &id);
        }
        if let Some(body) = item.child_by_field_name("body") {
            let mut local_bindings = Vec::new();
            if let Some(params) = find_child(decl, "function_declarator")
                .and_then(|function| function.child_by_field_name("parameters"))
            {
                self.collect_local_bindings(params, body, true, &id, &owner, &mut local_bindings);
            }
            self.collect_local_bindings(body, body, false, &id, &owner, &mut local_bindings);
            let mut calls = Vec::new();
            self.collect_calls(body, &owner, item, &id, &local_bindings, &mut calls);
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
                let relation = if is_test {
                    if name.to_ascii_lowercase().contains("fixture")
                        || matches!(name.as_str(), "SetUp" | "setUp" | "setup")
                    {
                        "FIXTURES"
                    } else {
                        "TESTS"
                    }
                } else if is_fixture {
                    "FIXTURES"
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
            self.collect_member_accesses(body, &id, &owner, false, &local_bindings);
            self.collect_control_dependencies(body, &id, &owner, &local_bindings);
            self.collect_nested_feature_guards(body, &id);
            if is_test {
                self.collect_assertions(body, &id);
            }
            self.collect_config_constants(body, &id, &owner);
            self.collect_config_reads(body, &id);
            self.collect_timing_and_concurrency_spans(body, item, &id, &owner, &local_bindings);
        }
    }

    fn type_spec(&mut self, item: Node, scope: &Scope, alias: Option<String>) -> Option<String> {
        let name = item
            .child_by_field_name("name")
            .map(|n| base_name(self.text(n)))
            .or(alias)?;
        let body = item.child_by_field_name("body");
        body?; // forward declaration / elaborated type use
        let kind = match item.kind() {
            "class_specifier" => "class",
            "struct_specifier" => "struct",
            "union_specifier" => "union",
            _ => "enum",
        };
        let id = self.push(
            item,
            format!("{}::{}", scope.prefix, name),
            name.clone(),
            kind,
            String::new(),
        );
        self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
        // Base classes.
        let mut c = item.walk();
        for k in item.named_children(&mut c) {
            if k.kind() == "base_class_clause" {
                let mut c2 = k.walk();
                for b in k.named_children(&mut c2) {
                    if matches!(
                        b.kind(),
                        "type_identifier" | "qualified_identifier" | "template_type"
                    ) {
                        let bn = base_name(self.text(b));
                        self.add_ref_at_lines(
                            &id,
                            &bn,
                            "",
                            "IMPLEMENTS",
                            false,
                            EvidenceSpan::new(
                                b.start_position().row as i64 + 1,
                                b.end_position().row as i64 + 1,
                            ),
                        );
                    }
                }
            }
        }
        if let Some(b) = body {
            if kind == "enum" {
                return Some(id);
            }
            let s = Scope {
                prefix: id.clone(),
                parent_id: id.clone(),
                class: Some((name, id.clone())),
            };
            let mut c = b.walk();
            let kids: Vec<Node> = b.named_children(&mut c).collect();
            for k in kids {
                match k.kind() {
                    "function_definition" => self.function(k, &s, true),
                    "field_declaration" | "declaration" => {
                        if let Some(d) = k.child_by_field_name("declarator") {
                            if find_child(d, "function_declarator").is_some()
                                || d.kind() == "function_declarator"
                            {
                                self.function(k, &s, false);
                                continue;
                            }
                        }
                        // Reuse the declaration path so data members get their
                        // own typed field node and type references originate there.
                        self.declaration(k, &s);
                    }
                    "template_declaration"
                    | "alias_declaration"
                    | "class_specifier"
                    | "struct_specifier"
                    | "enum_specifier"
                    | "union_specifier"
                    | "preproc_if"
                    | "preproc_ifdef"
                    | "preproc_elif"
                    | "preproc_elifdef"
                    | "preproc_else" => self.item(k, &s),
                    _ => {}
                }
            }
        }
        Some(id)
    }

    fn typedef(&mut self, item: Node, scope: &Scope) {
        let mut names = Vec::new();
        let mut c = item.walk();
        for d in item.children_by_field_name("declarator", &mut c) {
            if let Some((n, _, _)) = self.declarator_name(d) {
                names.push(n);
            }
        }
        let Some(alias) = names.first().cloned() else {
            return;
        };
        if let Some(t) = item.child_by_field_name("type") {
            if matches!(
                t.kind(),
                "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier"
            ) && t.child_by_field_name("body").is_some()
            {
                // typedef struct { ... } Foo;  -> one node named Foo spanning the typedef
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, alias),
                    alias.clone(),
                    "type",
                    String::new(),
                );
                self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
                if let Some(b) = t.child_by_field_name("body") {
                    self.collect_types(b, &id);
                }
                return;
            }
        }
        let id = self.push(
            item,
            format!("{}::{}", scope.prefix, alias),
            alias,
            "type",
            String::new(),
        );
        self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
        if let Some(t) = item.child_by_field_name("type") {
            self.collect_types(t, &id);
        }
    }

    fn alias_decl(&mut self, item: Node, scope: &Scope) {
        let Some(name_node) = item.child_by_field_name("name") else {
            return;
        };
        let alias = base_name(self.text(name_node));
        if alias.is_empty() || is_cpp_noise_symbol_name(&alias) {
            return;
        }
        let id = self.push(
            item,
            format!("{}::{}", scope.prefix, alias),
            alias,
            "type",
            String::new(),
        );
        self.add_ref(&scope.parent_id.clone(), &id, "", "CONTAINS", true);
        if let Some(t) = item.child_by_field_name("type") {
            self.collect_types(t, &id);
        }
    }

    fn declaration(&mut self, item: Node, scope: &Scope) {
        // Type definitions embedded in declarations: `struct Foo { ... } foo;`
        if let Some(t) = item.child_by_field_name("type") {
            if matches!(
                t.kind(),
                "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
            ) && t.child_by_field_name("body").is_some()
            {
                self.type_spec(t, scope, None);
            }
        }
        let mut c = item.walk();
        let decls: Vec<Node> = item.children_by_field_name("declarator", &mut c).collect();
        for d in decls {
            let is_fn =
                d.kind() == "function_declarator" || find_child(d, "function_declarator").is_some();
            if is_fn {
                self.function(item, scope, false);
                return; // one prototype per declaration is plenty
            }
            if let Some((name, _, _)) = self.declarator_name(d) {
                if name.is_empty() {
                    continue;
                }
                let (kind, parent) = if let Some((class_name, _)) = &scope.class {
                    ("field", class_name.clone())
                } else {
                    ("var", String::new())
                };
                let id = self.push(
                    item,
                    format!("{}::{}", scope.prefix, name),
                    name.clone(),
                    kind,
                    parent,
                );
                self.add_ref_at_lines(
                    &scope.parent_id,
                    &id,
                    "",
                    "CONTAINS",
                    true,
                    EvidenceSpan::new(
                        d.start_position().row as i64 + 1,
                        d.end_position().row as i64 + 1,
                    ),
                );
                if let Some(t) = item.child_by_field_name("type") {
                    self.collect_types(t, &id);
                }
                let owner = scope
                    .class
                    .as_ref()
                    .map(|(name, _)| name.as_str())
                    .unwrap_or("");
                let declaration_text = self.text(item).to_string();
                if let Some((_, initializer)) = declaration_text.split_once('=') {
                    self.collect_config_constant_text(
                        initializer,
                        &id,
                        owner,
                        EvidenceSpan::new(
                            item.start_position().row as i64 + 1,
                            item.end_position().row as i64 + 1,
                        ),
                    );
                }
            }
        }
    }

    fn collect_feature_guards(&mut self, node: Node, source_id: &str) {
        let condition = node
            .child_by_field_name("condition")
            .or_else(|| node.child_by_field_name("name"))
            .or_else(|| node.named_child(0));
        let Some(condition) = condition else { return };
        let mut stack = vec![condition];
        while let Some(current) = stack.pop() {
            if matches!(
                current.kind(),
                "identifier" | "field_identifier" | "type_identifier"
            ) {
                let token = self.text(current);
                let letters = token.chars().filter(|c| c.is_ascii_alphabetic()).count();
                let uppercase = letters > 0
                    && token
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                if uppercase {
                    self.add_ref_at_lines(
                        source_id,
                        token,
                        "",
                        "FEATURE_GATED_BY",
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

    /// Track a direct local value flowing into a field. The field owner is
    /// supplied only when the syntax proves the current object is the receiver.
    fn collect_value_sources_to_member(
        &mut self,
        node: Node,
        field: &str,
        owner: &str,
        local_bindings: &[LocalBinding],
    ) {
        if matches!(
            node.kind(),
            "call_expression" | "field_expression" | "preproc_call"
        ) {
            return;
        }
        if matches!(node.kind(), "identifier" | "field_identifier") {
            if let Some(source) = self.binding_for_node(node, local_bindings) {
                let from = source.id.clone();
                self.add_ref_at_lines(
                    &from,
                    field,
                    owner,
                    "FLOWS_TO",
                    false,
                    EvidenceSpan::new(
                        node.start_position().row as i64 + 1,
                        node.end_position().row as i64 + 1,
                    ),
                );
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_value_sources_to_member(child, field, owner, local_bindings);
        }
    }

    fn collect_guard_references(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        local_bindings: &[LocalBinding],
    ) {
        if node.kind() == "field_expression" {
            if let Some(field) = node.child_by_field_name("field") {
                let base = node.child_by_field_name("argument");
                let this_base = base
                    .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                    .unwrap_or(false);
                if this_base {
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
                    self.collect_guard_references(base, source_id, owner, local_bindings);
                }
            }
            return;
        }
        if matches!(node.kind(), "identifier" | "field_identifier") {
            let token = self.text(node);
            let letters = token.chars().filter(|c| c.is_ascii_alphabetic()).count();
            let feature_like = letters > 0
                && token
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && (token.starts_with("FEATURE_")
                    || token.starts_with("ENABLE_")
                    || token.starts_with("USE_")
                    || token.starts_with("HAS_")
                    || token.starts_with("SUPPORT_")
                    || token.starts_with("MAX_")
                    || token.starts_with("MIN_")
                    || token.ends_with("_LIMIT"));
            if feature_like {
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
            } else if let Some(binding) = self.binding_for_node(node, local_bindings) {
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
            } else if !owner.is_empty() && !self.is_declaration_name(node) {
                let is_call_callee = node
                    .parent()
                    .map(|parent| {
                        parent.kind() == "call_expression"
                            && parent.child_by_field_name("function").map(|f| f.id())
                                == Some(node.id())
                    })
                    .unwrap_or(false);
                if !is_call_callee {
                    self.add_ref_at_lines(
                        source_id,
                        token,
                        owner,
                        "GUARDED_BY",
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
            self.collect_guard_references(child, source_id, owner, local_bindings);
        }
    }

    fn collect_control_dependencies(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        local_bindings: &[LocalBinding],
    ) {
        if matches!(
            node.kind(),
            "if_statement"
                | "while_statement"
                | "for_statement"
                | "switch_statement"
                | "conditional_expression"
        ) {
            if let Some(condition) = node
                .child_by_field_name("condition")
                .or_else(|| node.child_by_field_name("initializer"))
                .or_else(|| node.child_by_field_name("value"))
                .or_else(|| node.named_child(0))
            {
                self.collect_guard_references(condition, source_id, owner, local_bindings);
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_control_dependencies(child, source_id, owner, local_bindings);
        }
    }

    fn collect_nested_feature_guards(&mut self, node: Node, source_id: &str) {
        if matches!(
            node.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef"
        ) {
            self.collect_feature_guards(node, source_id);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_nested_feature_guards(child, source_id);
        }
    }

    fn is_declaration_name(&self, node: Node) -> bool {
        let mut current = node;
        while let Some(parent) = current.parent() {
            if matches!(
                parent.kind(),
                "init_declarator" | "declaration" | "parameter_declaration" | "field_declaration"
            ) {
                return parent
                    .child_by_field_name("declarator")
                    .map(|declarator| declarator.id() == current.id())
                    .unwrap_or(false);
            }
            if matches!(
                parent.kind(),
                "pointer_declarator" | "array_declarator" | "parenthesized_declarator"
            ) {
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
        let name = if matches!(node.kind(), "identifier" | "field_identifier") {
            self.text(node)
        } else {
            return None;
        };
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
                    let base = node.child_by_field_name("argument");
                    let this_base = base
                        .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                        .unwrap_or(false);
                    let relation = if relationship == "RETURNS" {
                        "RETURNS_FROM"
                    } else {
                        "READS_FROM"
                    };
                    self.add_ref_at_node(
                        target_id,
                        self.text(field),
                        if this_base { owner } else { "" },
                        relation,
                        false,
                        field,
                    );
                    if let Some(base) = base.filter(|_| !this_base) {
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
        if matches!(node.kind(), "call_expression" | "preproc_call") {
            // Call results need a resolved callee/return contract. Arguments
            // are not assumed to be the returned value.
            return;
        }
        if matches!(node.kind(), "identifier" | "field_identifier") {
            let declaration_name = self.is_declaration_name(node);
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !declaration_name && !is_call_callee {
                if let Some(source) = self
                    .binding_for_node(node, bindings)
                    .filter(|binding| binding.id != target_id)
                {
                    let from = source.id.clone();
                    self.add_ref_at_node(&from, target_id, "", relationship, true, node);
                } else if !owner.is_empty() && !declaration_name {
                    let relation = if relationship == "RETURNS" {
                        "RETURNS_FROM"
                    } else {
                        "READS_FROM"
                    };
                    self.add_ref_at_node(target_id, self.text(node), owner, relation, false, node);
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_value_dependencies(child, target_id, owner, bindings, relationship);
        }
    }

    fn extract_receiver_type(&self, type_node: Node) -> Option<String> {
        match type_node.kind() {
            "type_identifier" => {
                let name = self.text(type_node).trim();
                (!name.is_empty()).then(|| name.to_string())
            }
            "qualified_identifier" => {
                let name = base_name(self.text(type_node));
                (!name.is_empty()).then_some(name)
            }
            "template_type" => {
                let outer = type_node
                    .child_by_field_name("name")
                    .map(|n| base_name(self.text(n)))
                    .unwrap_or_default();
                if matches!(
                    outer.as_str(),
                    "unique_ptr" | "shared_ptr" | "weak_ptr" | "optional" | "reference_wrapper"
                ) {
                    let mut stack = vec![type_node];
                    while let Some(cur) = stack.pop() {
                        if cur.id() != type_node.id()
                            && matches!(cur.kind(), "type_identifier" | "qualified_identifier")
                        {
                            let name = base_name(self.text(cur));
                            if !name.is_empty() && name != outer {
                                return Some(name);
                            }
                        }
                        if let Some(args) = cur.child_by_field_name("arguments") {
                            let mut c = args.walk();
                            for child in args.named_children(&mut c) {
                                stack.push(child);
                            }
                        } else if cur.id() != type_node.id() {
                            let mut c = cur.walk();
                            for child in cur.named_children(&mut c) {
                                stack.push(child);
                            }
                        }
                    }
                }
                (!outer.is_empty()).then_some(outer)
            }
            "primitive_type" | "sized_type_specifier" | "placeholder_type_specifier" => None,
            _ => {
                let mut c = type_node.walk();
                for child in type_node.named_children(&mut c) {
                    if let Some(found) = self.extract_receiver_type(child) {
                        return Some(found);
                    }
                }
                None
            }
        }
    }

    fn collect_local_bindings(
        &mut self,
        node: Node,
        function_body: Node,
        parameters: bool,
        source_id: &str,
        owner: &str,
        out: &mut Vec<LocalBinding>,
    ) {
        if matches!(node.kind(), "parameter_declaration" | "declaration") {
            let is_parameter = node.kind() == "parameter_declaration" || parameters;
            let visible_until = if is_parameter {
                function_body.end_byte()
            } else {
                let mut scope = node.parent();
                let mut end = function_body.end_byte();
                while let Some(parent) = scope {
                    if matches!(
                        parent.kind(),
                        "compound_statement"
                            | "for_statement"
                            | "range_based_for_statement"
                            | "if_statement"
                            | "switch_statement"
                            | "while_statement"
                            | "catch_clause"
                    ) {
                        end = parent.end_byte();
                        break;
                    }
                    scope = parent.parent();
                }
                end
            };
            let type_name = node
                .child_by_field_name("type")
                .and_then(|t| self.extract_receiver_type(t));
            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                if let Some((name, qualifier, _)) = self.declarator_name(declarator) {
                    if !name.is_empty() && qualifier.is_empty() {
                        let parameter_index = if is_parameter {
                            Some(
                                out.iter()
                                    .filter(|binding| binding.id.contains("::parameter::"))
                                    .count(),
                            )
                        } else {
                            None
                        };
                        let kind = if is_parameter { "parameter" } else { "var" };
                        let local_id = self.push(
                            declarator,
                            format!(
                                "{source_id}::{}::{name}",
                                if is_parameter { "parameter" } else { "local" }
                            ),
                            name.clone(),
                            kind,
                            source_id.to_string(),
                        );
                        if let Some(index) = parameter_index {
                            if let Some(ex_node) = self.out.nodes.last_mut() {
                                ex_node.signature = format!("param#{index} {}", ex_node.signature);
                            }
                        }
                        self.add_ref_at_lines(
                            source_id,
                            &local_id,
                            "",
                            "CONTAINS",
                            true,
                            EvidenceSpan::new(
                                node.start_position().row as i64 + 1,
                                node.end_position().row as i64 + 1,
                            ),
                        );
                        let visible_from = if is_parameter {
                            function_body.start_byte()
                        } else {
                            declarator.end_byte()
                        };
                        out.push(LocalBinding {
                            name,
                            id: local_id.clone(),
                            type_name: type_name.clone(),
                            visible_from,
                            visible_until,
                        });
                        if !is_parameter {
                            if let Some(value) = declarator.child_by_field_name("value") {
                                self.add_ref_at_lines(
                                    source_id,
                                    &local_id,
                                    "",
                                    "WRITES",
                                    true,
                                    EvidenceSpan::new(
                                        node.start_position().row as i64 + 1,
                                        node.end_position().row as i64 + 1,
                                    ),
                                );
                                self.collect_value_dependencies(
                                    value, &local_id, owner, out, "FLOWS_TO",
                                );
                            }
                        }
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_local_bindings(child, function_body, parameters, source_id, owner, out);
        }
    }

    fn collect_member_accesses(
        &mut self,
        node: Node,
        source_id: &str,
        owner: &str,
        write: bool,
        local_bindings: &[LocalBinding],
    ) {
        if node.kind() == "lambda_expression" {
            return;
        }
        if node.kind() == "update_expression" {
            if let Some(argument) = node.named_child(0) {
                self.collect_member_accesses(argument, source_id, owner, true, local_bindings);
                self.collect_member_accesses(argument, source_id, owner, false, local_bindings);
            }
            return;
        }
        if node.kind() == "assignment_expression" {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let operator = node
                    .child_by_field_name("operator")
                    .map(|operator| self.text(operator).trim().to_string())
                    .or_else(|| {
                        std::str::from_utf8(self.src.get(left.end_byte()..right.start_byte())?)
                            .ok()
                            .map(str::trim)
                            .map(str::to_string)
                    });
                let compound = operator
                    .as_deref()
                    .map(|value| value != "=")
                    .unwrap_or(false);
                self.collect_member_accesses(left, source_id, owner, true, local_bindings);
                if compound {
                    self.collect_member_accesses(left, source_id, owner, false, local_bindings);
                }
                self.collect_member_accesses(right, source_id, owner, false, local_bindings);
                if let Some(target) = self.binding_for_node(left, local_bindings) {
                    let to = target.id.clone();
                    self.collect_value_dependencies(right, &to, owner, local_bindings, "FLOWS_TO");
                } else if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "field_expression" {
                        if let Some(field) = left.child_by_field_name("field") {
                            let base = left.child_by_field_name("argument");
                            if base
                                .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                                .unwrap_or(false)
                            {
                                self.collect_value_sources_to_member(
                                    right,
                                    self.text(field),
                                    owner,
                                    local_bindings,
                                );
                            }
                        }
                    } else if matches!(left.kind(), "identifier" | "field_identifier")
                        && self.binding_for_node(left, local_bindings).is_none()
                        && !owner.is_empty()
                    {
                        self.collect_value_sources_to_member(
                            right,
                            self.text(left),
                            owner,
                            local_bindings,
                        );
                    }
                }
            }
            return;
        }
        if node.kind() == "return_statement" {
            if let Some(value) = node.named_child(0) {
                self.collect_value_dependencies(value, source_id, owner, local_bindings, "RETURNS");
            }
        }
        if matches!(node.kind(), "identifier" | "field_identifier") {
            let declaration_name = self.is_declaration_name(node);
            let is_call_callee = node
                .parent()
                .map(|parent| {
                    parent.kind() == "call_expression"
                        && parent.child_by_field_name("function").map(|f| f.id()) == Some(node.id())
                })
                .unwrap_or(false);
            if !declaration_name && !is_call_callee {
                if let Some(binding) = self.binding_for_node(node, local_bindings) {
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
                if !owner.is_empty() {
                    self.add_ref_at_node(
                        source_id,
                        self.text(node),
                        owner,
                        if write { "WRITES" } else { "READS" },
                        false,
                        node,
                    );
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
                    let base = node.child_by_field_name("argument");
                    let base_is_this = base
                        .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                        .unwrap_or(false);
                    self.add_ref_at_node(
                        source_id,
                        self.text(field),
                        if base_is_this { owner } else { "" },
                        if write { "WRITES" } else { "READS" },
                        false,
                        field,
                    );
                    if let Some(base) = base.filter(|_| !base_is_this) {
                        self.collect_member_accesses(base, source_id, owner, false, local_bindings);
                    }
                }
            }
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_member_accesses(child, source_id, owner, write, local_bindings);
        }
    }

    fn collect_assertions(&mut self, node: Node, source_id: &str) {
        if node.kind() == "call_expression" {
            if let Some(function) = node.child_by_field_name("function") {
                let name = self.text(function).rsplit("::").next().unwrap_or("").trim();
                if name.starts_with("ASSERT_") || name.starts_with("EXPECT_") || name == "assert" {
                    if let Some(arguments) = node.child_by_field_name("arguments") {
                        let mut stack = vec![arguments];
                        while let Some(current) = stack.pop() {
                            if matches!(current.kind(), "identifier" | "field_identifier") {
                                let target = self.text(current);
                                if target != name {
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
                let name = match function.kind() {
                    "identifier" => Some(self.text(function).to_string()),
                    "field_expression" => function
                        .child_by_field_name("field")
                        .map(|field| self.text(field).to_string()),
                    "qualified_identifier" => {
                        self.declarator_name(function).map(|(name, _, _)| name)
                    }
                    _ => None,
                };
                if name.as_deref() == Some("getenv") {
                    if let Some(arguments) = node.child_by_field_name("arguments") {
                        let mut stack = vec![arguments];
                        while let Some(current) = stack.pop() {
                            if current.kind() == "string_literal" {
                                let key = self.text(current).trim_matches('"').trim_matches('\'');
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
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_config_reads(child, source_id);
        }
    }

    fn collect_config_constants(&mut self, node: Node, source_id: &str, owner: &str) {
        if matches!(
            node.kind(),
            "identifier" | "field_identifier" | "type_identifier"
        ) {
            let token = self.text(node);
            if is_constant_like_token(token) {
                self.add_ref_at_lines(
                    source_id,
                    token,
                    owner,
                    "USES_CONSTANT",
                    false,
                    EvidenceSpan::new(
                        node.start_position().row as i64 + 1,
                        node.end_position().row as i64 + 1,
                    ),
                );
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_config_constants(child, source_id, owner);
        }
    }

    fn collect_config_constant_text(
        &mut self,
        text: &str,
        source_id: &str,
        owner: &str,
        evidence: EvidenceSpan,
    ) {
        let mut seen = std::collections::HashSet::new();
        for token in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
            if is_constant_like_token(token) && seen.insert(token) {
                self.add_ref_at_lines(source_id, token, owner, "USES_CONSTANT", false, evidence);
            }
        }
    }

    fn preprocessor_context(&self, site: Node) -> (String, String) {
        // Tree-sitter represents some #else bodies as sibling preprocessor
        // nodes rather than nested children. A deterministic directive stack
        // over preceding source lines captures the active branch regardless
        // of that grammar shape.
        let mut stack = Vec::<(String, String, String, String)>::new();
        let line_limit = site.start_position().row;
        for raw in self.lines.iter().take(line_limit) {
            let directive = raw.trim();
            if let Some(condition) = directive.strip_prefix("#ifdef") {
                let condition = condition.trim().to_string();
                stack.push((
                    condition.clone(),
                    "ifdef".to_string(),
                    format!("#ifdef {condition}"),
                    "true".to_string(),
                ));
            } else if let Some(condition) = directive.strip_prefix("#ifndef") {
                let condition = condition.trim().to_string();
                stack.push((
                    condition.clone(),
                    "ifndef".to_string(),
                    format!("#ifndef {condition}"),
                    "false".to_string(),
                ));
            } else if let Some(condition) = directive.strip_prefix("#if") {
                let condition = condition.trim().to_string();
                stack.push((
                    condition.clone(),
                    "if".to_string(),
                    format!("#if {condition}"),
                    "true".to_string(),
                ));
            } else if let Some(condition) = directive.strip_prefix("#elif") {
                if let Some(active) = stack.last_mut() {
                    let condition = condition.trim().to_string();
                    *active = (
                        condition.clone(),
                        "elif".to_string(),
                        format!("#elif {condition}"),
                        "true".to_string(),
                    );
                }
            } else if directive.starts_with("#else") {
                if let Some(active) = stack.last_mut() {
                    let (condition, form, _, _) = active.clone();
                    *active = match form.as_str() {
                        "ifdef" => (
                            condition.clone(),
                            "else".to_string(),
                            format!("else({condition})"),
                            "false".to_string(),
                        ),
                        "ifndef" => (
                            condition.clone(),
                            "else".to_string(),
                            format!("#ifdef {condition}"),
                            "true".to_string(),
                        ),
                        _ => (
                            condition.clone(),
                            "else".to_string(),
                            format!("else({condition})"),
                            "false".to_string(),
                        ),
                    };
                }
            } else if directive.starts_with("#endif") {
                stack.pop();
            }
        }
        let predicates = stack
            .iter()
            .map(|entry| entry.2.as_str())
            .collect::<Vec<_>>()
            .join(" && ");
        let polarities = stack
            .iter()
            .map(|entry| entry.3.as_str())
            .collect::<Vec<_>>()
            .join(" && ");
        (predicates, polarities)
    }

    fn control_context(&self, site: Node, boundary: Node) -> (String, String, String) {
        let mut guards = Vec::new();
        let mut polarities = Vec::new();
        let mut current = site;
        while let Some(parent) = current.parent() {
            if matches!(
                parent.kind(),
                "if_statement" | "while_statement" | "for_statement" | "conditional_expression"
            ) {
                let condition = parent
                    .child_by_field_name("condition")
                    .or_else(|| parent.child_by_field_name("initializer"))
                    .or_else(|| parent.named_child(0));
                let in_condition = condition
                    .map(|condition| {
                        current.start_byte() >= condition.start_byte()
                            && current.end_byte() <= condition.end_byte()
                    })
                    .unwrap_or(false);
                let alternative = parent.child_by_field_name("alternative");
                let polarity = if in_condition {
                    None
                } else if alternative
                    .map(|branch| {
                        current.start_byte() >= branch.start_byte()
                            && current.end_byte() <= branch.end_byte()
                    })
                    .unwrap_or(false)
                {
                    Some("false")
                } else {
                    Some("true")
                };
                if let (Some(condition), Some(polarity)) = (condition, polarity) {
                    let text = compact(self.text(condition).trim().trim_matches(['(', ')']), 160);
                    if !text.is_empty() {
                        guards.push(text);
                        polarities.push(polarity.to_string());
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
        let (build_predicate, build_polarity) = self.preprocessor_context(site);
        if !build_polarity.is_empty() {
            polarities.push(build_polarity);
        }
        (
            guards.join(" && "),
            polarities.join(" && "),
            build_predicate,
        )
    }

    fn collect_call_argument_sources(
        &self,
        node: Node,
        bindings: &[LocalBinding],
        owner: &str,
        out: &mut Vec<CallArgumentEvidence>,
    ) {
        if matches!(node.kind(), "identifier" | "field_identifier") {
            let token = self.text(node);
            let source = if let Some(binding) = self.binding_for_node(node, bindings) {
                Some(binding.id.clone())
            } else {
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
            let base = node.child_by_field_name("argument");
            let field = node.child_by_field_name("field");
            if base
                .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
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
        if matches!(node.kind(), "call_expression" | "preproc_call") {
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
            if parent.kind() == "init_declarator"
                && parent
                    .child_by_field_name("value")
                    .map(|value| {
                        site.start_byte() >= value.start_byte()
                            && site.end_byte() <= value.end_byte()
                    })
                    .unwrap_or(false)
            {
                if let Some(declarator) = parent.child_by_field_name("declarator") {
                    if let Some((name, qualifier, _)) = self.declarator_name(declarator) {
                        if qualifier.is_empty() {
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
                        let base = left.child_by_field_name("argument");
                        let field = left.child_by_field_name("field");
                        if base
                            .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                            .unwrap_or(false)
                        {
                            if let Some(field) = field.filter(|_| !owner.is_empty()) {
                                return format!("@field:{owner}::{}", self.text(field));
                            }
                        }
                    }
                }
            }
            if parent.kind() == "return_statement"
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

    fn unwrap_receiver<'t>(&self, mut receiver: Node<'t>) -> Node<'t> {
        loop {
            match receiver.kind() {
                "parenthesized_expression" => {
                    if let Some(inner) = receiver.named_child(0) {
                        receiver = inner;
                    } else {
                        return receiver;
                    }
                }
                "pointer_expression" => {
                    if let Some(arg) = receiver
                        .child_by_field_name("argument")
                        .or_else(|| receiver.named_child(0))
                    {
                        receiver = arg;
                    } else {
                        return receiver;
                    }
                }
                _ => return receiver,
            }
        }
    }

    fn member_receiver_name(&self, receiver: Node) -> Option<String> {
        let receiver = self.unwrap_receiver(receiver);
        match receiver.kind() {
            "identifier" | "field_identifier" => Some(self.text(receiver).to_string()),
            "field_expression" => {
                let base = receiver.child_by_field_name("argument")?;
                if !matches!(self.text(base).trim(), "this" | "*this") {
                    return None;
                }
                receiver
                    .child_by_field_name("field")
                    .map(|field| self.text(field).to_string())
            }
            _ => None,
        }
    }

    fn lookup_tparam(&self, name: &str) -> Option<Option<&str>> {
        for frame in self.tparams.iter().rev() {
            if let Some((_, def)) = frame.iter().find(|(n, _)| n == name) {
                return Some(def.as_deref());
            }
        }
        None
    }

    fn normalize_dependent_call_field(raw: &str) -> String {
        let s = raw.trim();
        let s = s.strip_prefix("template ").unwrap_or(s).trim();
        let s = s.split('<').next().unwrap_or(s).trim();
        s.to_string()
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
                let found = match f.kind() {
                    "identifier" => {
                        let qualifier = if self.binding_for_node(f, bindings).is_some() {
                            "unresolved_dispatch".to_string()
                        } else {
                            String::new()
                        };
                        Some((self.text(f).to_string(), qualifier, f))
                    }
                    "field_expression" => f.child_by_field_name("field").map(|field| {
                        let base = f.child_by_field_name("argument");
                        let self_call = base
                            .map(|value| matches!(self.text(value).trim(), "this" | "*this"))
                            .unwrap_or(false);
                        let qualifier = if self_call {
                            self_ty.to_string()
                        } else if let Some(base) = base {
                            let unwrapped = self.unwrap_receiver(base);
                            if let Some(binding) = self.binding_for_node(unwrapped, bindings) {
                                match binding.type_name.as_deref() {
                                    Some(tn) => {
                                        if let Some(def_opt) = self.lookup_tparam(tn) {
                                            def_opt
                                                .map(str::to_string)
                                                .unwrap_or_else(|| format!("@tparam:{tn}"))
                                        } else {
                                            tn.to_string()
                                        }
                                    }
                                    None => "unresolved_dispatch".to_string(),
                                }
                            } else if unwrapped.kind() == "call_expression" {
                                // Handle temporary constructor calls like `T(...).method(...)`.
                                let ctor_name = unwrapped
                                    .child_by_field_name("function")
                                    .map(|cf| self.text(cf).trim().to_string());
                                if let Some(cname) = ctor_name.filter(|c| !c.is_empty()) {
                                    if let Some(def_opt) = self.lookup_tparam(&cname) {
                                        def_opt
                                            .map(str::to_string)
                                            .unwrap_or_else(|| format!("@tparam:{cname}"))
                                    } else {
                                        "unresolved_dispatch".to_string()
                                    }
                                } else {
                                    "unresolved_dispatch".to_string()
                                }
                            } else if let Some(member) = self.member_receiver_name(unwrapped) {
                                format!("@member:{member}")
                            } else {
                                "unresolved_dispatch".to_string()
                            }
                        } else {
                            "unresolved_dispatch".to_string()
                        };
                        let field_name = Self::normalize_dependent_call_field(self.text(field));
                        (field_name, qualifier, field)
                    }),
                    "qualified_identifier" => self.declarator_name(f).map(|(name, q, _)| {
                        let q = if q.is_empty() { self_ty.to_string() } else { q };
                        let evidence = f.child_by_field_name("name").unwrap_or(f);
                        (name, q, evidence)
                    }),
                    "template_function" => f
                        .child_by_field_name("name")
                        .map(|x| (base_name(self.text(x)), String::new(), x)),
                    _ => Some((
                        self.text(f).to_string(),
                        "unresolved_dispatch".to_string(),
                        f,
                    )),
                };
                if let Some((name, qualifier, evidence)) = found {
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
        let mut c = n.walk();
        for k in n.named_children(&mut c) {
            self.collect_calls(k, self_ty, boundary, source_id, bindings, out);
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
            let mut c = x.walk();
            for k in x.named_children(&mut c) {
                stack.push(k);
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

    #[allow(clippy::too_many_arguments)]
    fn push_span(
        &mut self,
        node_id: &str,
        line_start: i64,
        line_end: i64,
        category: &'static str,
        subcategory: &'static str,
        primitive: String,
        subject: String,
        guard_condition: String,
        guard_polarity: String,
        build_predicate: String,
    ) {
        let start = line_start.max(1);
        let end = line_end.max(start);
        let hash = span_hash(&self.lines, start, end);
        let already = self.out.spans.iter().any(|s| {
            s.node_id == node_id
                && s.line_start == start
                && s.line_end == end
                && s.category == category
                && s.subcategory == subcategory
                && s.primitive == primitive
                && s.subject == subject
        });
        if !already {
            self.out.spans.push(ExSpan {
                node_id: node_id.to_string(),
                line_start: start,
                line_end: end,
                span_hash: hash,
                category,
                subcategory,
                primitive,
                subject,
                guard_condition,
                guard_polarity,
                build_predicate,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_typed_ref_at_span(
        &mut self,
        src: &str,
        target: &str,
        qualifier: &str,
        rel: &'static str,
        exact: bool,
        evidence_kind: &'static str,
        span: EvidenceSpan,
        site: Node,
        boundary: Node,
    ) {
        if target.is_empty() || src.is_empty() {
            return;
        }
        let (guard, polarity, build_predicate) = self.control_context(site, boundary);
        let mut r = reference_with_context(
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
        );
        r.evidence_kind = evidence_kind;
        self.out.refs.push(r);
    }

    fn enclosing_statement_node<'t>(&self, node: Node<'t>) -> Node<'t> {
        let mut cur = node;
        while let Some(parent) = cur.parent() {
            match parent.kind() {
                "expression_statement" | "declaration" | "return_statement" => return parent,
                "compound_statement"
                | "function_definition"
                | "if_statement"
                | "while_statement"
                | "do_statement"
                | "for_statement" => return cur,
                _ => cur = parent,
            }
        }
        cur
    }

    fn statement_span(&self, node: Node) -> (i64, i64) {
        let stmt = self.enclosing_statement_node(node);
        let s = stmt.start_position().row as i64 + 1;
        let e = stmt.end_position().row as i64 + 1;
        (s, e.max(s))
    }

    fn call_callee_and_receiver(&self, call: Node) -> Option<(String, String)> {
        let func = call.child_by_field_name("function")?;
        match func.kind() {
            "identifier" => Some((self.text(func).trim().to_string(), String::new())),
            "qualified_identifier" => {
                let (name, qual, _) = self.declarator_name(func)?;
                Some((name, qual))
            }
            "field_expression" => {
                let field = func.child_by_field_name("field")?;
                let recv = func
                    .child_by_field_name("argument")
                    .map(|arg| {
                        let raw = self.text(arg).trim();
                        raw.strip_prefix("this->")
                            .or_else(|| raw.strip_prefix("(*this)."))
                            .unwrap_or(raw)
                            .to_string()
                    })
                    .unwrap_or_default();
                Some((self.text(field).trim().to_string(), recv))
            }
            "template_function" => func
                .child_by_field_name("name")
                .map(|n| (base_name(self.text(n)), String::new())),
            _ => None,
        }
    }

    fn unwrap_arg_expr<'t>(&self, mut node: Node<'t>) -> Node<'t> {
        loop {
            match node.kind() {
                "parenthesized_expression" => {
                    if let Some(inner) = node.named_child(0) {
                        node = inner;
                    } else {
                        return node;
                    }
                }
                "pointer_expression" => {
                    if let Some(inner) = node
                        .child_by_field_name("argument")
                        .or_else(|| node.named_child(0))
                    {
                        node = inner;
                    } else {
                        return node;
                    }
                }
                "cast_expression" => {
                    if let Some(inner) = node.child_by_field_name("value") {
                        node = inner;
                    } else {
                        return node;
                    }
                }
                _ => return node,
            }
        }
    }

    fn extract_symbol_arg<'b>(
        &self,
        call: Node<'b>,
        index: usize,
    ) -> Option<(String, String, Node<'b>)> {
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let arg = args.named_children(&mut cursor).nth(index)?;
        let inner = self.unwrap_arg_expr(arg);
        match inner.kind() {
            "identifier" => {
                let name = self.text(inner).trim().to_string();
                (!name.is_empty()
                    && !matches!(name.as_str(), "nullptr" | "NULL" | "0" | "true" | "false"))
                .then(|| (name, String::new(), inner))
            }
            "field_expression" => {
                let field = inner.child_by_field_name("field")?;
                let base = inner
                    .child_by_field_name("argument")
                    .map(|b| self.text(b).trim().to_string())
                    .unwrap_or_default();
                let name = self.text(field).trim().to_string();
                (!name.is_empty()).then(|| {
                    let qual = if matches!(base.as_str(), "this" | "*this") {
                        String::new()
                    } else {
                        base
                    };
                    (name, qual, field)
                })
            }
            "qualified_identifier" => self.declarator_name(inner).map(|(n, q, _)| (n, q, inner)),
            _ => None,
        }
    }

    fn extract_esp_timer_callback(&self, call: Node) -> Option<String> {
        let args = call.child_by_field_name("arguments")?;
        let text = self.text(args);
        if let Some(idx) = text.find(".callback") {
            let after = text[idx + ".callback".len()..].trim_start();
            if let Some(rest) = after.strip_prefix('=') {
                let tok = rest
                    .trim_start()
                    .trim_start_matches('&')
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                    .next()
                    .unwrap_or("");
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_guarded_by_for_handle(
        &mut self,
        source_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
        handle_node: Node,
        evidence_kind: &'static str,
        span: EvidenceSpan,
        boundary: Node,
    ) {
        let target_name = self.text(handle_node).trim().to_string();
        if target_name.is_empty() {
            return;
        }
        if let Some(binding) = self.binding_for_node(handle_node, bindings) {
            let id = binding.id.clone();
            self.add_typed_ref_at_span(
                source_id,
                &id,
                "",
                "GUARDED_BY",
                true,
                evidence_kind,
                span,
                handle_node,
                boundary,
            );
        } else {
            self.add_typed_ref_at_span(
                source_id,
                &target_name,
                owner,
                "GUARDED_BY",
                false,
                evidence_kind,
                span,
                handle_node,
                boundary,
            );
        }
    }

    fn collect_timing_and_concurrency_spans(
        &mut self,
        body: Node,
        boundary: Node,
        source_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
    ) {
        self.walk_timing_node(body, boundary, source_id, owner, bindings);
    }

    fn walk_timing_node(
        &mut self,
        node: Node,
        boundary: Node,
        source_id: &str,
        owner: &str,
        bindings: &[LocalBinding],
    ) {
        // Handle compound_statement block-level pairing for critical sections and bus transactions.
        if node.kind() == "compound_statement" {
            type OpenCritical<'t> = (String, String, i64, i64, Option<(String, Node<'t>)>);
            let mut open_crit: Vec<OpenCritical<'_>> = Vec::new();
            let mut open_bus: Vec<(String, String, i64, i64)> = Vec::new();

            let mut cursor = node.walk();
            let children: Vec<Node> = node.named_children(&mut cursor).collect();
            for child in children {
                let stmt_call = if child.kind() == "expression_statement" {
                    child
                        .named_child(0)
                        .filter(|n| n.kind() == "call_expression")
                } else {
                    None
                };

                let mut paired_handled = false;
                if let Some(call) = stmt_call {
                    if let Some((callee, recv)) = self.call_callee_and_receiver(call) {
                        let (s, e) = self.statement_span(call);
                        if is_critical_enter(&callee) {
                            let arg = self.extract_symbol_arg(call, 0);
                            let subject =
                                arg.as_ref().map(|(n, _, _)| n.clone()).unwrap_or_default();
                            let ref_target = arg.map(|(n, _, node)| (n, node));
                            open_crit.push((callee, subject, s, e, ref_target));
                            paired_handled = true;
                        } else if is_critical_exit(&callee) {
                            let arg = self.extract_symbol_arg(call, 0);
                            let exit_subj =
                                arg.as_ref().map(|(n, _, _)| n.clone()).unwrap_or_default();
                            let pos = open_crit.iter().rposition(|(_, sub, _, _, _)| {
                                exit_subj.is_empty() || sub == &exit_subj
                            });
                            if let Some(idx) = pos {
                                let (enter_name, subject, es, _, ref_target) =
                                    open_crit.remove(idx);
                                let (guard, polarity, build_pred) =
                                    self.control_context(call, boundary);
                                self.push_span(
                                    source_id,
                                    es,
                                    e,
                                    "critical_section",
                                    "interrupt_mask",
                                    format!("{enter_name}..{callee}"),
                                    subject.clone(),
                                    guard,
                                    polarity,
                                    build_pred,
                                );
                                if let Some((_, handle_node)) = ref_target {
                                    self.emit_guarded_by_for_handle(
                                        source_id,
                                        owner,
                                        bindings,
                                        handle_node,
                                        "critical_section",
                                        EvidenceSpan::new(es, e),
                                        boundary,
                                    );
                                }
                            } else {
                                let (guard, polarity, build_pred) =
                                    self.control_context(call, boundary);
                                self.push_span(
                                    source_id,
                                    s,
                                    e,
                                    "critical_section",
                                    "interrupt_mask",
                                    format!("{callee}[unpaired]"),
                                    exit_subj,
                                    guard,
                                    polarity,
                                    build_pred,
                                );
                            }
                            paired_handled = true;
                        } else if matches!(
                            callee.as_str(),
                            "beginTransaction" | "beginTransmission"
                        ) {
                            open_bus.push((callee, recv, s, e));
                            paired_handled = true;
                        } else if matches!(callee.as_str(), "endTransaction" | "endTransmission") {
                            let expected_begin = if callee == "endTransaction" {
                                "beginTransaction"
                            } else {
                                "beginTransmission"
                            };
                            let pos = open_bus.iter().rposition(|(bname, brecv, _, _)| {
                                bname == expected_begin && brecv == &recv
                            });
                            if let Some(idx) = pos {
                                let (bname, brecv, bs, _) = open_bus.remove(idx);
                                let (guard, polarity, build_pred) =
                                    self.control_context(call, boundary);
                                self.push_span(
                                    source_id,
                                    bs,
                                    e,
                                    "concurrency_boundary",
                                    "bus_transaction",
                                    format!("{bname}..{callee}"),
                                    brecv,
                                    guard,
                                    polarity,
                                    build_pred,
                                );
                            } else {
                                let (guard, polarity, build_pred) =
                                    self.control_context(call, boundary);
                                self.push_span(
                                    source_id,
                                    s,
                                    e,
                                    "concurrency_boundary",
                                    "bus_transaction",
                                    format!("{callee}[unpaired]"),
                                    recv,
                                    guard,
                                    polarity,
                                    build_pred,
                                );
                            }
                            paired_handled = true;
                        }
                    }
                }

                if !paired_handled {
                    self.walk_timing_node(child, boundary, source_id, owner, bindings);
                }
            }

            // Flush any unmatched critical-section or bus-transaction enters in this block.
            for (enter_name, subject, es, ee, ref_target) in open_crit {
                let (guard, polarity, build_pred) = self.control_context(node, boundary);
                self.push_span(
                    source_id,
                    es,
                    ee,
                    "critical_section",
                    "interrupt_mask",
                    format!("{enter_name}[unpaired]"),
                    subject,
                    guard,
                    polarity,
                    build_pred,
                );
                if let Some((_, handle_node)) = ref_target {
                    self.emit_guarded_by_for_handle(
                        source_id,
                        owner,
                        bindings,
                        handle_node,
                        "critical_section",
                        EvidenceSpan::new(es, ee),
                        boundary,
                    );
                }
            }
            for (bname, brecv, bs, be) in open_bus {
                let (guard, polarity, build_pred) = self.control_context(node, boundary);
                self.push_span(
                    source_id,
                    bs,
                    be,
                    "concurrency_boundary",
                    "bus_transaction",
                    format!("{bname}[unpaired]"),
                    brecv,
                    guard,
                    polarity,
                    build_pred,
                );
            }
            return;
        }

        // Busy-wait while / do-while loops.
        if matches!(node.kind(), "while_statement" | "do_statement") {
            if let Some(reason) = self.classify_busy_wait_loop(node) {
                let s = node.start_position().row as i64 + 1;
                let e = node.end_position().row as i64 + 1;
                let (guard, polarity, build_pred) = self.control_context(node, boundary);
                self.push_span(
                    source_id,
                    s,
                    e,
                    "blocking_wait",
                    "busy_wait_loop",
                    reason,
                    String::new(),
                    guard,
                    polarity,
                    build_pred,
                );
            }
        }

        // RAII lock declarations: std::lock_guard, std::unique_lock, std::scoped_lock.
        if node.kind() == "declaration" {
            if let Some(ty) = node.child_by_field_name("type") {
                let ty_text = self.text(ty);
                if let Some(lock_prim) = ["lock_guard", "unique_lock", "scoped_lock"]
                    .iter()
                    .find(|p| ty_text.contains(*p))
                {
                    let ds = node.start_position().row as i64 + 1;
                    let mut de = node.end_position().row as i64 + 1;
                    if let Some(parent) = node.parent().filter(|p| p.kind() == "compound_statement")
                    {
                        let block_end = parent.end_position().row as i64 + 1;
                        if block_end - ds <= 30 {
                            de = block_end;
                        }
                    }
                    let subject = node
                        .child_by_field_name("declarator")
                        .and_then(|d| d.child_by_field_name("value").or_else(|| d.named_child(1)))
                        .map(|v| {
                            let raw = self.text(v).trim();
                            raw.trim_matches(['(', ')', '{', '}'])
                                .split(',')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_string()
                        })
                        .unwrap_or_default();
                    let (guard, polarity, build_pred) = self.control_context(node, boundary);
                    self.push_span(
                        source_id,
                        ds,
                        de,
                        "blocking_wait",
                        "rtos_sync",
                        (*lock_prim).to_string(),
                        subject,
                        guard,
                        polarity,
                        build_pred,
                    );
                }
            }
        }

        // Call-expression primitives.
        if node.kind() == "call_expression" {
            if let Some((callee, recv)) = self.call_callee_and_receiver(node) {
                let (s, e) = self.statement_span(node);
                let (guard, polarity, build_pred) = self.control_context(node, boundary);

                if is_delay_primitive(&callee) {
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "blocking_wait",
                        "delay",
                        callee,
                        recv,
                        guard,
                        polarity,
                        build_pred,
                    );
                } else if is_rtos_sync_primitive(&callee) || (callee == "lock" && !recv.is_empty())
                {
                    let arg = self.extract_symbol_arg(node, 0);
                    let subject = if !recv.is_empty() && callee == "lock" {
                        recv.clone()
                    } else {
                        arg.as_ref().map(|(n, _, _)| n.clone()).unwrap_or_default()
                    };
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "blocking_wait",
                        "rtos_sync",
                        callee,
                        subject,
                        guard,
                        polarity,
                        build_pred,
                    );
                    if let Some((_, _, handle_node)) = arg {
                        self.emit_guarded_by_for_handle(
                            source_id,
                            owner,
                            bindings,
                            handle_node,
                            "sync_lock",
                            EvidenceSpan::new(s, e),
                            boundary,
                        );
                    }
                } else if is_critical_enter(&callee) || is_critical_exit(&callee) {
                    let arg = self.extract_symbol_arg(node, 0);
                    let subject = arg.as_ref().map(|(n, _, _)| n.clone()).unwrap_or_default();
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "critical_section",
                        "interrupt_mask",
                        format!("{callee}[unpaired]"),
                        subject,
                        guard,
                        polarity,
                        build_pred,
                    );
                    if let Some((_, _, handle_node)) = arg {
                        self.emit_guarded_by_for_handle(
                            source_id,
                            owner,
                            bindings,
                            handle_node,
                            "critical_section",
                            EvidenceSpan::new(s, e),
                            boundary,
                        );
                    }
                } else if is_interrupt_attach(&callee) {
                    let (subject, cb_node, cb_qual) = if callee == "esp_timer_create" {
                        (
                            self.extract_esp_timer_callback(node).unwrap_or_default(),
                            None,
                            String::new(),
                        )
                    } else if matches!(
                        callee.as_str(),
                        "attachInterrupt"
                            | "attachInterruptArg"
                            | "timerAttachInterrupt"
                            | "gpio_isr_handler_add"
                    ) {
                        if let Some((n, q, cbn)) = self.extract_symbol_arg(node, 1) {
                            (n, Some(cbn), q)
                        } else {
                            (String::new(), None, String::new())
                        }
                    } else {
                        (String::new(), None, String::new())
                    };
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "critical_section",
                        "interrupt_attach",
                        callee,
                        subject.clone(),
                        guard,
                        polarity,
                        build_pred,
                    );
                    if let Some(_cbn) = cb_node {
                        let qual = if cb_qual.is_empty() {
                            owner
                        } else {
                            cb_qual.as_str()
                        };
                        self.add_typed_ref_at_span(
                            source_id,
                            &subject,
                            qual,
                            "DISPATCHES_TO",
                            false,
                            "interrupt_attach",
                            EvidenceSpan::new(s, e),
                            node,
                            boundary,
                        );
                    }
                } else if is_task_spawn(&callee) {
                    let arg0 = self.extract_symbol_arg(node, 0);
                    let subject = arg0.as_ref().map(|(n, _, _)| n.clone()).unwrap_or_default();
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "concurrency_boundary",
                        "task_spawn",
                        callee,
                        subject.clone(),
                        guard,
                        polarity,
                        build_pred,
                    );
                    if let Some((_, q, _)) = arg0 {
                        let qual = if q.is_empty() { owner } else { q.as_str() };
                        self.add_typed_ref_at_span(
                            source_id,
                            &subject,
                            qual,
                            "DISPATCHES_TO",
                            false,
                            "task_spawn",
                            EvidenceSpan::new(s, e),
                            node,
                            boundary,
                        );
                    }
                } else if callee == "requestFrom" && !recv.is_empty() {
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "concurrency_boundary",
                        "bus_transaction",
                        callee,
                        recv,
                        guard,
                        polarity,
                        build_pred,
                    );
                } else if is_blocking_io(&callee, &recv) {
                    self.push_span(
                        source_id,
                        s,
                        e,
                        "blocking_wait",
                        "blocking_io",
                        callee,
                        recv,
                        guard,
                        polarity,
                        build_pred,
                    );
                } else if is_async_callback_registration(&callee) {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let mut c = args.walk();
                        let arg_nodes: Vec<Node> = args.named_children(&mut c).collect();
                        let has_lambda = arg_nodes.iter().any(|a| has_lambda_descendant(*a));
                        let named_cb = arg_nodes.iter().enumerate().find_map(|(idx, a)| {
                            if has_lambda_descendant(*a) {
                                return None;
                            }
                            let inner = self.unwrap_arg_expr(*a);
                            if matches!(inner.kind(), "identifier" | "qualified_identifier") {
                                self.extract_symbol_arg(node, idx)
                            } else {
                                None
                            }
                        });
                        if has_lambda || named_cb.is_some() {
                            let subject = named_cb
                                .as_ref()
                                .map(|(n, _, _)| n.clone())
                                .unwrap_or_else(|| recv.clone());
                            self.push_span(
                                source_id,
                                s,
                                e,
                                "concurrency_boundary",
                                "async_callback",
                                callee,
                                subject,
                                guard,
                                polarity,
                                build_pred,
                            );
                            if let Some((cb_name, cb_qual, _)) = named_cb {
                                let qual = if cb_qual.is_empty() {
                                    owner
                                } else {
                                    cb_qual.as_str()
                                };
                                self.add_typed_ref_at_span(
                                    source_id,
                                    &cb_name,
                                    qual,
                                    "DISPATCHES_TO",
                                    false,
                                    "callback_registration",
                                    EvidenceSpan::new(s, e),
                                    node,
                                    boundary,
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk_timing_node(child, boundary, source_id, owner, bindings);
        }
    }

    fn classify_busy_wait_loop(&self, loop_node: Node) -> Option<String> {
        let body = loop_node.child_by_field_name("body")?;
        let cond = loop_node.child_by_field_name("condition")?;
        let kind_label = if loop_node.kind() == "do_statement" {
            "do_while"
        } else {
            "while"
        };

        // (a) Empty or spin/yield/nop/delay-only body.
        if self.is_spin_only_body(body) {
            return Some(format!("busy_wait_{kind_label}_spin"));
        }

        // (b) Condition calls hardware/stream/clock polling primitives or checks Serial readiness.
        if self.condition_polls_hardware(cond) {
            return Some(format!("busy_wait_{kind_label}_poll"));
        }

        // (c) Condition tests a bitwise mask and body is short (<= 8 lines) with no pointer/index advance.
        let body_lines = body
            .end_position()
            .row
            .saturating_sub(body.start_position().row)
            + 1;
        if body_lines <= 8 && has_bitwise_and_in_expr(cond) && !self.body_advances_cursor(body) {
            return Some(format!("busy_wait_{kind_label}_reg_mask"));
        }

        None
    }

    fn is_spin_only_body(&self, body: Node) -> bool {
        let trimmed = self.text(body).trim();
        if trimmed == ";" || trimmed == "{}" {
            return true;
        }
        if body.kind() == "empty_statement" {
            return true;
        }
        if body.kind() == "compound_statement" {
            let mut c = body.walk();
            let kids: Vec<Node> = body.named_children(&mut c).collect();
            let non_comments: Vec<Node> =
                kids.into_iter().filter(|k| k.kind() != "comment").collect();
            if non_comments.is_empty() {
                return true;
            }
            return non_comments.iter().all(|stmt| {
                let st = self.text(*stmt).trim().trim_end_matches(';').trim();
                matches!(stmt.kind(), "empty_statement" | "gnu_asm_expression")
                    || st.starts_with("yield(")
                    || st.starts_with("portYIELD")
                    || st.starts_with("taskYIELD")
                    || st.starts_with("tight_loop_contents")
                    || st.starts_with("__NOP")
                    || st.starts_with("asm")
                    || st.starts_with("__asm")
                    || st.starts_with("delay(")
                    || st.starts_with("delayMicroseconds(")
                    || st.starts_with("vTaskDelay(")
                    || st.starts_with("ets_delay_us(")
            });
        }
        let st = trimmed.trim_end_matches(';').trim();
        st.starts_with("yield(")
            || st.starts_with("portYIELD")
            || st.starts_with("taskYIELD")
            || st.starts_with("tight_loop_contents")
            || st.starts_with("__NOP")
            || st.starts_with("asm")
            || st.starts_with("__asm")
            || st.starts_with("delay(")
            || st.starts_with("delayMicroseconds(")
            || st.starts_with("vTaskDelay(")
            || st.starts_with("ets_delay_us(")
    }

    fn condition_polls_hardware(&self, cond: Node) -> bool {
        let mut stack = vec![cond];
        while let Some(cur) = stack.pop() {
            if cur.kind() == "call_expression" {
                if let Some((callee, _)) = self.call_callee_and_receiver(cur) {
                    if matches!(
                        callee.as_str(),
                        "available"
                            | "availableForWrite"
                            | "digitalRead"
                            | "analogRead"
                            | "bitRead"
                            | "isBusy"
                            | "busy"
                            | "readStatus"
                            | "getStatus"
                            | "millis"
                            | "micros"
                            | "esp_timer_get_time"
                            | "xTaskGetTickCount"
                    ) {
                        return true;
                    }
                }
            }
            if cur.kind() == "identifier" {
                let t = self.text(cur);
                if matches!(
                    t,
                    "Serial" | "Serial0" | "Serial1" | "Serial2" | "USBSerial"
                ) {
                    return true;
                }
            }
            let mut c = cur.walk();
            for kid in cur.named_children(&mut c) {
                stack.push(kid);
            }
        }
        false
    }

    fn body_advances_cursor(&self, body: Node) -> bool {
        let text = self.text(body);
        if text.contains("->next") {
            return true;
        }
        let mut stack = vec![body];
        while let Some(cur) = stack.pop() {
            if cur.kind() == "update_expression" {
                return true;
            }
            if cur.kind() == "assignment_expression" {
                if let Some(op) = cur.child_by_field_name("operator") {
                    if matches!(self.text(op).trim(), "+=" | "-=") {
                        return true;
                    }
                }
            }
            let mut c = cur.walk();
            for kid in cur.named_children(&mut c) {
                stack.push(kid);
            }
        }
        false
    }
}

fn detect_isr_attribute(header_text: &str) -> Option<&'static str> {
    for attr in [
        "IRAM_ATTR",
        "ARDUINO_ISR_ATTR",
        "ICACHE_RAM_ATTR",
        "RTC_IRAM_ATTR",
    ] {
        if header_text.contains(attr) {
            return Some(attr);
        }
    }
    if header_text.contains("__attribute__") {
        if header_text.contains("interrupt") {
            return Some("__attribute__((interrupt))");
        }
        if header_text.contains(".iram") {
            return Some("__attribute__((section(.iram)))");
        }
    }
    None
}

fn is_delay_primitive(name: &str) -> bool {
    matches!(
        name,
        "delay"
            | "delayMicroseconds"
            | "vTaskDelay"
            | "vTaskDelayUntil"
            | "ets_delay_us"
            | "esp_rom_delay_us"
            | "sleep_ms"
            | "sleep_us"
            | "usleep"
            | "sleep_for"
            | "sleep_until"
    )
}

fn is_rtos_sync_primitive(name: &str) -> bool {
    matches!(
        name,
        "xSemaphoreTake"
            | "xSemaphoreTakeRecursive"
            | "xQueueReceive"
            | "xQueuePeek"
            | "xQueueSend"
            | "xQueueSendToBack"
            | "xQueueSendToFront"
            | "xEventGroupWaitBits"
            | "xEventGroupSync"
            | "ulTaskNotifyTake"
            | "xTaskNotifyWait"
    )
}

fn is_critical_enter(name: &str) -> bool {
    matches!(
        name,
        "noInterrupts"
            | "cli"
            | "portENTER_CRITICAL"
            | "portENTER_CRITICAL_ISR"
            | "portENTER_CRITICAL_SAFE"
            | "taskENTER_CRITICAL"
            | "taskENTER_CRITICAL_FROM_ISR"
            | "portDISABLE_INTERRUPTS"
            | "__disable_irq"
            | "ets_intr_lock"
    )
}

fn is_critical_exit(name: &str) -> bool {
    matches!(
        name,
        "interrupts"
            | "sei"
            | "portEXIT_CRITICAL"
            | "portEXIT_CRITICAL_ISR"
            | "portEXIT_CRITICAL_SAFE"
            | "taskEXIT_CRITICAL"
            | "taskEXIT_CRITICAL_FROM_ISR"
            | "portENABLE_INTERRUPTS"
            | "__enable_irq"
            | "ets_intr_unlock"
    )
}

fn is_interrupt_attach(name: &str) -> bool {
    matches!(
        name,
        "attachInterrupt"
            | "attachInterruptArg"
            | "gpio_isr_handler_add"
            | "timerAttachInterrupt"
            | "timerAlarmEnable"
            | "timerAlarm"
            | "esp_timer_create"
            | "esp_timer_start_periodic"
            | "esp_timer_start_once"
    )
}

fn is_task_spawn(name: &str) -> bool {
    matches!(
        name,
        "xTaskCreate"
            | "xTaskCreatePinnedToCore"
            | "xTaskCreateStatic"
            | "xTaskCreateStaticPinnedToCore"
    )
}

fn is_known_io_receiver(recv: &str) -> bool {
    matches!(
        recv,
        "SD" | "SD_MMC"
            | "LittleFS"
            | "SPIFFS"
            | "FFat"
            | "FatFS"
            | "Serial"
            | "Serial0"
            | "Serial1"
            | "Serial2"
            | "USBSerial"
            | "Wire"
            | "Wire1"
            | "SPI"
    )
}

fn is_blocking_io(callee: &str, recv: &str) -> bool {
    if matches!(
        callee,
        "flush" | "sync" | "fflush" | "fsync" | "fopen" | "fwrite"
    ) {
        return true;
    }
    if matches!(callee, "open" | "write") {
        return !recv.is_empty();
    }
    if matches!(callee, "print" | "println" | "printf") {
        return is_known_io_receiver(recv);
    }
    false
}

fn is_async_callback_registration(callee: &str) -> bool {
    matches!(
        callee,
        "onReceive"
            | "onTransmit"
            | "onRequest"
            | "onConnect"
            | "onDisconnect"
            | "onWrite"
            | "onRead"
            | "onNotify"
            | "onResult"
            | "onEvent"
            | "setCallback"
            | "registerCallback"
    ) || (callee.ends_with("Callback")
        && (callee.starts_with("set")
            || callee.starts_with("register")
            || callee.starts_with("attach")))
}

fn has_lambda_descendant(node: Node) -> bool {
    if node.kind() == "lambda_expression" {
        return true;
    }
    let mut c = node.walk();
    for kid in node.named_children(&mut c) {
        if has_lambda_descendant(kid) {
            return true;
        }
    }
    false
}

fn has_bitwise_and_in_expr(node: Node) -> bool {
    if node.kind() == "binary_expression" {
        if let Some(op) = node.child_by_field_name("operator") {
            if op.kind() == "&" {
                return true;
            }
        }
    }
    let mut c = node.walk();
    for kid in node.named_children(&mut c) {
        if has_bitwise_and_in_expr(kid) {
            return true;
        }
    }
    false
}

fn is_constant_like_token(token: &str) -> bool {
    let has_letter = token.chars().any(|ch| ch.is_ascii_alphabetic());
    let upper_like = has_letter
        && token
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
    upper_like
        && (token.starts_with("FEATURE_")
            || token.starts_with("ENABLE_")
            || token.starts_with("USE_")
            || token.starts_with("MAX_")
            || token.starts_with("MIN_")
            || token.starts_with("MESSAGE_TYPE_")
            || token.starts_with("MSG_TYPE_")
            || token.starts_with("FLAG_")
            || token.starts_with("MODE_")
            || token.starts_with("CONFIG_")
            || token.starts_with("DEFAULT_")
            || token.ends_with("_LIMIT")
            || token.ends_with("_SIZE")
            || token.ends_with("_COUNT"))
}

fn find_child<'t>(n: Node<'t>, kind: &str) -> Option<Node<'t>> {
    if n.kind() == kind {
        return Some(n);
    }
    let mut c = n.walk();
    let kids: Vec<Node<'t>> = n.named_children(&mut c).collect();
    for k in kids {
        if matches!(k.kind(), "parameter_list" | "compound_statement") {
            continue;
        }
        if let Some(f) = find_child(k, kind) {
            return Some(f);
        }
    }
    None
}

fn base_name(t: &str) -> String {
    let t = t.split('<').next().unwrap_or(t);
    t.rsplit("::").next().unwrap_or(t).trim().to_string()
}

fn clean_comment(c: &str) -> String {
    let c = c.trim();
    if let Some(body) = c.strip_prefix("/*") {
        body.trim_end_matches("*/")
            .lines()
            .map(|l| l.trim().trim_start_matches('*').trim())
            .filter(|l| !l.is_empty() && !l.chars().all(|ch| matches!(ch, '=' | '-' | '*' | '/')))
            .collect::<Vec<_>>()
            .join(" ")
            .replace("@brief", "")
    } else {
        c.trim_start_matches('/')
            .trim_start_matches('!')
            .trim()
            .replace("@brief", "")
    }
}

pub fn extract_cpp(path: &str, src: &str) -> Extraction {
    let lines: Vec<&str> = src.lines().collect();
    // File summary: first comment block at the top of the file.
    let mut head: Vec<String> = Vec::new();
    let mut in_block = false;
    for l in &lines {
        let t = l.trim();
        if in_block {
            let done = t.contains("*/");
            head.push(
                t.trim_end_matches("*/")
                    .trim_start_matches('*')
                    .trim()
                    .to_string(),
            );
            if done {
                break;
            }
        } else if t.starts_with("//") {
            head.push(t.trim_start_matches('/').trim().to_string());
        } else if t.starts_with("/*") {
            let done = t.contains("*/");
            head.push(
                t.trim_start_matches("/*")
                    .trim_end_matches("*/")
                    .trim_start_matches('*')
                    .trim()
                    .to_string(),
            );
            if done {
                break;
            }
            in_block = true;
        } else if t.is_empty() && head.is_empty() {
            continue;
        } else {
            break;
        }
    }
    let head: Vec<String> = head
        .into_iter()
        .filter(|l| !l.is_empty() && !l.chars().all(|c| matches!(c, '=' | '-' | '*' | '/')))
        .map(|l| {
            l.replace("@file", "")
                .replace("@brief", "")
                .trim()
                .to_string()
        })
        .filter(|l| {
            !l.is_empty() && !l.ends_with(".h") && !l.ends_with(".cpp") && !l.ends_with(".c")
        })
        .collect();
    let mut out = Extraction::default();
    out.nodes.push(file_node(
        path,
        &lines,
        first_sentence(&head.join(" "), 240),
        format!("{} lines", lines.len()),
    ));

    let lang = if path
        .rsplit('.')
        .next()
        .is_some_and(|e| e.eq_ignore_ascii_case("c"))
    {
        "c"
    } else {
        "cpp"
    };
    let Some(tree) = sysgraf_core::parse_with_language(lang, tree_sitter_cpp::LANGUAGE.into(), src)
    else {
        return out;
    };
    let mut cx = Cx {
        path,
        src: src.as_bytes(),
        lines,
        used: HashMap::new(),
        tparams: Vec::new(),
        out,
    };
    let scope = Scope {
        prefix: path.to_string(),
        parent_id: path.to_string(),
        class: None,
    };
    cx.walk(tree.root_node(), &scope);
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    collect_includes(tree.root_node(), &mut cx, path, dir);
    cx.out
}

fn collect_includes(node: Node, cx: &mut Cx, path: &str, dir: &str) {
    let mut c = node.walk();
    for k in node.named_children(&mut c) {
        if k.kind() == "preproc_include" {
            if let Some(p) = k.child_by_field_name("path") {
                if p.kind() == "string_literal" {
                    let inc = cx.text(p).trim_matches('"').to_string();
                    cx.out.refs.push(reference_with_evidence(
                        path,
                        inc.rsplit('/').next().unwrap_or(&inc),
                        dir,
                        "INCLUDES",
                        false,
                        &cx.lines,
                        EvidenceSpan::new(
                            p.start_position().row as i64 + 1,
                            p.end_position().row as i64 + 1,
                        ),
                    ));
                }
            }
        } else if matches!(
            k.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_else" | "preproc_elif" | "preproc_elifdef"
        ) {
            collect_includes(k, cx, path, dir);
        }
    }
}

pub struct CppCipher;

impl sysgraf_core::LanguageCipher for CppCipher {
    fn id(&self) -> &'static str {
        "cpp"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx", "ino"]
    }

    fn syntax_error_line(&self, _path: &str, src: &str) -> Option<usize> {
        sysgraf_core::syntax_error_line_with_language("cpp", tree_sitter_cpp::LANGUAGE.into(), src)
    }

    fn extract(&self, path: &str, src: &str) -> sysgraf_core::Extraction {
        extract_cpp(path, src)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpp_extraction() {
        let src = r#"/**
 * @file radio.cpp
 * @brief LoRa radio driver.
 */
#include "radio.h"
#define MAX_PAYLOAD 255
#ifndef RADIO_H
#define RADIO_H
#endif

namespace lmrp {
// Driver for SX1262.
class Radio : public RadioInterface {
public:
    /// Send a frame.
    bool send(const Frame& f);
    int rssi() const { return last_rssi; }
private:
    int last_rssi;
};
}

// Transmit with duty-cycle check.
bool lmrp::Radio::send(const Frame& f) {
    checkDuty();
    hal.write(f);
    return true;
}

typedef struct { int a; Frame f; } Packet;
static void checkDuty() {}
"#;
        let ex = extract_cpp("src/radio.cpp", src);
        let ids: Vec<(&str, &str)> = ex
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.kind.as_str()))
            .collect();
        assert!(ids.contains(&("src/radio.cpp", "file")), "{ids:?}");
        assert_eq!(ex.nodes[0].summary, "LoRa radio driver.");
        assert!(
            ids.contains(&("src/radio.cpp::MAX_PAYLOAD", "macro")),
            "{ids:?}"
        );
        assert!(!ids.iter().any(|(i, _)| i.ends_with("RADIO_H")));
        assert!(
            ids.contains(&("src/radio.cpp::lmrp::Radio", "class")),
            "{ids:?}"
        );
        assert!(
            ids.contains(&("src/radio.cpp::lmrp::Radio::send", "decl")),
            "{ids:?}"
        );
        assert!(
            ids.contains(&("src/radio.cpp::lmrp::Radio::rssi", "method")),
            "{ids:?}"
        );
        assert!(
            ids.contains(&("src/radio.cpp::Radio::send", "method")),
            "{ids:?}"
        );
        assert!(ids.contains(&("src/radio.cpp::Packet", "type")), "{ids:?}");
        assert!(ids.contains(&("src/radio.cpp::checkDuty", "fn")), "{ids:?}");
        let cls = ex
            .nodes
            .iter()
            .find(|n| n.id == "src/radio.cpp::lmrp::Radio")
            .unwrap();
        assert_eq!(cls.summary, "Driver for SX1262.");
        let def = ex
            .nodes
            .iter()
            .find(|n| n.id == "src/radio.cpp::Radio::send")
            .unwrap();
        assert_eq!(def.summary, "Transmit with duty-cycle check.");
        assert!(ex
            .refs
            .iter()
            .any(|r| r.rel == "CALLS" && r.target == "checkDuty"));
        assert!(ex
            .refs
            .iter()
            .any(|r| r.rel == "CALLS" && r.target == "write"));
        assert!(ex
            .refs
            .iter()
            .any(|r| r.rel == "DEFINES" && r.target == "send" && r.qualifier == "Radio"));
        assert!(ex
            .refs
            .iter()
            .any(|r| r.rel == "IMPLEMENTS" && r.target == "RadioInterface"));
        assert!(ex
            .refs
            .iter()
            .any(|r| r.rel == "INCLUDES" && r.target == "radio.h"));
    }
    #[test]
    fn cpp_member_calls_preserve_receiver_field_for_type_directed_resolution() {
        let src = r#"
struct IRadioTransport {
    virtual bool transmit() = 0;
};
class LmrpStack {
    IRadioTransport& radio_;
public:
    bool onRoutingTransmit() {
        return radio_.transmit();
    }
    bool onPointerTransmit() {
        return this->radio_.transmit();
    }
};
"#;
        let ex = extract_cpp("src/stack.cpp", src);
        let calls = ex
            .refs
            .iter()
            .filter(|reference| {
                reference.rel == "CALLS"
                    && (reference.src_id.ends_with("::LmrpStack::onRoutingTransmit")
                        || reference.src_id.ends_with("::LmrpStack::onPointerTransmit"))
            })
            .filter(|reference| reference.target == "transmit")
            .collect::<Vec<_>>();
        assert_eq!(
            calls.len(),
            2,
            "both member-call occurrences should be extracted"
        );
        assert!(calls.iter().all(|reference| reference.qualifier == "@member:radio_"),
            "member receiver identity must survive extraction for index-time type resolution: {calls:?}");
    }

    #[test]
    fn cpp_member_accesses_respect_local_shadowing_and_compound_reads() {
        let src = r#"
struct State {
    int count;
    int shadowed(int count) { return count; }
    int read_count() { return count; }
    void update_count() { count += 1; }
    int read_other(State& other) { return other.count; }
};
"#;
        let ex = extract_cpp("src/state.cpp", src);
        let refs_for = |method: &str| {
            ex.refs
                .iter()
                .filter(|reference| {
                    reference.src_id == method
                        && matches!(reference.rel, "READS" | "WRITES")
                        && reference.target == "count"
                })
                .collect::<Vec<_>>()
        };
        assert!(refs_for("src/state.cpp::State::shadowed").is_empty());
        assert!(refs_for("src/state.cpp::State::read_count")
            .iter()
            .any(|reference| reference.rel == "READS" && reference.qualifier == "State"));
        let update = refs_for("src/state.cpp::State::update_count");
        assert!(update
            .iter()
            .any(|reference| reference.rel == "READS" && reference.qualifier == "State"));
        assert!(update
            .iter()
            .any(|reference| reference.rel == "WRITES" && reference.qualifier == "State"));
        assert!(refs_for("src/state.cpp::State::read_other")
            .iter()
            .any(|reference| reference.rel == "READS" && reference.qualifier.is_empty()));
    }

    #[test]
    fn cpp_parameter_and_deref_member_calls_preserve_receiver_types() {
        let src = r#"
struct IRadioTransport {
    virtual bool transmit(int len) = 0;
};
class LmrpStack {
    IRadioTransport* radio_;
public:
    bool forward(IRadioTransport& paramRadio) {
        return paramRadio.transmit(4);
    }
    bool derefTransmit() {
        return (*radio_).transmit(4);
    }
#ifdef LMRP_EXTRA
    void extraHook();
#endif
};
"#;
        let ex = extract_cpp("src/stack.cpp", src);
        assert!(ex
            .nodes
            .iter()
            .any(|n| n.id.ends_with("::LmrpStack::extraHook") && n.kind == "decl"));
        assert!(ex.refs.iter().any(|r| {
            r.rel == "CALLS"
                && r.src_id.ends_with("::LmrpStack::forward")
                && r.target == "transmit"
                && r.qualifier == "IRadioTransport"
        }));
        assert!(ex.refs.iter().any(|r| {
            r.rel == "CALLS"
                && r.src_id.ends_with("::LmrpStack::derefTransmit")
                && r.target == "transmit"
                && r.qualifier == "@member:radio_"
        }));
    }

    #[test]
    fn cpp_timing_and_concurrency_primitives_extract_exact_spans_and_refs() {
        let src = r#"
void IRAM_ATTR onDioIrq() {
    portENTER_CRITICAL_ISR(&irqMux);
    irqPending = true;
    portEXIT_CRITICAL_ISR(&irqMux);
}

IRAM_ATTR void onTimerIrq() {
    noInterrupts();
    tickCount++;
    interrupts();
}

ISR(TIMER1_COMPA_vect) {
    tickCount++;
}

ISR(ADC_vect) {
    adcReady = true;
}

void workerTask(void* arg) {
    xSemaphoreTake(spiMutex_, portMAX_DELAY);
    SPI.beginTransaction(cfg);
    SPI.write(0xAA);
    SPI.endTransaction();
    vTaskDelay(10);
}

void ioAndLoops(int* buf, int len, Node* head) {
    File f = SD.open("/log.bin", 1);
    f.write(buf, len);
    f.flush();
    while (!Serial.available()) {
        yield();
    }
    while (digitalRead(PIN_BUSY)) {}
    while (STATUS_REG & STATUS_BUSY_MASK) {
        delayMicroseconds(5);
    }
    int sum = 0;
    int idx = 0;
    while (idx < len) {
        sum += buf[idx++];
    }
    while (head != nullptr) {
        head = head->next;
    }
}

void setupSystem() {
    attachInterrupt(PIN_DIO, onDioIrq, RISING);
    xTaskCreatePinnedToCore(workerTask, "worker", 4096, nullptr, 1, nullptr, 1);
    Wire.beginTransmission(0x42);
    Wire.write(0x01);
    Wire.endTransmission();
    bleChar.onWrite([](const uint8_t* data) {
        xQueueReceive(rxQueue_, data, 0);
    });
    noInterrupts();
}
"#;
        let ex = extract_cpp("src/firmware.cpp", src);

        // No per-line nodes created: only file, functions, params, locals.
        assert!(!ex
            .nodes
            .iter()
            .any(|n| n.kind == "span" || n.kind == "line"));

        // Both ISR(VEC) definitions disambiguated and tagged.
        assert!(ex
            .nodes
            .iter()
            .any(|n| n.id == "src/firmware.cpp::ISR(TIMER1_COMPA_vect)"));
        assert!(ex
            .nodes
            .iter()
            .any(|n| n.id == "src/firmware.cpp::ISR(ADC_vect)"));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::ISR(TIMER1_COMPA_vect)"
                && s.category == "critical_section"
                && s.subcategory == "isr_definition"
                && s.primitive == "ISR"
                && s.subject == "TIMER1_COMPA_vect"
        }));

        // Both IRAM_ATTR positions recognized.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::onDioIrq"
                && s.category == "critical_section"
                && s.subcategory == "isr_definition"
                && s.primitive == "IRAM_ATTR"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::onTimerIrq"
                && s.category == "critical_section"
                && s.subcategory == "isr_definition"
                && s.primitive == "IRAM_ATTR"
        }));

        // Paired critical sections.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::onDioIrq"
                && s.subcategory == "interrupt_mask"
                && s.primitive == "portENTER_CRITICAL_ISR..portEXIT_CRITICAL_ISR"
                && s.subject == "irqMux"
                && s.line_end > s.line_start
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::onTimerIrq"
                && s.subcategory == "interrupt_mask"
                && s.primitive == "noInterrupts..interrupts"
                && s.line_end > s.line_start
        }));
        // Unpaired critical section in setupSystem.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "interrupt_mask"
                && s.primitive == "noInterrupts[unpaired]"
        }));

        // RTOS sync, delay, and paired SPI transaction.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::workerTask"
                && s.category == "blocking_wait"
                && s.subcategory == "rtos_sync"
                && s.primitive == "xSemaphoreTake"
                && s.subject == "spiMutex_"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::workerTask"
                && s.category == "blocking_wait"
                && s.subcategory == "delay"
                && s.primitive == "vTaskDelay"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::workerTask"
                && s.category == "concurrency_boundary"
                && s.subcategory == "bus_transaction"
                && s.primitive == "beginTransaction..endTransaction"
                && s.subject == "SPI"
        }));

        // Blocking I/O and busy-wait loops without false positives on data loops.
        for prim in ["open", "write", "flush"] {
            assert!(
                ex.spans.iter().any(|s| {
                    s.node_id == "src/firmware.cpp::ioAndLoops"
                        && s.category == "blocking_wait"
                        && s.subcategory == "blocking_io"
                        && s.primitive == prim
                }),
                "missing blocking_io span for {prim}: {:?}",
                ex.spans
            );
        }
        let busy_loops: Vec<_> = ex
            .spans
            .iter()
            .filter(|s| {
                s.node_id == "src/firmware.cpp::ioAndLoops" && s.subcategory == "busy_wait_loop"
            })
            .collect();
        assert_eq!(
            busy_loops.len(),
            3,
            "expected exactly 3 busy-wait loops (not data-iteration loops), got {busy_loops:?}"
        );

        // Paired Wire transaction, task spawn, interrupt attach, async callback + lambda body.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "bus_transaction"
                && s.primitive == "beginTransmission..endTransmission"
                && s.subject == "Wire"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "interrupt_attach"
                && s.primitive == "attachInterrupt"
                && s.subject == "onDioIrq"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "task_spawn"
                && s.primitive == "xTaskCreatePinnedToCore"
                && s.subject == "workerTask"
        }));
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "async_callback"
                && s.primitive == "onWrite"
        }));
        // Primitive inside inline lambda attributed to enclosing function.
        assert!(ex.spans.iter().any(|s| {
            s.node_id == "src/firmware.cpp::setupSystem"
                && s.subcategory == "rtos_sync"
                && s.primitive == "xQueueReceive"
        }));

        // Typed DISPATCHES_TO and GUARDED_BY refs with specific evidence_kind.
        assert!(ex.refs.iter().any(|r| {
            r.src_id == "src/firmware.cpp::setupSystem"
                && r.rel == "DISPATCHES_TO"
                && r.target == "onDioIrq"
                && r.evidence_kind == "interrupt_attach"
        }));
        assert!(ex.refs.iter().any(|r| {
            r.src_id == "src/firmware.cpp::setupSystem"
                && r.rel == "DISPATCHES_TO"
                && r.target == "workerTask"
                && r.evidence_kind == "task_spawn"
        }));
        assert!(ex.refs.iter().any(|r| {
            r.src_id == "src/firmware.cpp::workerTask"
                && r.rel == "GUARDED_BY"
                && r.target == "spiMutex_"
                && r.evidence_kind == "sync_lock"
        }));
        assert!(ex.refs.iter().any(|r| {
            r.src_id == "src/firmware.cpp::onDioIrq"
                && r.rel == "GUARDED_BY"
                && r.target == "irqMux"
                && r.evidence_kind == "critical_section"
        }));
    }

    #[test]
    fn cpp_error_recovery_extracts_split_headers_and_skips_prototypes() {
        let src = r#"#ifdef FOO
int umain(int argc) {
#else
int main(int argc) {
#endif
    return argc;
}
int proto_only(int x);
"#;
        let ex = extract_cpp("src/entry.cpp", src);
        let umain = ex.nodes.iter().find(|n| n.name == "umain");
        let main = ex.nodes.iter().find(|n| n.name == "main");
        assert!(
            umain.is_some() || main.is_some(),
            "expected at least one recovered entry function: {:?}",
            ex.nodes
        );
        assert!(
            !ex.nodes
                .iter()
                .any(|n| n.name == "proto_only" && n.kind == "fn"),
            "forward prototype must not be recovered as a fn definition: {:?}",
            ex.nodes
        );
        if let Some(u) = umain {
            assert_eq!(u.kind, "fn");
            assert!(u.line_end >= u.line_start, "invalid span for umain: {u:?}");
        }
        if let Some(m) = main {
            assert_eq!(m.kind, "fn");
            assert!(m.line_end >= m.line_start, "invalid span for main: {m:?}");
        }
    }
}
