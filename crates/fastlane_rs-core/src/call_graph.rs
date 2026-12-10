use crate::ast::{CallExpr, Expr, Fastfile, HookBlock, LaneDef, Stmt, StringPart};
use crate::engine::canonical_action_name;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// ---------------------------------------------------------------------------
// Fastfile Lane Call-Graph Analyzer (JSON & Graphviz DOT)
// ---------------------------------------------------------------------------

const MAX_REPORTED_CYCLES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallGraphNode {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub lane: String,
    pub is_private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    pub calls: Vec<String>,
    pub called_by: Vec<String>,
    pub actions: Vec<String>,
    pub reachable_from_public: bool,
    pub in_cycle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallGraphEdge {
    pub from: String,
    pub to: String,
    pub line: usize,
    pub conditional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FastfileCallGraph {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_platform: Option<String>,
    pub total_lanes: usize,
    pub public_lanes: usize,
    pub private_lanes: usize,
    pub edge_count: usize,
    pub has_cycles: bool,
    pub cycles: Vec<Vec<String>>,
    pub unreachable_private_lanes: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hook_calls: BTreeMap<String, Vec<String>>,
    pub action_inventory: BTreeMap<String, usize>,
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
}

fn lane_id(platform: Option<&str>, lane: &str) -> String {
    match platform {
        Some(p) if !p.is_empty() => format!("{p}:{lane}"),
        _ => lane.to_string(),
    }
}

/// Build a complete, deterministic Fastfile lane call-graph including:
/// - Public & private lanes across all platforms
/// - Direct & conditional lane-to-lane call edges
/// - Lifecycle hook lane calls (`before_all`, `after_all`, `before_each`, `after_each`, `error`)
/// - Canonical cycle detection (self-loops & multi-lane cycles)
/// - Unreachable (dead) `private_lane` detection
/// - Canonicalized action inventory with call counts
pub fn analyze_fastfile_call_graph(fastfile: &Fastfile) -> FastfileCallGraph {
    // 1. Index all known lanes by canonical ID
    let mut node_meta: BTreeMap<String, (Option<String>, &LaneDef)> = BTreeMap::new();
    for (lname, ldef) in &fastfile.lanes {
        node_meta.insert(lane_id(None, lname), (None, ldef));
    }
    for (pname, pblock) in &fastfile.platforms {
        for (lname, ldef) in &pblock.lanes {
            node_meta.insert(lane_id(Some(pname), lname), (Some(pname.clone()), ldef));
        }
    }

    let mut edges_set: BTreeSet<CallGraphEdge> = BTreeSet::new();
    let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut incoming: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut lane_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut action_inventory: BTreeMap<String, usize> = BTreeMap::new();

    for id in node_meta.keys() {
        outgoing.insert(id.clone(), BTreeSet::new());
        incoming.insert(id.clone(), BTreeSet::new());
        lane_actions.insert(id.clone(), BTreeSet::new());
    }

    // 2. Scan every lane body
    for (id, (platform, ldef)) in &node_meta {
        let mut calls = Vec::new();
        collect_calls_from_stmts(&ldef.body, false, &mut calls);

        for (call, conditional) in calls {
            if let Some(target_id) = resolve_lane_target(fastfile, platform.as_deref(), call) {
                edges_set.insert(CallGraphEdge {
                    from: id.clone(),
                    to: target_id.clone(),
                    line: call.line,
                    conditional,
                });
                outgoing
                    .entry(id.clone())
                    .or_default()
                    .insert(target_id.clone());
                incoming.entry(target_id).or_default().insert(id.clone());
            } else {
                let action_name = format_action_name(call);
                lane_actions
                    .entry(id.clone())
                    .or_default()
                    .insert(action_name.clone());
                *action_inventory.entry(action_name).or_insert(0) += 1;
            }
        }
    }

    // 3. Scan top-level and per-platform lifecycle hooks
    let mut hook_calls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut hook_entry_lanes: BTreeSet<String> = BTreeSet::new();

    scan_hook_set(
        fastfile,
        None,
        &[
            ("before_all", &fastfile.before_all),
            ("before_each", &fastfile.before_each),
            ("after_each", &fastfile.after_each),
            ("after_all", &fastfile.after_all),
            ("error", &fastfile.error),
        ],
        &mut hook_calls,
        &mut hook_entry_lanes,
        &mut action_inventory,
    );

    for (pname, pblock) in &fastfile.platforms {
        scan_hook_set(
            fastfile,
            Some(pname.as_str()),
            &[
                ("before_all", &pblock.before_all),
                ("before_each", &pblock.before_each),
                ("after_each", &pblock.after_each),
                ("after_all", &pblock.after_all),
                ("error", &pblock.error),
            ],
            &mut hook_calls,
            &mut hook_entry_lanes,
            &mut action_inventory,
        );
    }

    // 4. Reachability BFS from all public lanes + hook-invoked lanes
    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for (id, (_, ldef)) in &node_meta {
        if (!ldef.is_private || hook_entry_lanes.contains(id)) && reachable.insert(id.clone()) {
            queue.push_back(id.clone());
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(nexts) = outgoing.get(&curr) {
            for next in nexts {
                if reachable.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
    }

    let unreachable_private_lanes: Vec<String> = node_meta
        .iter()
        .filter(|(id, (_, ldef))| ldef.is_private && !reachable.contains(*id))
        .map(|(id, _)| id.clone())
        .collect();

    // 5. Deterministic cycle detection
    let cycles = detect_cycles(&outgoing);
    let mut cycle_nodes: BTreeSet<String> = BTreeSet::new();
    for cycle in &cycles {
        for n in cycle {
            cycle_nodes.insert(n.clone());
        }
    }

    // 6. Assemble deterministic node list
    let mut nodes = Vec::with_capacity(node_meta.len());
    let mut public_lanes = 0usize;
    let mut private_lanes = 0usize;
    for (id, (platform, ldef)) in &node_meta {
        if ldef.is_private {
            private_lanes += 1;
        } else {
            public_lanes += 1;
        }
        nodes.push(CallGraphNode {
            id: id.clone(),
            platform: platform.clone(),
            lane: ldef.name.clone(),
            is_private: ldef.is_private,
            description: ldef.description.clone(),
            params: ldef.params.clone(),
            calls: outgoing
                .get(id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            called_by: incoming
                .get(id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            actions: lane_actions
                .get(id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            reachable_from_public: reachable.contains(id),
            in_cycle: cycle_nodes.contains(id),
        });
    }

    let edges: Vec<CallGraphEdge> = edges_set.into_iter().collect();

    FastfileCallGraph {
        default_platform: fastfile.default_platform.clone(),
        total_lanes: nodes.len(),
        public_lanes,
        private_lanes,
        edge_count: edges.len(),
        has_cycles: !cycles.is_empty(),
        cycles,
        unreachable_private_lanes,
        hook_calls,
        action_inventory,
        nodes,
        edges,
    }
}

fn scan_hook_set(
    fastfile: &Fastfile,
    platform: Option<&str>,
    hooks: &[(&str, &Option<HookBlock>)],
    hook_calls: &mut BTreeMap<String, Vec<String>>,
    hook_entry_lanes: &mut BTreeSet<String>,
    action_inventory: &mut BTreeMap<String, usize>,
) {
    for (hook_name, block_opt) in hooks {
        let Some(block) = block_opt else {
            continue;
        };
        let mut calls = Vec::new();
        collect_calls_from_stmts(&block.body, false, &mut calls);
        let mut invoked_lanes = BTreeSet::new();
        for (call, _) in calls {
            if let Some(target_id) = resolve_lane_target(fastfile, platform, call) {
                invoked_lanes.insert(target_id.clone());
                hook_entry_lanes.insert(target_id);
            } else {
                let action_name = format_action_name(call);
                *action_inventory.entry(action_name).or_insert(0) += 1;
            }
        }
        if !invoked_lanes.is_empty() {
            let key = lane_id(platform, hook_name);
            hook_calls.insert(key, invoked_lanes.into_iter().collect());
        }
    }
}

fn resolve_lane_target(
    fastfile: &Fastfile,
    current_platform: Option<&str>,
    call: &CallExpr,
) -> Option<String> {
    if call.receiver.is_some() {
        return None;
    }
    if let Some(pname) = current_platform {
        if let Some(pblock) = fastfile.platforms.get(pname) {
            if pblock.lanes.contains_key(&call.name) {
                return Some(lane_id(Some(pname), &call.name));
            }
        }
    }
    if fastfile.lanes.contains_key(&call.name) {
        return Some(lane_id(None, &call.name));
    }
    None
}

fn format_action_name(call: &CallExpr) -> String {
    match &call.receiver {
        Some(recv) => format!("{recv}.{}", call.name),
        None => canonical_action_name(&call.name).to_string(),
    }
}

fn collect_calls_from_stmts<'a>(
    stmts: &'a [Stmt],
    conditional: bool,
    out: &mut Vec<(&'a CallExpr, bool)>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Call(c) => {
                out.push((c, conditional));
                collect_calls_from_call_args(c, conditional, out);
            }
            Stmt::Assign { value, .. }
            | Stmt::EnvAssign { value, .. }
            | Stmt::Raise { message: value, .. }
            | Stmt::Expr { expr: value, .. } => {
                collect_calls_from_expr(value, conditional, out);
            }
            Stmt::LaneContextAssign { key, value, .. } => {
                collect_calls_from_expr(key, conditional, out);
                collect_calls_from_expr(value, conditional, out);
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    collect_calls_from_expr(v, conditional, out);
                }
            }
            Stmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                collect_calls_from_expr(condition, conditional, out);
                collect_calls_from_stmts(then_body, true, out);
                collect_calls_from_stmts(else_body, true, out);
            }
        }
    }
}

fn collect_calls_from_call_args<'a>(
    call: &'a CallExpr,
    conditional: bool,
    out: &mut Vec<(&'a CallExpr, bool)>,
) {
    for arg in &call.positional {
        collect_calls_from_expr(arg, conditional, out);
    }
    for val in call.kwargs.values() {
        collect_calls_from_expr(val, conditional, out);
    }
}

fn collect_calls_from_expr<'a>(
    expr: &'a Expr,
    conditional: bool,
    out: &mut Vec<(&'a CallExpr, bool)>,
) {
    match expr {
        Expr::Call(c) => {
            out.push((c, conditional));
            collect_calls_from_call_args(c, conditional, out);
        }
        Expr::InterpolatedString(parts) => {
            for part in parts {
                if let StringPart::Expr(e) = part {
                    collect_calls_from_expr(e, conditional, out);
                }
            }
        }
        Expr::Array(items) => {
            for item in items {
                collect_calls_from_expr(item, conditional, out);
            }
        }
        Expr::Hash(entries) => {
            for (k, v) in entries {
                collect_calls_from_expr(k, conditional, out);
                collect_calls_from_expr(v, conditional, out);
            }
        }
        Expr::Index { target, index } => {
            collect_calls_from_expr(target, conditional, out);
            collect_calls_from_expr(index, conditional, out);
        }
        Expr::BinaryOr { left, right } | Expr::BinaryEq { left, right, .. } => {
            collect_calls_from_expr(left, conditional, out);
            collect_calls_from_expr(right, conditional, out);
        }
        Expr::String(_)
        | Expr::Symbol(_)
        | Expr::Int(_)
        | Expr::Bool(_)
        | Expr::Nil
        | Expr::EnvVar(_)
        | Expr::Ident(_)
        | Expr::ConstPath { .. } => {}
    }
}

/// Detect all canonical elementary cycles deterministically using sorted DFS.
/// Each cycle is rotated so the lexicographically smallest node starts and closes it
/// (e.g. `["ios:a", "ios:b", "ios:a"]`).
fn detect_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut found: BTreeSet<Vec<String>> = BTreeSet::new();
    let nodes: Vec<String> = adj.keys().cloned().collect();

    for start in &nodes {
        let mut stack: Vec<String> = vec![start.clone()];
        let mut in_path: BTreeSet<String> = BTreeSet::new();
        in_path.insert(start.clone());
        dfs_cycles(start, start, adj, &mut stack, &mut in_path, &mut found);
        if found.len() >= MAX_REPORTED_CYCLES {
            break;
        }
    }

    found.into_iter().collect()
}

fn dfs_cycles(
    start: &str,
    current: &str,
    adj: &BTreeMap<String, BTreeSet<String>>,
    stack: &mut Vec<String>,
    in_path: &mut BTreeSet<String>,
    found: &mut BTreeSet<Vec<String>>,
) {
    if found.len() >= MAX_REPORTED_CYCLES {
        return;
    }
    let Some(neighbors) = adj.get(current) else {
        return;
    };
    for next in neighbors {
        if next.as_str() == start {
            let mut cycle = stack.clone();
            cycle.push(start.to_string());
            found.insert(cycle);
            if found.len() >= MAX_REPORTED_CYCLES {
                return;
            }
        } else if next.as_str() > start && !in_path.contains(next) {
            // Canonical ordering (`next > start`) guarantees each elementary cycle is found once
            // starting at its lexicographically smallest node.
            in_path.insert(next.clone());
            stack.push(next.clone());
            dfs_cycles(start, next, adj, stack, in_path, found);
            stack.pop();
            in_path.remove(next);
        }
    }
}

/// Render a `FastfileCallGraph` as deterministic Graphviz DOT (`digraph fastlane_lanes`).
pub fn format_call_graph_dot(graph: &FastfileCallGraph) -> String {
    let mut out = String::new();
    out.push_str("digraph fastlane_lanes {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [fontname=\"Helvetica\", fontsize=11];\n");
    out.push_str("  edge [fontname=\"Helvetica\", fontsize=10];\n");

    // Precompute cycle edges for highlighting
    let mut cycle_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for cycle in &graph.cycles {
        for pair in cycle.windows(2) {
            if let (Some(a), Some(b)) = (pair.first(), pair.get(1)) {
                cycle_edges.insert((a.clone(), b.clone()));
            }
        }
    }

    // Group nodes by platform (None = top-level)
    let mut top_level: Vec<&CallGraphNode> = Vec::new();
    let mut by_platform: BTreeMap<&str, Vec<&CallGraphNode>> = BTreeMap::new();
    for node in &graph.nodes {
        match node.platform.as_deref() {
            Some(p) => by_platform.entry(p).or_default().push(node),
            None => top_level.push(node),
        }
    }

    for node in top_level {
        out.push_str("  ");
        out.push_str(&render_dot_node(node));
        out.push('\n');
    }

    for (platform, pnodes) in by_platform {
        let cluster_id: String = platform
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        out.push_str(&format!(
            "  subgraph cluster_{cluster_id} {{\n    label=\"platform :{}\";\n    style=rounded;\n    color=\"#90a4ae\";\n",
            escape_dot(platform)
        ));
        for node in pnodes {
            out.push_str("    ");
            out.push_str(&render_dot_node(node));
            out.push('\n');
        }
        out.push_str("  }\n");
    }

    for edge in &graph.edges {
        let is_cycle_edge = cycle_edges.contains(&(edge.from.clone(), edge.to.clone()));
        let mut attrs = Vec::new();
        if edge.conditional {
            attrs.push("style=dashed".to_string());
            attrs.push("label=\"if\"".to_string());
        }
        if is_cycle_edge {
            attrs.push("color=\"#c62828\"".to_string());
            attrs.push("penwidth=2".to_string());
        }
        if attrs.is_empty() {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\";\n",
                escape_dot(&edge.from),
                escape_dot(&edge.to)
            ));
        } else {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [{}];\n",
                escape_dot(&edge.from),
                escape_dot(&edge.to),
                attrs.join(", ")
            ));
        }
    }

    out.push_str("}\n");
    out
}

fn render_dot_node(node: &CallGraphNode) -> String {
    let label = if node.is_private {
        format!("private_lane :{}", node.lane)
    } else {
        format!("lane :{}", node.lane)
    };
    let (style, fill, border, font) = if node.is_private && !node.reachable_from_public {
        ("dashed,filled", "#ffebee", "#c62828", "#c62828")
    } else if node.is_private {
        ("dashed,filled", "#e3f2fd", "#1565c0", "#0d47a1")
    } else {
        ("rounded,filled", "#e8f5e9", "#2e7d32", "#1b5e20")
    };
    format!(
        "\"{}\" [label=\"{}\", shape=box, style=\"{style}\", fillcolor=\"{fill}\", color=\"{border}\", fontcolor=\"{font}\"];",
        escape_dot(&node.id),
        escape_dot(&label)
    )
}

fn escape_dot(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}
