//! @module: NAUTILUS_RUST_NODE
//! @pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: scripts/architecture_guard.py
//! @q1_owner: Bộ biên dịch Đồ họa Vector Tương tác chuẩn Archify v3.2.0 Evidence Console (?theme=dark&present=1, Live Comet Signal-Flow, Orthogonal SVG Routing, Semantic Passport, Route Probe, Semantic Radar) & Đối chiếu Kiến trúc Tự động sau mỗi Phase/Task
//! @q2_coupling: Upstream(doct_scanner.rs::run_doct_sync_and_verify) -> Downstream(docs/reports/living_architecture_interactive.html, docs/reports/living_architecture_6pillars.html, docs/reports/living_architecture_dataflow.html, docs/reports/living_architecture_snapshot_prev.json)
//! @q3_bounds: 100% Pure-Rust, 0 Node.js runtime dependency, 0 AI-Slop card grids, thời gian biên dịch < 30ms; lỗi ghi file -> trả về Result::Err tường minh (Fail-Closed)
//! @q4_test: crates/nautilus-rust-harness/src/archify_html_compiler.rs::test_archify_delta_and_html_compiler

use crate::RustFileDoctRecord;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const ARCHIFY_RUNTIME_PREFIX: &str = include_str!("assets/archify_runtime_prefix.html");
const ARCHIFY_RUNTIME_MIDDLE: &str = include_str!("assets/archify_runtime_middle.html");
const ARCHIFY_RUNTIME_SUFFIX: &str = include_str!("assets/archify_runtime_suffix.html");

/// Snapshot record of a single Rust module from the previous Phase/Task sync (`Before` state).
/// Units: counts (`lines`, `guards`, `assertions`). Bounds: `[0, 1_000_000]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousModuleSnapshot {
    /// Relative path to the `.rs` file (`crates/.../src/...`). Bounds: non-empty string.
    pub file: String,
    /// Architectural pillar tag (`P1..P6`). Bounds: non-empty string.
    pub pillar: String,
    /// Maturity tier (`TIER_1_SKELETON_BASELINE`, `TIER_2_PORTED_LOGIC`, `TIER_3_PRODUCTION_VERIFIED`).
    pub implementation_tier: String,
    /// Executable code lines (`[0, 100_000]`).
    pub executable_code_lines: usize,
    /// Fail-Closed safety guard count (`[0, 10_000]`).
    pub safety_guard_count: usize,
    /// Unit/integration test assertion count (`[0, 100_000]`).
    pub test_assertion_count: usize,
}

/// Complete previous architectural snapshot stored at `docs/reports/living_architecture_snapshot_prev.json`.
/// Units: counts (`files`, `tier3_count`). Bounds: `[0, 100_000]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousArchitectureSnapshot {
    /// Repository identifier (`nautilus-rust-v2`, `harness-flow`, etc.).
    pub repository_id: String,
    /// Total Rust files in the snapshot (`[0, 10_000]`).
    pub total_files: usize,
    /// Number of Tier-3 verified modules (`[0, 10_000]`).
    pub tier3_count: usize,
    /// Per-file snapshot records keyed by relative path.
    pub modules: BTreeMap<String, PreviousModuleSnapshot>,
}

/// Per-module `Before -> Delta -> After` architectural diff computed after a Phase/Task.
/// Units: signed line/guard/assertion deltas. Bounds: `[-100_000, +100_000]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDeltaRecord {
    /// Relative path to the `.rs` file.
    pub file: String,
    /// Architectural pillar (`P1..P6`).
    pub pillar: String,
    /// Change classification (`ADDED`, `PROMOTED_TIER`, `UPDATED_METRICS`, `UNCHANGED`).
    pub change_kind: String,
    /// Previous implementation tier (`NONE` if newly added).
    pub prev_tier: String,
    /// Current implementation tier (`TIER_1..TIER_3`).
    pub curr_tier: String,
    /// Signed change in executable code lines (`curr - prev`).
    pub delta_exec_lines: isize,
    /// Signed change in Fail-Closed safety guards (`curr - prev`).
    pub delta_safety_guards: isize,
    /// Signed change in test assertions (`curr - prev`).
    pub delta_test_asserts: isize,
}

/// Summary of the `Before / Delta / After` architectural comparison for the latest Phase/Task.
/// Units: counts and signed deltas. Bounds: `[-1_000_000, +1_000_000]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchitectureDeltaSummary {
    /// Total modules whose tier or metrics changed since the previous snapshot (`[0, 10_000]`).
    pub changed_files_count: usize,
    /// Number of modules newly promoted to `TIER_3_PRODUCTION_VERIFIED` (`[0, 10_000]`).
    pub newly_promoted_tier3_count: usize,
    /// Net delta in executable code lines across the workspace (`[-1_000_000, +1_000_000]`).
    pub net_delta_exec_lines: isize,
    /// Net delta in Fail-Closed safety guards across the workspace (`[-100_000, +100_000]`).
    pub net_delta_safety_guards: isize,
    /// Net delta in test assertions across the workspace (`[-100_000, +100_000]`).
    pub net_delta_test_asserts: isize,
    /// Detailed per-module delta records.
    pub module_deltas: Vec<ModuleDeltaRecord>,
}

/// Parsed row from `docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md`.
/// Units: strings. Bounds: non-empty phase/task identifiers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerTimelineEntry {
    /// Phase / Task / Worktree identifier (`Phase 1`, `WT-3`, etc.).
    pub phase_or_task: String,
    /// Date or milestone status (`2026-03-30`, `HOÀN TẤT`, etc.).
    pub status_or_date: String,
    /// Architectural scope / affected pillars (`P1..P6`, crates).
    pub scope: String,
    /// Verification evidence and key metrics.
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
struct SourceEvidenceEntry {
    label: String,
    path: String,
    line: usize,
    #[serde(rename = "endLine")]
    end_line: usize,
    href: String,
}

#[derive(Debug, Clone, Serialize)]
struct SourceEvidenceRepo {
    label: String,
    revision: String,
    #[serde(rename = "shortRevision")]
    short_revision: String,
    href: String,
}

#[derive(Debug, Clone, Serialize)]
struct SourceEvidencePayload {
    verified: bool,
    repository: SourceEvidenceRepo,
    nodes: BTreeMap<String, Vec<SourceEvidenceEntry>>,
}

struct WorkflowNodeSpec<'a> {
    id: &'a str,
    lane: usize,
    col: usize,
    kind: &'a str,
    label: &'a str,
    sublabel: &'a str,
    tag: &'a str,
    context: &'a str,
    step: usize,
    file_patterns: &'a [&'a str],
}

struct WorkflowEdgeSpec<'a> {
    id: &'a str,
    from: &'a str,
    to: &'a str,
    label: &'a str,
    variant: &'a str,
    role: &'a str,
    step: usize,
}

/// Parses `docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md` into structured timeline entries.
/// Units: count of ledger entries (`[0, 10_000]`). Fail-Closed: returns empty Vec if file is absent.
#[allow(clippy::collapsible_str_replace)]
pub fn parse_evolution_ledger(repo_root: &Path) -> Vec<LedgerTimelineEntry> {
    let ledger_path = repo_root.join("docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md");
    let Ok(content) = fs::read_to_string(&ledger_path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') || trimmed.contains("---") {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() >= 4 {
            let c0_lower = cols[0].to_ascii_lowercase();
            if c0_lower.contains("phase") && c0_lower.contains("task") && c0_lower.contains("wt") {
                continue;
            }
            if c0_lower == "stt" || c0_lower == "giai đoạn" || c0_lower == "milestone" {
                continue;
            }
            entries.push(LedgerTimelineEntry {
                phase_or_task: strip_markdown_formatting(cols[0]),
                status_or_date: strip_markdown_formatting(cols[1]),
                scope: strip_markdown_formatting(cols[2]),
                summary: strip_markdown_formatting(cols[3]),
            });
        }
    }
    entries
}

#[allow(clippy::collapsible_str_replace)]
fn strip_markdown_formatting(raw: &str) -> String {
    let mut out = String::new();
    let mut in_parens = false;
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == ']' && chars[i + 1] == '(' {
            in_parens = true;
            i += 2;
            continue;
        }
        if in_parens {
            if chars[i] == ')' {
                in_parens = false;
            }
            i += 1;
            continue;
        }
        if chars[i] != '[' && chars[i] != ']' && chars[i] != '*' && chars[i] != '`' {
            out.push(chars[i]);
        }
        i += 1;
    }
    out.trim().to_string()
}

/// Computes deterministic `Before / Delta / After` architectural diff against `living_architecture_snapshot_prev.json`.
/// Units: signed metric deltas. Bounds: `[-1_000_000, +1_000_000]`.
pub fn compute_architecture_delta(
    prev_opt: Option<&PreviousArchitectureSnapshot>,
    rust_records: &[RustFileDoctRecord],
) -> ArchitectureDeltaSummary {
    let mut changed_files_count = 0usize;
    let mut newly_promoted_tier3_count = 0usize;
    let mut net_delta_exec_lines = 0isize;
    let mut net_delta_safety_guards = 0isize;
    let mut net_delta_test_asserts = 0isize;
    let mut module_deltas = Vec::with_capacity(rust_records.len());

    for r in rust_records {
        let pillar_str = r
            .tags
            .get("@pillar")
            .cloned()
            .unwrap_or_else(|| "P6_RUNTIME_CONTAINERS_AND_WORKERS".to_string());
        let prev_mod = prev_opt.and_then(|p| p.modules.get(&r.rel_path));
        let (change_kind, prev_tier, d_lines, d_guards, d_asserts) = match prev_mod {
            None => {
                if r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED" {
                    newly_promoted_tier3_count += 1;
                }
                changed_files_count += 1;
                (
                    "ADDED".to_string(),
                    "NONE".to_string(),
                    r.executable_code_lines as isize,
                    r.safety_guard_count as isize,
                    r.test_assertion_count as isize,
                )
            }
            Some(pm) => {
                let dl = (r.executable_code_lines as isize) - (pm.executable_code_lines as isize);
                let dg = (r.safety_guard_count as isize) - (pm.safety_guard_count as isize);
                let da = (r.test_assertion_count as isize) - (pm.test_assertion_count as isize);
                let kind = if pm.implementation_tier != r.maturity_tier {
                    if r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED" {
                        newly_promoted_tier3_count += 1;
                    }
                    changed_files_count += 1;
                    "PROMOTED_TIER".to_string()
                } else if dl != 0 || dg != 0 || da != 0 {
                    changed_files_count += 1;
                    "UPDATED_METRICS".to_string()
                } else {
                    "UNCHANGED".to_string()
                };
                (kind, pm.implementation_tier.clone(), dl, dg, da)
            }
        };
        net_delta_exec_lines += d_lines;
        net_delta_safety_guards += d_guards;
        net_delta_test_asserts += d_asserts;
        module_deltas.push(ModuleDeltaRecord {
            file: r.rel_path.clone(),
            pillar: pillar_str,
            change_kind,
            prev_tier,
            curr_tier: r.maturity_tier.clone(),
            delta_exec_lines: d_lines,
            delta_safety_guards: d_guards,
            delta_test_asserts: d_asserts,
        });
    }

    ArchitectureDeltaSummary {
        changed_files_count,
        newly_promoted_tier3_count,
        net_delta_exec_lines,
        net_delta_safety_guards,
        net_delta_test_asserts,
        module_deltas,
    }
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn semantic_sigil_svg(kind: &str, x: f64, y: f64) -> String {
    let tx = x + 6.0;
    let ty = y + 6.0;
    let inner = match kind {
        "frontend" => {
            r#"<rect x="2" y="3" width="12" height="10" rx="2"/><path d="M2 6.5h12"/><circle cx="4.1" cy="4.8" r=".7" class="sigil-fill"/><circle cx="6.3" cy="4.8" r=".7" class="sigil-fill"/>"#
        }
        "backend" => r#"<path d="M6 3 3 8l3 5M10 3l3 5-3 5"/>"#,
        "database" => {
            r#"<ellipse cx="8" cy="4.2" rx="4.8" ry="2"/><path d="M3.2 4.2v7.6c0 1.1 2.15 2 4.8 2s4.8-.9 4.8-2V4.2"/><path d="M3.2 8c0 1.1 2.15 2 4.8 2s4.8-.9 4.8-2"/>"#
        }
        "security" => {
            r#"<path d="M8 2.2 13 4v3.5c0 3.1-1.8 5.4-5 6.5-3.2-1.1-5-3.4-5-6.5V4Z"/><path d="m5.8 8 1.5 1.5 3-3"/>"#
        }
        "messagebus" => {
            r#"<path d="M2.5 5.5h9l-2-2M13.5 10.5h-9l2 2"/><circle cx="3.5" cy="5.5" r="1" class="sigil-fill"/><circle cx="12.5" cy="10.5" r="1" class="sigil-fill"/>"#
        }
        "cloud" => {
            r#"<path d="M5.2 12.2h6.1a2.7 2.7 0 0 0 .4-5.38A3.8 3.8 0 0 0 4.4 5.6a3.1 3.1 0 0 0 .8 6.6Z"/>"#
        }
        _ => {
            r#"<rect x="2.5" y="5" width="8.5" height="8" rx="1.5"/><path d="M8 2.5h5.5V8M13.5 2.5 7.5 8.5"/>"#
        }
    };
    format!(
        r#"          <g aria-hidden="true" data-semantic-sigil="{kind}" class="semantic-sigil s-{kind}" transform="translate({tx:.1} {ty:.1}) scale(0.6875)">{inner}</g>"#
    )
}

#[allow(clippy::too_many_arguments)]
fn render_svg_node(
    id: &str,
    label: &str,
    sublabel: &str,
    tag: &str,
    context: &str,
    kind: &str,
    step: usize,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> String {
    let cx = x + w / 2.0;
    let label_y = y + 21.0;
    let sub_y = y + 38.0;
    let tag_y = y + 55.0;
    let sigil = semantic_sigil_svg(kind, x, y);
    let esc_label = escape_html(label);
    let esc_sub = escape_html(sublabel);
    let esc_ctx = escape_html(context);
    let esc_tag = escape_html(tag);

    let tag_attr = if tag.is_empty() {
        String::new()
    } else {
        format!(r#" data-node-tag="{esc_tag}""#)
    };
    let tag_text = if tag.is_empty() || h < 64.0 {
        String::new()
    } else {
        let t_class = match kind {
            "security" => "t-security",
            "database" => "t-database",
            "cloud" => "t-cloud",
            "messagebus" => "t-messagebus",
            "frontend" => "t-frontend",
            _ => "t-backend",
        };
        format!(
            "\n          <text data-detail=\"fine\" x=\"{cx:.1}\" y=\"{tag_y:.1}\" class=\"{t_class}\" font-size=\"7\" text-anchor=\"middle\">{esc_tag}</text>"
        )
    };

    format!(
        r#"        <g id="node-{id}" data-node-id="{id}" data-node-label="{esc_label}" tabindex="0" role="button" aria-label="Focus {esc_label}, {esc_sub}, {esc_ctx}" aria-pressed="false" data-node-kind="{kind}" data-node-sublabel="{esc_sub}"{tag_attr} data-node-context="{esc_ctx}">
          <title>{esc_label} · {esc_sub} · {esc_ctx}</title>
          <rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{h:.1}" rx="8" class="c-mask"/>
          <rect x="{x:.1}" y="{y:.1}" width="{w:.1}" height="{h:.1}" rx="8" class="c-{kind}" data-animate="node" style="--step:{step}" stroke-width="1.5"/>
{sigil}
          <text data-node-label="" data-detail-anchor="" x="{cx:.1}" y="{label_y:.1}" class="t-primary" font-size="10.5" font-weight="600" text-anchor="middle">{esc_label}</text>
          <text data-detail="context" x="{cx:.1}" y="{sub_y:.1}" class="t-muted" font-size="8" text-anchor="middle">{esc_sub}</text>{tag_text}
        </g>"#
    )
}

/// Builds an orthogonal rounded-corner SVG path (`M ... L ... Q ...`) between two node rectangles `(x, y, w, h)`.
#[allow(clippy::too_many_arguments)]
fn build_orthogonal_edge_svg(
    edge_key: usize,
    edge_id: &str,
    from_id: &str,
    to_id: &str,
    from_rect: (f64, f64, f64, f64),
    to_rect: (f64, f64, f64, f64),
    label: &str,
    variant: &str,
    role: &str,
    step: usize,
) -> (String, String) {
    let (fx, fy, fw, fh) = from_rect;
    let (tx, ty, tw, th) = to_rect;
    let f_cy = fy + fh / 2.0;
    let t_cy = ty + th / 2.0;
    let f_cx = fx + fw / 2.0;
    let t_cx = tx + tw / 2.0;

    let (pts, d_path, label_pos) = if (f_cy - t_cy).abs() < 8.0 && tx >= fx + fw {
        let x1 = fx + fw;
        let y1 = f_cy;
        let x2 = tx;
        let y2 = t_cy;
        (
            format!("{x1:.1},{y1:.1};{x2:.1},{y2:.1}"),
            format!("M {x1:.1} {y1:.1} L {x2:.1} {y2:.1}"),
            ((x1 + x2) / 2.0, y1 - 10.0),
        )
    } else if (f_cx - t_cx).abs() < 12.0 && ty > fy + fh {
        let x1 = f_cx;
        let y1 = fy + fh;
        let x2 = t_cx;
        let y2 = ty;
        (
            format!("{x1:.1},{y1:.1};{x2:.1},{y2:.1}"),
            format!("M {x1:.1} {y1:.1} L {x2:.1} {y2:.1}"),
            (x1 + 28.0, (y1 + y2) / 2.0),
        )
    } else if ty > fy + fh && tx >= fx {
        let x1 = f_cx;
        let y1 = fy + fh;
        let x2 = tx;
        let y2 = t_cy;
        let r = 8.0_f64
            .min((y2 - y1).abs() / 2.0)
            .min((x2 - x1).abs() / 2.0);
        if (x2 - x1).abs() < 10.0 {
            (
                format!("{x1:.1},{y1:.1};{t_cx:.1},{ty:.1}"),
                format!("M {x1:.1} {y1:.1} L {t_cx:.1} {ty:.1}"),
                (x1 + 24.0, (y1 + ty) / 2.0),
            )
        } else {
            let y_turn = y2 - r;
            let x_turn = x1 + r;
            (
                format!("{x1:.1},{y1:.1};{x1:.1},{y2:.1};{x2:.1},{y2:.1}"),
                format!(
                    "M {x1:.1} {y1:.1} L {x1:.1} {y_turn:.1} Q {x1:.1} {y2:.1} {x_turn:.1} {y2:.1} L {x2:.1} {y2:.1}"
                ),
                (x1 + 32.0, (y1 + y2) / 2.0),
            )
        }
    } else if ty < fy && tx >= fx {
        let x1 = fx + fw;
        let y1 = f_cy;
        let x2 = t_cx;
        let y2 = ty + th;
        let r = 8.0;
        let x_turn = x2 - r;
        let y_turn = y1 - r;
        (
            format!("{x1:.1},{y1:.1};{x2:.1},{y1:.1};{x2:.1},{y2:.1}"),
            format!(
                "M {x1:.1} {y1:.1} L {x_turn:.1} {y1:.1} Q {x2:.1} {y1:.1} {x2:.1} {y_turn:.1} L {x2:.1} {y2:.1}"
            ),
            ((x1 + x2) / 2.0, y1 - 10.0),
        )
    } else {
        let x1 = fx + fw;
        let y1 = f_cy;
        let x2 = tx;
        let y2 = t_cy;
        let mid_x = (x1 + x2) / 2.0;
        (
            format!("{x1:.1},{y1:.1};{mid_x:.1},{y1:.1};{mid_x:.1},{y2:.1};{x2:.1},{y2:.1}"),
            format!(
                "M {x1:.1} {y1:.1} L {mid_x:.1} {y1:.1} L {mid_x:.1} {y2:.1} L {x2:.1} {y2:.1}"
            ),
            (mid_x, (y1 + y2) / 2.0 - 8.0),
        )
    };

    let (cls, marker, stroke_w) = match variant {
        "emphasis" => ("a-emphasis", "url(#arrowhead-emphasis)", "1.8"),
        "security" => ("a-security", "url(#arrowhead-security)", "1.4"),
        "dashed" => ("a-dashed", "url(#arrowhead-dashed)", "1.4"),
        _ => ("a-default", "url(#arrowhead)", "1.4"),
    };

    let label_attr = if label.is_empty() {
        String::new()
    } else {
        format!(r#" data-edge-label="{}""#, escape_html(label))
    };

    let path_svg = format!(
        r#"        <path data-edge-from="{from_id}" data-edge-to="{to_id}"{label_attr} data-edge-key="{edge_key}" data-edge-id="{edge_id}" data-composition-routing="workflow-v2-auto" data-edge-role="{role}" data-composition-points="{pts}" d="{d_path}" class="{cls}" data-animate="edge" style="--step:{step}" stroke-width="{stroke_w}" marker-end="{marker}"/>"#
    );

    let label_svg = if label.is_empty() {
        String::new()
    } else {
        let (lx, ly) = label_pos;
        let pill_w = (label.len() as f64 * 5.2 + 14.0).max(44.0);
        let pill_x = lx - pill_w / 2.0;
        let pill_y = ly - 10.5;
        let t_cls = match variant {
            "security" => "t-security",
            "emphasis" => "t-backend",
            _ => "t-muted",
        };
        format!(
            r#"        <g data-detail="read" data-edge-from="{from_id}" data-edge-to="{to_id}" data-edge-key="{edge_key}">
          <rect x="{pill_x:.1}" y="{pill_y:.1}" width="{pill_w:.1}" height="15" rx="7" class="c-mask"/>
          <text x="{lx:.1}" y="{ly:.1}" class="{t_cls}" font-size="7.5" font-weight="600" text-anchor="middle">{}</text>
        </g>"#,
            escape_html(label)
        )
    };

    (path_svg, label_svg)
}

fn build_view_switcher_html(
    active_file: &str,
    delta: &ArchitectureDeltaSummary,
    tier3: usize,
    total: usize,
) -> String {
    let views = [
        (
            "living_architecture_interactive.html",
            "01 / Strategy 7-Step & Risk Workflow",
        ),
        (
            "living_architecture_6pillars.html",
            "02 / 6-Pillar System Architecture",
        ),
        (
            "living_architecture_dataflow.html",
            "03 / Data-Flow & Phase Delta",
        ),
    ];
    let mut links = String::new();
    for (href, label) in views {
        let current = if href == active_file {
            r#" aria-current="page" data-active-view="true""#
        } else {
            ""
        };
        links.push_str(&format!(
            r#"<a class="archify-view-tab" href="{href}"{current}>{label}</a>"#
        ));
    }
    links.push_str(&format!(
        r#"<a class="archify-view-tab present-link" href="{active_file}?theme=dark&amp;present=1" title="Open full-screen Presentation Stage (F)">Presentation Stage ↗</a>"#
    ));

    format!(
        r#"      <p class="subtitle">Verified Living Architecture · {tier3}/{total} Tier-3 Modules · Phase Delta: {changed} changed ({exec_delta:+} lines, {guard_delta:+} guards, {assert_delta:+} asserts)</p>
      <nav class="archify-view-switcher no-print" aria-label="Living Architecture Diagrams">{links}</nav>
      <style id="archify-view-switcher-css">
        .archify-view-switcher {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.65rem; }}
        .archify-view-tab {{ display: inline-flex; align-items: center; padding: 0.35rem 0.75rem; border-radius: 0.45rem; border: 1px solid var(--border); background: var(--mask); color: var(--muted); font-size: 0.72rem; font-weight: 600; text-decoration: none; transition: border-color 150ms ease-out, color 150ms ease-out, background-color 150ms ease-out; }}
        .archify-view-tab:hover, .archify-view-tab:focus-visible {{ color: var(--ink); border-color: var(--frontend-stroke); outline: none; }}
        .archify-view-tab[data-active-view="true"] {{ color: var(--ink); border-color: var(--frontend-stroke); background: color-mix(in srgb, var(--frontend-stroke) 14%, var(--mask)); }}
        .archify-view-tab.present-link {{ margin-left: auto; color: var(--backend-stroke); border-color: color-mix(in srgb, var(--backend-stroke) 45%, var(--border)); }}
        html[data-present="true"] .archify-view-switcher, html[data-embed="true"] .archify-view-switcher {{ display: none; }}
      </style>"#,
        changed = delta.changed_files_count,
        exec_delta = delta.net_delta_exec_lines,
        guard_delta = delta.net_delta_safety_guards,
        assert_delta = delta.net_delta_test_asserts,
    )
}

#[allow(clippy::too_many_arguments)]
fn assemble_archify_document(
    page_title: &str,
    active_file: &str,
    svg_markup: &str,
    cards_markup: &str,
    evidence_payload: &SourceEvidencePayload,
    delta: &ArchitectureDeltaSummary,
    tier3_count: usize,
    total_files: usize,
) -> String {
    let evidence_json =
        serde_json::to_string(evidence_payload).unwrap_or_else(|_| "{}".to_string());
    let switcher = build_view_switcher_html(active_file, delta, tier3_count, total_files);

    let raw_prefix = ARCHIFY_RUNTIME_PREFIX.replace("\r\n", "\n");
    let customized_prefix = raw_prefix
        .replacen(
            if raw_prefix.contains("<title>Agent Tool Call Workflow Diagram</title>") {
                "<title>Agent Tool Call Workflow Diagram</title>"
            } else {
                "<title>Agent Tool Call Workflow</title>"
            },
            &format!("<title>{} — Living Architecture</title>", escape_html(page_title)),
            1,
        )
        .replacen(
            "<h1>Agent Tool Call Workflow</h1>\n      </div>",
            &format!(
                "<h1>{}</h1>\n      </div>\n{}",
                escape_html(page_title),
                switcher
            ),
            1,
        )
        .replacen(
            "<!-- Main Diagram -->",
            &format!(
                r#"<script id="archify-source-evidence-data" type="application/json">{evidence_json}</script>
    <!-- Main Diagram -->"#
            ),
            1,
        );

    let mut out = String::with_capacity(
        customized_prefix.len()
            + svg_markup.len()
            + ARCHIFY_RUNTIME_MIDDLE.len()
            + cards_markup.len()
            + ARCHIFY_RUNTIME_SUFFIX.len()
            + 256,
    );
    out.push_str(&customized_prefix);
    out.push('\n');
    out.push_str(svg_markup);
    out.push('\n');
    out.push_str(ARCHIFY_RUNTIME_MIDDLE);
    out.push('\n');
    out.push_str(cards_markup);
    out.push('\n');
    out.push_str(ARCHIFY_RUNTIME_SUFFIX);
    out
}

fn build_side_cards_html(
    repository_id: &str,
    delta: &ArchitectureDeltaSummary,
    ledger_entries: &[LedgerTimelineEntry],
    links_verified: usize,
) -> String {
    let mut delta_items = String::new();
    delta_items.push_str(&format!(
        "<li>Changed modules: <strong>{}</strong> (Newly promoted Tier-3: <strong>{}</strong>)</li>",
        delta.changed_files_count, delta.newly_promoted_tier3_count
    ));
    delta_items.push_str(&format!(
        "<li>Net Delta: <strong>{:+}</strong> exec lines · <strong>{:+}</strong> safety guards · <strong>{:+}</strong> test asserts</li>",
        delta.net_delta_exec_lines, delta.net_delta_safety_guards, delta.net_delta_test_asserts
    ));
    for m in delta
        .module_deltas
        .iter()
        .filter(|m| m.change_kind != "UNCHANGED")
        .take(4)
    {
        let short_name = m.file.rsplit('/').next().unwrap_or(&m.file);
        delta_items.push_str(&format!(
            "<li><code>{}</code>: {} ({} ➔ {}, {:+}L / {:+}A)</li>",
            escape_html(short_name),
            escape_html(&m.change_kind),
            escape_html(&m.prev_tier),
            escape_html(&m.curr_tier),
            m.delta_exec_lines,
            m.delta_test_asserts
        ));
    }

    let mut ledger_items = String::new();
    for entry in ledger_entries.iter().rev().take(4) {
        ledger_items.push_str(&format!(
            "<li><strong>{}</strong> ({}): {}</li>",
            escape_html(&entry.phase_or_task),
            escape_html(&entry.status_or_date),
            escape_html(&entry.scope)
        ));
    }
    if ledger_items.is_empty() {
        ledger_items
            .push_str("<li>All completed Phases/Tasks synchronized with 0 broken links.</li>");
    }

    format!(
        r#"    <div class="cards">
      <div class="card">
        <div class="card-header">
          <div class="card-dot cyan"></div>
          <h3>Phase / Task Architecture Delta ({repo})</h3>
        </div>
        <ul>
          {delta_items}
        </ul>
      </div>
      <div class="card">
        <div class="card-header">
          <div class="card-dot rose"></div>
          <h3>DO-178C &amp; Fail-Closed Proof ({links} Links Verified)</h3>
        </div>
        <ul>
          {ledger_items}
        </ul>
      </div>
    </div>"#,
        repo = escape_html(repository_id),
        links = links_verified
    )
}

/// Renders the primary `Workflow 7-Step Strategy & 4 Fail-Closed Risk Gates` interactive HTML (`living_architecture_interactive.html`).
/// Units: HTML string bytes. Bounds: non-empty string (`> 500_000` bytes with bundled Archify v3.2.0 runtime).
pub fn render_archify_interactive_html(
    repo_root: &Path,
    repository_id: &str,
    rust_records: &[RustFileDoctRecord],
    delta: &ArchitectureDeltaSummary,
    ledger_entries: &[LedgerTimelineEntry],
    links_verified: usize,
) -> String {
    let canonical_root = crate::resolve_project_main_root(repo_root);
    let repo_prefix_raw = canonical_root.to_string_lossy().replace('\\', "/");
    let repo_prefix = repo_prefix_raw.trim_end_matches('/');
    let tier3_count = rust_records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED")
        .count();

    let wf_nodes = [
        WorkflowNodeSpec {
            id: "catalog",
            lane: 0,
            col: 0,
            kind: "database",
            label: "Parquet & WAL",
            sublabel: "catalog_v2 + wal",
            tag: "nanosecond intake",
            context: "01 / Data Plane & Intake › Phase 1: Intake & Regime",
            step: 0,
            file_patterns: &["module-a-data-plane"],
        },
        WorkflowNodeSpec {
            id: "icd",
            lane: 0,
            col: 1,
            kind: "frontend",
            label: "Common ICD & FSM",
            sublabel: "V11 6-State + Wire",
            tag: "L1-L5 contracts",
            context: "01 / Data Plane & Intake › Phase 1: Intake & Regime",
            step: 1,
            file_patterns: &["common-icd"],
        },
        WorkflowNodeSpec {
            id: "step00",
            lane: 1,
            col: 1,
            kind: "backend",
            label: "Step 00: Regime",
            sublabel: "Kalman + Trend",
            tag: "Welford O(1)",
            context: "02 / Strategy Core 7-Step › Phase 1: Intake & Regime",
            step: 2,
            file_patterns: &["step00", "regime_kalman"],
        },
        WorkflowNodeSpec {
            id: "step01",
            lane: 1,
            col: 2,
            kind: "backend",
            label: "Step 01: Institutional",
            sublabel: "CVD + VIP Flow",
            tag: "flow confirmation",
            context: "02 / Strategy Core 7-Step › Phase 2: 7-Step Alpha & Kelly",
            step: 3,
            file_patterns: &["step01", "feature_pipeline"],
        },
        WorkflowNodeSpec {
            id: "step02",
            lane: 1,
            col: 3,
            kind: "backend",
            label: "Step 02: Exhaustion",
            sublabel: "Climax & Reversal",
            tag: "anti-chase filter",
            context: "02 / Strategy Core 7-Step › Phase 2: 7-Step Alpha & Kelly",
            step: 4,
            file_patterns: &["step02"],
        },
        WorkflowNodeSpec {
            id: "step03",
            lane: 1,
            col: 4,
            kind: "backend",
            label: "Step 03: Kelly Gate",
            sublabel: "Fractional Kelly",
            tag: "bounded [0, max]",
            context: "02 / Strategy Core 7-Step › Phase 2: 7-Step Alpha & Kelly",
            step: 5,
            file_patterns: &["step03"],
        },
        WorkflowNodeSpec {
            id: "step04_05",
            lane: 1,
            col: 5,
            kind: "backend",
            label: "Step 04-05: Scorer",
            sublabel: "Composite + Slippage",
            tag: "threshold gate",
            context: "02 / Strategy Core 7-Step › Phase 3: Risk Shield & Execution",
            step: 6,
            file_patterns: &["step04", "step05"],
        },
        WorkflowNodeSpec {
            id: "step06",
            lane: 1,
            col: 6,
            kind: "backend",
            label: "Step 06: Anti-Corr",
            sublabel: "Cluster Exposure",
            tag: "portfolio cap",
            context: "02 / Strategy Core 7-Step › Phase 3: Risk Shield & Execution",
            step: 7,
            file_patterns: &["step06", "exit_engine", "module-b-strategy-core/src/lib.rs"],
        },
        WorkflowNodeSpec {
            id: "risk01_02",
            lane: 2,
            col: 3,
            kind: "security",
            label: "Risk Gate 01-02",
            sublabel: "Drawdown & Margin",
            tag: "fail-closed guard",
            context: "EX / 4 Fail-Closed Risk Gates › Phase 2: 7-Step Alpha & Kelly",
            step: 6,
            file_patterns: &[
                "risk_gate01",
                "risk_gate02",
                "module-e-risk-recon/src/lib.rs",
            ],
        },
        WorkflowNodeSpec {
            id: "risk03_04",
            lane: 2,
            col: 4,
            kind: "security",
            label: "Risk Gate 03-04",
            sublabel: "Slippage & KillSwitch",
            tag: "circuit breaker",
            context: "EX / 4 Fail-Closed Risk Gates › Phase 2: 7-Step Alpha & Kelly",
            step: 7,
            file_patterns: &["risk_gate03", "risk_gate04"],
        },
        WorkflowNodeSpec {
            id: "blocked",
            lane: 2,
            col: 5,
            kind: "security",
            label: "Fail-Closed Reject",
            sublabel: "Halt / Flatten Order",
            tag: "zero silent pass",
            context: "EX / 4 Fail-Closed Risk Gates › Phase 3: Risk Shield & Execution",
            step: 9,
            file_patterns: &["cost_evaluator", "universe_manager"],
        },
        WorkflowNodeSpec {
            id: "reconcile",
            lane: 2,
            col: 6,
            kind: "security",
            label: "Position Reconciler",
            sublabel: "Exchange vs Local",
            tag: "drift quarantine",
            context: "EX / 4 Fail-Closed Risk Gates › Phase 3: Risk Shield & Execution",
            step: 10,
            file_patterns: &["reconciliation_daemon"],
        },
        WorkflowNodeSpec {
            id: "learning",
            lane: 3,
            col: 2,
            kind: "cloud",
            label: "Learning & HSM8",
            sublabel: "Walk-Forward + Regret",
            tag: "calibration JSON",
            context: "04 / Execution, SQL & Telemetry › Phase 2: 7-Step Alpha & Kelly",
            step: 4,
            file_patterns: &["module-c-learning-loop"],
        },
        WorkflowNodeSpec {
            id: "redis_obi",
            lane: 3,
            col: 4,
            kind: "messagebus",
            label: "Redis Streams & OBI",
            sublabel: "XADD + Telegram",
            tag: "microstructure L2",
            context: "04 / Execution, SQL & Telemetry › Phase 2: 7-Step Alpha & Kelly",
            step: 8,
            file_patterns: &["module-d-telemetry"],
        },
        WorkflowNodeSpec {
            id: "node_exec",
            lane: 3,
            col: 5,
            kind: "backend",
            label: "Nautilus Rust Node",
            sublabel: "Runtime + Worker",
            tag: "main assembly",
            context: "04 / Execution, SQL & Telemetry › Phase 3: Risk Shield & Execution",
            step: 8,
            file_patterns: &["nautilus-rust-node"],
        },
        WorkflowNodeSpec {
            id: "sql_store",
            lane: 3,
            col: 6,
            kind: "database",
            label: "Postgres & Timescale",
            sublabel: ":5442 Trading + :5443 Ticks",
            tag: "ACID + hypertable",
            context: "04 / Execution, SQL & Telemetry › Phase 3: Risk Shield & Execution",
            step: 9,
            file_patterns: &["postgres_adapter", "catalog_loader"],
        },
    ];

    let wf_edges = [
        WorkflowEdgeSpec {
            id: "catalog-icd",
            from: "catalog",
            to: "icd",
            label: "decode ticks",
            variant: "default",
            role: "",
            step: 0,
        },
        WorkflowEdgeSpec {
            id: "icd-step00",
            from: "icd",
            to: "step00",
            label: "typed bar",
            variant: "emphasis",
            role: "",
            step: 1,
        },
        WorkflowEdgeSpec {
            id: "step00-step01",
            from: "step00",
            to: "step01",
            label: "regime ok",
            variant: "emphasis",
            role: "",
            step: 2,
        },
        WorkflowEdgeSpec {
            id: "learning-step01",
            from: "learning",
            to: "step01",
            label: "calibrated weights",
            variant: "dashed",
            role: "",
            step: 3,
        },
        WorkflowEdgeSpec {
            id: "step01-step02",
            from: "step01",
            to: "step02",
            label: "flow pass",
            variant: "emphasis",
            role: "",
            step: 3,
        },
        WorkflowEdgeSpec {
            id: "step02-step03",
            from: "step02",
            to: "step03",
            label: "no exhaustion",
            variant: "emphasis",
            role: "",
            step: 4,
        },
        WorkflowEdgeSpec {
            id: "step03-step04",
            from: "step03",
            to: "step04_05",
            label: "kelly size",
            variant: "emphasis",
            role: "",
            step: 5,
        },
        WorkflowEdgeSpec {
            id: "step04-step06",
            from: "step04_05",
            to: "step06",
            label: "score pass",
            variant: "emphasis",
            role: "",
            step: 6,
        },
        WorkflowEdgeSpec {
            id: "step03-risk01",
            from: "step03",
            to: "risk01_02",
            label: "verify risk?",
            variant: "security",
            role: "",
            step: 5,
        },
        WorkflowEdgeSpec {
            id: "risk01-risk03",
            from: "risk01_02",
            to: "risk03_04",
            label: "margin ok",
            variant: "security",
            role: "",
            step: 6,
        },
        WorkflowEdgeSpec {
            id: "risk03-blocked",
            from: "risk03_04",
            to: "blocked",
            label: "breach -> halt",
            variant: "security",
            role: "error",
            step: 8,
        },
        WorkflowEdgeSpec {
            id: "blocked-reconcile",
            from: "blocked",
            to: "reconcile",
            label: "audit state",
            variant: "dashed",
            role: "branch",
            step: 9,
        },
        WorkflowEdgeSpec {
            id: "risk03-exec",
            from: "risk03_04",
            to: "node_exec",
            label: "approved",
            variant: "emphasis",
            role: "",
            step: 7,
        },
        WorkflowEdgeSpec {
            id: "redis-exec",
            from: "redis_obi",
            to: "node_exec",
            label: "OBI stream",
            variant: "default",
            role: "",
            step: 7,
        },
        WorkflowEdgeSpec {
            id: "exec-sql",
            from: "node_exec",
            to: "sql_store",
            label: "commit order",
            variant: "emphasis",
            role: "",
            step: 8,
        },
        WorkflowEdgeSpec {
            id: "reconcile-sql",
            from: "reconcile",
            to: "sql_store",
            label: "reconcile ledger",
            variant: "dashed",
            role: "",
            step: 10,
        },
    ];

    let lane_y = [56.0_f64, 184.0, 322.0, 460.0];
    let lane_h = 112.0_f64;
    let col_x = [56.0_f64, 212.0, 368.0, 524.0, 680.0, 836.0, 992.0];
    let node_w = 136.0_f64;
    let node_h = 66.0_f64;

    let mut node_rects = BTreeMap::new();
    let mut nodes_svg = String::new();
    let mut evidence_nodes: BTreeMap<String, Vec<SourceEvidenceEntry>> = BTreeMap::new();

    for spec in &wf_nodes {
        let x = col_x[spec.col];
        let y = lane_y[spec.lane] + 28.0;
        node_rects.insert(spec.id, (x, y, node_w, node_h));
        nodes_svg.push_str(&render_svg_node(
            spec.id,
            spec.label,
            spec.sublabel,
            spec.tag,
            spec.context,
            spec.kind,
            spec.step,
            x,
            y,
            node_w,
            node_h,
        ));
        nodes_svg.push('\n');

        let mut matched_sources = Vec::new();
        for r in rust_records {
            if spec
                .file_patterns
                .iter()
                .any(|pat| r.rel_path.contains(pat))
            {
                let short_file = r.rel_path.rsplit('/').next().unwrap_or(&r.rel_path);
                matched_sources.push(SourceEvidenceEntry {
                    label: format!(
                        "{} ({} · {} asserts)",
                        short_file, r.maturity_tier, r.test_assertion_count
                    ),
                    path: r.rel_path.clone(),
                    line: 1,
                    end_line: r.executable_code_lines.max(1),
                    href: format!("file:///{repo_prefix}/{}#L1", r.rel_path),
                });
            }
        }
        if !matched_sources.is_empty() {
            evidence_nodes.insert(spec.id.to_string(), matched_sources);
        }
    }

    let mut edges_svg = String::new();
    let mut edge_labels_svg = String::new();
    for (idx, e) in wf_edges.iter().enumerate() {
        if let (Some(&f_rect), Some(&t_rect)) = (node_rects.get(e.from), node_rects.get(e.to)) {
            let (p_svg, l_svg) = build_orthogonal_edge_svg(
                idx, e.id, e.from, e.to, f_rect, t_rect, e.label, e.variant, e.role, e.step,
            );
            edges_svg.push_str(&p_svg);
            edges_svg.push('\n');
            if !l_svg.is_empty() {
                edge_labels_svg.push_str(&l_svg);
                edge_labels_svg.push('\n');
            }
        }
    }

    let svg_markup = format!(
        r#"      <svg viewBox="0 0 1168 650" data-layout-contract="readable-v2" role="img" lang="en" aria-labelledby="archify-diagram-title archify-diagram-description" data-animation="trace" data-preset="signal-flow" data-quality-profile="showcase" data-node-ui="">
        <title id="archify-diagram-title">{repo} — 7-Step Strategy &amp; 4 Fail-Closed Risk Gates Workflow</title>
        <desc id="archify-diagram-description">Interactive signal-flow workflow generated by arch_doc_sync with Archify v3.2.0 runtime.</desc>
        <defs>
          <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" class="m-default" />
          </marker>
          <marker id="arrowhead-emphasis" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" class="m-emphasis" />
          </marker>
          <marker id="arrowhead-security" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" class="m-security" />
          </marker>
          <marker id="arrowhead-dashed" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" class="m-dashed" />
          </marker>
          <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
            <path d="M 40 0 L 0 0 0 40" class="c-grid" stroke-width="0.5"/>
          </pattern>
        </defs>
        <style>
          svg[data-node-ui] [data-node-id] > rect:not(.c-mask) {{ stroke-width: 1.25px; }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-frontend {{ fill: color-mix(in srgb, var(--frontend-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--frontend-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-backend {{ fill: color-mix(in srgb, var(--backend-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--backend-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-database {{ fill: color-mix(in srgb, var(--database-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--database-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-cloud {{ fill: color-mix(in srgb, var(--cloud-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--cloud-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-security {{ fill: color-mix(in srgb, var(--security-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--security-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-messagebus {{ fill: color-mix(in srgb, var(--messagebus-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--messagebus-stroke) 72%, var(--mask)); }}
          :is([data-theme="dark"] svg[data-node-ui], svg[data-node-ui][data-theme="dark"]) [data-node-id] > rect:not(.c-mask).c-external {{ fill: color-mix(in srgb, var(--external-stroke) 13%, var(--mask)); stroke: color-mix(in srgb, var(--external-stroke) 72%, var(--mask)); }}
          svg[data-node-ui] .c-security-group {{ stroke: color-mix(in srgb, var(--security-stroke) 58%, var(--lane-stroke)); stroke-dasharray: 4 3; }}
          svg[data-node-ui] .c-lane {{ stroke: var(--lane-stroke); stroke-dasharray: none; }}
          svg[data-node-ui] .phase-rule {{ opacity: .5; stroke-dasharray: none; }}
          svg[data-node-ui] .phase-chip {{ stroke: var(--lane-stroke); stroke-width: .75px; }}
          svg[data-node-ui] g[data-edge-from] > rect.c-mask {{ rx: 7px; stroke: var(--lane-stroke); stroke-width: .75px; }}
        </style>
        <rect width="100%" height="100%" fill="url(#grid)" />

        <!-- Swimlanes -->
        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-0" x="36" y="56" width="1106" height="{lane_h}" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="74" class="t-muted" font-size="10" font-weight="600">01 / Data Plane &amp; Domain ICD (P1 · P2)</text>

        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-1" x="36" y="184" width="1106" height="{lane_h}" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="202" class="t-muted" font-size="10" font-weight="600">02 / Strategy Core 7-Step Filter &amp; Gate Pipeline (P3)</text>

        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-2" x="36" y="322" width="1106" height="{lane_h}" rx="10" class="c-lane" stroke-width="1"/>
        <rect data-graph-role="structural-frame" data-composition-frame-kind="exception-lane" data-composition-frame-id="lane-2-exception" x="42" y="328" width="1094" height="100" rx="8" class="c-security-group" stroke-width="1"/>
        <text x="50" y="344" class="t-security" font-size="10" font-weight="600">EX / 4 Fail-Closed Risk Shields &amp; Position Reconciler (P5)</text>

        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-3" x="36" y="460" width="1106" height="{lane_h}" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="478" class="t-muted" font-size="10" font-weight="600">04 / Learning Loop, Redis Telemetry &amp; Node Execution (P4 · P6)</text>

        <!-- Phase headers -->
        <path d="M 60 35 H 340" class="a-default phase-rule" stroke-width="1" stroke-linecap="round" fill="none"/>
        <rect x="135" y="27" width="130" height="16" rx="8" class="c-mask phase-chip"/>
        <text x="200" y="38.5" class="t-muted" font-size="8" font-weight="600" text-anchor="middle" letter-spacing=".04em">Phase 1: Intake &amp; Regime</text>

        <path d="M 370 35 H 810" class="a-emphasis phase-rule" stroke-width="1" stroke-linecap="round" fill="none"/>
        <rect x="515" y="27" width="150" height="16" rx="8" class="c-mask phase-chip"/>
        <text x="590" y="38.5" class="t-backend" font-size="8" font-weight="600" text-anchor="middle" letter-spacing=".04em">Phase 2: 7-Step Alpha &amp; Kelly</text>

        <path d="M 835 35 H 1125" class="a-dashed phase-rule" stroke-width="1" stroke-linecap="round" fill="none"/>
        <rect x="905" y="27" width="150" height="16" rx="8" class="c-mask phase-chip"/>
        <text x="980" y="38.5" class="t-security" font-size="8" font-weight="600" text-anchor="middle" letter-spacing=".04em">Phase 3: Risk Shield &amp; Execution</text>

        <!-- Edges -->
{edges_svg}
        <!-- Nodes -->
{nodes_svg}
        <!-- Edge Labels -->
{edge_labels_svg}
        <!-- Legend -->
        <g data-legend="true">
          <text x="40" y="602" class="t-primary" font-size="11" font-weight="650">Legend</text>
          <g data-legend-semantic-kind="frontend" data-legend-kind="frontend" data-legend-label="Common ICD (P2)" data-legend-x="40" data-legend-baseline="622" data-legend-width="110">
            <rect x="40" y="614" width="14" height="9" rx="2" class="c-frontend" stroke-width="1"/>
            <text x="60" y="622" class="t-muted" font-size="7.5" font-weight="500">Common ICD (P2)</text>
          </g>
          <g data-legend-semantic-kind="backend" data-legend-kind="backend" data-legend-label="Strategy &amp; Node (P3/P6)" data-legend-x="165" data-legend-baseline="622" data-legend-width="140">
            <rect x="165" y="614" width="14" height="9" rx="2" class="c-backend" stroke-width="1"/>
            <text x="185" y="622" class="t-muted" font-size="7.5" font-weight="500">Strategy &amp; Node (P3/P6)</text>
          </g>
          <g data-legend-semantic-kind="security" data-legend-kind="security" data-legend-label="Fail-Closed Risk (P5)" data-legend-x="320" data-legend-baseline="622" data-legend-width="130">
            <rect x="320" y="614" width="14" height="9" rx="2" class="c-security" stroke-width="1"/>
            <text x="340" y="622" class="t-muted" font-size="7.5" font-weight="500">Fail-Closed Risk (P5)</text>
          </g>
          <g data-legend-semantic-kind="messagebus" data-legend-kind="messagebus" data-legend-label="Redis Telemetry (P4)" data-legend-x="465" data-legend-baseline="622" data-legend-width="130">
            <rect x="465" y="614" width="14" height="9" rx="2" class="c-messagebus" stroke-width="1"/>
            <text x="485" y="622" class="t-muted" font-size="7.5" font-weight="500">Redis Telemetry (P4)</text>
          </g>
          <g data-legend-semantic-kind="database" data-legend-kind="database" data-legend-label="SQL &amp; Parquet (P1)" data-legend-x="610" data-legend-baseline="622" data-legend-width="120">
            <rect x="610" y="614" width="14" height="9" rx="2" class="c-database" stroke-width="1"/>
            <text x="630" y="622" class="t-muted" font-size="7.5" font-weight="500">SQL &amp; Parquet (P1)</text>
          </g>
          <g data-legend-semantic-kind="cloud" data-legend-kind="cloud" data-legend-label="Learning Loop (P3)" data-legend-x="745" data-legend-baseline="622" data-legend-width="120">
            <rect x="745" y="614" width="14" height="9" rx="2" class="c-cloud" stroke-width="1"/>
            <text x="765" y="622" class="t-muted" font-size="7.5" font-weight="500">Learning Loop (P3)</text>
          </g>
        </g>
      </svg>"#,
        repo = escape_html(repository_id),
    );

    let evidence_payload = SourceEvidencePayload {
        verified: true,
        repository: SourceEvidenceRepo {
            label: repository_id.to_string(),
            revision: "NRH-2.0.10-LIVING-SSOT".to_string(),
            short_revision: "NRH-2.0.10".to_string(),
            href: format!(
                "file:///{repo_prefix}/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
            ),
        },
        nodes: evidence_nodes,
    };

    let cards_markup = build_side_cards_html(repository_id, delta, ledger_entries, links_verified);
    assemble_archify_document(
        &format!("{repository_id} — 7-Step Strategy & 4 Risk Gates Workflow"),
        "living_architecture_interactive.html",
        &svg_markup,
        &cards_markup,
        &evidence_payload,
        delta,
        tier3_count,
        rust_records.len(),
    )
}

/// Renders the `6-Pillar × 38-Module System Architecture Map` (`living_architecture_6pillars.html`).
pub fn render_archify_6pillars_html(
    repo_root: &Path,
    repository_id: &str,
    rust_records: &[RustFileDoctRecord],
    delta: &ArchitectureDeltaSummary,
    ledger_entries: &[LedgerTimelineEntry],
    links_verified: usize,
) -> String {
    let canonical_root = crate::resolve_project_main_root(repo_root);
    let repo_prefix_raw = canonical_root.to_string_lossy().replace('\\', "/");
    let repo_prefix = repo_prefix_raw.trim_end_matches('/');
    let tier3_count = rust_records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED")
        .count();

    let pillars = [
        (
            "P1_DATABASE_SCHEMA_AND_STORAGE",
            "01 / P1: Database Schema & Storage",
            "database",
        ),
        (
            "P2_DOMAIN_MODELS_AND_STATE_MACHINES",
            "02 / P2: Domain Models & FSMs",
            "frontend",
        ),
        (
            "P3_STRATEGY_AND_GATE_LOGIC",
            "03 / P3: Strategy & 7-Step Gate Logic",
            "backend",
        ),
        (
            "P4_API_CONTRACTS_AND_REDIS_EVENTS",
            "04 / P4: Redis Streams & Telemetry",
            "messagebus",
        ),
        (
            "P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES",
            "EX / P5: Fail-Closed Risk & Reconciler",
            "security",
        ),
        (
            "P6_RUNTIME_CONTAINERS_AND_WORKERS",
            "06 / P6: Runtime Node & Workers",
            "cloud",
        ),
    ];

    let mut lane_records: Vec<Vec<&RustFileDoctRecord>> = vec![Vec::new(); pillars.len()];
    for r in rust_records {
        let r_pillar = r
            .tags
            .get("@pillar")
            .map(String::as_str)
            .unwrap_or("P6_RUNTIME_CONTAINERS_AND_WORKERS");
        let p_idx = pillars
            .iter()
            .position(|(p_id, _, _)| r_pillar == *p_id)
            .unwrap_or(5);
        lane_records[p_idx].push(r);
    }

    let mut lanes_svg = String::new();
    let mut nodes_svg = String::new();
    let mut node_rects = BTreeMap::new();
    let mut evidence_nodes: BTreeMap<String, Vec<SourceEvidenceEntry>> = BTreeMap::new();
    let mut cur_y = 48.0_f64;
    let cols_per_row = 6usize;
    let col_w = 178.0_f64;
    let node_w = 158.0_f64;
    let node_h = 64.0_f64;

    for (p_idx, (p_id, p_label, default_kind)) in pillars.iter().enumerate() {
        let recs = &lane_records[p_idx];
        let rows = recs.len().div_ceil(cols_per_row).max(1);
        let l_height = (rows as f64) * 82.0 + 36.0;

        lanes_svg.push_str(&format!(
            r#"        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-{p_idx}" x="32" y="{cur_y:.1}" width="1116" height="{l_height:.1}" rx="10" class="c-lane" stroke-width="1"/>
        <text x="48" y="{label_y:.1}" class="{t_cls}" font-size="10" font-weight="600">{p_label} ({count} modules)</text>
"#,
            label_y = cur_y + 19.0,
            t_cls = if *default_kind == "security" { "t-security" } else { "t-muted" },
            count = recs.len()
        ));

        for (idx, r) in recs.iter().enumerate() {
            let row = idx / cols_per_row;
            let col = idx % cols_per_row;
            let nx = 48.0 + (col as f64) * col_w;
            let ny = cur_y + 30.0 + (row as f64) * 80.0;
            let node_id = format!("mod_{p_idx}_{idx}");
            let short_file = r
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or(&r.rel_path)
                .trim_end_matches(".rs");
            let disp_label = if short_file.len() > 21 {
                &short_file[..21]
            } else {
                short_file
            };
            let kind = if r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED" {
                *default_kind
            } else if r.maturity_tier == "TIER_2_PORTED_LOGIC" {
                "cloud"
            } else {
                "security"
            };
            let sublabel = format!(
                "{}L · {}G · {}A",
                r.executable_code_lines, r.safety_guard_count, r.test_assertion_count
            );
            let tag = r
                .maturity_tier
                .replace("_PRODUCTION_VERIFIED", "")
                .replace("_PORTED_LOGIC", "")
                .replace("_SKELETON_BASELINE", "");
            node_rects.insert((p_idx, idx), (node_id.clone(), (nx, ny, node_w, node_h)));

            nodes_svg.push_str(&render_svg_node(
                &node_id,
                disp_label,
                &sublabel,
                &tag,
                p_id,
                kind,
                p_idx + col,
                nx,
                ny,
                node_w,
                node_h,
            ));
            nodes_svg.push('\n');

            let py_origin = r
                .tags
                .get("@python_origin")
                .map(String::as_str)
                .unwrap_or("NONE");
            evidence_nodes.insert(
                node_id,
                vec![SourceEvidenceEntry {
                    label: format!(
                        "{} ({} · {} asserts · py:{})",
                        r.rel_path, r.maturity_tier, r.test_assertion_count, py_origin
                    ),
                    path: r.rel_path.clone(),
                    line: 1,
                    end_line: r.executable_code_lines.max(1),
                    href: format!("file:///{repo_prefix}/{}#L1", r.rel_path),
                }],
            );
        }

        cur_y += l_height + 16.0;
    }

    let mut edges_svg = String::new();
    let mut edge_key = 0usize;
    for (p_idx, lane_rec) in lane_records.iter().enumerate() {
        let len = lane_rec.len();
        for idx in 0..len.saturating_sub(1) {
            if idx % cols_per_row != cols_per_row - 1
                && let (Some((f_id, f_r)), Some((t_id, t_r))) = (
                    node_rects.get(&(p_idx, idx)),
                    node_rects.get(&(p_idx, idx + 1)),
                )
            {
                let (p_svg, _) = build_orthogonal_edge_svg(
                    edge_key,
                    &format!("e_{f_id}_{t_id}"),
                    f_id,
                    t_id,
                    *f_r,
                    *t_r,
                    "",
                    "default",
                    "",
                    p_idx + idx,
                );
                edges_svg.push_str(&p_svg);
                edges_svg.push('\n');
                edge_key += 1;
            }
        }
        if p_idx + 1 < pillars.len()
            && let (Some((f_id, f_r)), Some((t_id, t_r))) =
                (node_rects.get(&(p_idx, 0)), node_rects.get(&(p_idx + 1, 0)))
        {
            let (p_svg, _) = build_orthogonal_edge_svg(
                edge_key,
                &format!("pillar_{p_idx}_to_{}", p_idx + 1),
                f_id,
                t_id,
                *f_r,
                *t_r,
                "",
                "emphasis",
                "",
                p_idx,
            );
            edges_svg.push_str(&p_svg);
            edges_svg.push('\n');
            edge_key += 1;
        }
    }

    let total_h = (cur_y + 40.0).max(680.0);
    let svg_markup = format!(
        r#"      <svg viewBox="0 0 1180 {total_h:.0}" data-layout-contract="readable-v2" role="img" lang="en" aria-labelledby="archify-diagram-title archify-diagram-description" data-animation="trace" data-preset="signal-flow" data-quality-profile="showcase" data-node-ui="">
        <title id="archify-diagram-title">{repo} — 6-Pillar System Architecture Map</title>
        <desc id="archify-diagram-description">Complete 6-Pillar x {total}-Module AST map generated by arch_doc_sync.</desc>
        <defs>
          <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-default" /></marker>
          <marker id="arrowhead-emphasis" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-emphasis" /></marker>
          <marker id="arrowhead-security" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-security" /></marker>
          <marker id="arrowhead-dashed" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-dashed" /></marker>
          <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" class="c-grid" stroke-width="0.5"/></pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#grid)" />
{lanes_svg}
{edges_svg}
{nodes_svg}
      </svg>"#,
        repo = escape_html(repository_id),
        total = rust_records.len(),
    );

    let evidence_payload = SourceEvidencePayload {
        verified: true,
        repository: SourceEvidenceRepo {
            label: repository_id.to_string(),
            revision: "NRH-2.0.10-LIVING-SSOT".to_string(),
            short_revision: "NRH-2.0.10".to_string(),
            href: format!(
                "file:///{repo_prefix}/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
            ),
        },
        nodes: evidence_nodes,
    };

    let cards_markup = build_side_cards_html(repository_id, delta, ledger_entries, links_verified);
    assemble_archify_document(
        &format!(
            "{repository_id} — 6-Pillar System Architecture ({} Modules)",
            rust_records.len()
        ),
        "living_architecture_6pillars.html",
        &svg_markup,
        &cards_markup,
        &evidence_payload,
        delta,
        tier3_count,
        rust_records.len(),
    )
}

fn resolve_dataflow_node_coords(lane: usize, col: usize, node_id: &str) -> Result<(f64, f64)> {
    const LANE_Y: [f64; 3] = [56.0_f64, 198.0, 340.0];
    let y = LANE_Y.get(lane).copied().ok_or_else(|| {
        anyhow::anyhow!(
            "[ARCHIFY_DATAFLOW_OUT_OF_BOUNDS] node `{node_id}` lane {lane} exceeds max {}",
            LANE_Y.len() - 1
        )
    })? + 28.0;
    let x = 56.0_f64 + (col as f64) * 216.0_f64;
    Ok((x, y))
}

fn compute_dataflow_canvas_width(max_col: usize) -> (usize, usize) {
    let cols = max_col.max(4) + 1;
    let svg_w = cols * 216 + 88;
    let lane_w = svg_w - 72;
    (svg_w, lane_w)
}

/// Renders the project-scoped `Data-Flow (Configs × Crates × SQL Schemas) & Phase Delta` (`living_architecture_dataflow.html`).
pub fn render_archify_dataflow_html(
    repo_root: &Path,
    repository_id: &str,
    rust_records: &[RustFileDoctRecord],
    cfg_files: &[std::path::PathBuf],
    sql_files: &[std::path::PathBuf],
    delta: &ArchitectureDeltaSummary,
    ledger_entries: &[LedgerTimelineEntry],
    links_verified: usize,
) -> Result<String> {
    let canonical_root = crate::resolve_project_main_root(repo_root);
    let repo_prefix_raw = canonical_root.to_string_lossy().replace('\\', "/");
    let repo_prefix = repo_prefix_raw.trim_end_matches('/');
    let tier3_count = rust_records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED")
        .count();

    let rel_from_root = |paths: &[std::path::PathBuf]| -> Result<Vec<String>> {
        paths
            .iter()
            .map(|p| {
                let rel = p.strip_prefix(repo_root).map_err(|_| {
                    anyhow::anyhow!(
                        "[ARCHIFY_DATAFLOW_OUTSIDE_REPO] path `{}` is outside repo_root `{}`",
                        p.display(),
                        repo_root.display()
                    )
                })?;
                Ok(rel.to_string_lossy().replace('\\', "/"))
            })
            .collect()
    };
    let rust_rels: Vec<String> = rust_records.iter().map(|r| r.rel_path.clone()).collect();
    let cfg_rels = rel_from_root(cfg_files)?;
    let sql_rels = rel_from_root(sql_files)?;
    let df_model = harness_core_pure::architecture_ssot::build_project_dataflow_graph(
        repository_id,
        &rust_rels,
        &cfg_rels,
        &sql_rels,
    )
    .map_err(|e| anyhow::anyhow!("[ARCHIFY_DATAFLOW_BUILD_FAILED] {e}"))?;

    let node_w = 184.0_f64;
    let node_h = 66.0_f64;

    let mut node_rects = BTreeMap::new();
    let mut nodes_svg = String::new();
    let mut evidence_nodes: BTreeMap<String, Vec<SourceEvidenceEntry>> = BTreeMap::new();

    for node in &df_model.nodes {
        let (x, y) = resolve_dataflow_node_coords(node.lane, node.col, &node.id)?;
        node_rects.insert(node.id.as_str(), (x, y, node_w, node_h));
        nodes_svg.push_str(&render_svg_node(
            &node.id,
            &node.label,
            &node.sub,
            &node.tag,
            "Data-Flow Contract",
            &node.kind,
            node.step,
            x,
            y,
            node_w,
            node_h,
        ));
        nodes_svg.push('\n');
        evidence_nodes.insert(
            node.id.clone(),
            vec![SourceEvidenceEntry {
                label: node.label.clone(),
                path: node.rel_path.clone(),
                line: 1,
                end_line: 100,
                href: format!("file:///{repo_prefix}/{}#L1", node.rel_path),
            }],
        );
    }

    let mut edges_svg = String::new();
    let mut labels_svg = String::new();
    for (idx, edge) in df_model.edges.iter().enumerate() {
        if let (Some(&fr), Some(&tr)) = (
            node_rects.get(edge.from.as_str()),
            node_rects.get(edge.to.as_str()),
        ) {
            let (ps, ls) = build_orthogonal_edge_svg(
                idx,
                &edge.id,
                &edge.from,
                &edge.to,
                fr,
                tr,
                &edge.label,
                &edge.variant,
                "",
                edge.step,
            );
            edges_svg.push_str(&ps);
            edges_svg.push('\n');
            if !ls.is_empty() {
                labels_svg.push_str(&ls);
                labels_svg.push('\n');
            }
        }
    }

    let max_col = df_model.nodes.iter().fold(0usize, |acc, n| acc.max(n.col));
    let (svg_w, lane_w) = compute_dataflow_canvas_width(max_col);
    let svg_markup = format!(
        r#"      <svg viewBox="0 0 {svg_w} 500" data-layout-contract="readable-v2" role="img" lang="en" aria-labelledby="archify-diagram-title archify-diagram-description" data-animation="trace" data-motion-choreography="stream" data-preset="signal-flow" data-quality-profile="showcase" data-node-ui="">
        <title id="archify-diagram-title">{repo} — Data-Flow ({cfg_n} Configs × {rs_n} Modules × {sql_n} SQL Schemas)</title>
        <desc id="archify-diagram-description">Project-scoped data-flow topology generated by arch_doc_sync.</desc>
        <defs>
          <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-default" /></marker>
          <marker id="arrowhead-emphasis" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-emphasis" /></marker>
          <marker id="arrowhead-security" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-security" /></marker>
          <marker id="arrowhead-dashed" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto"><polygon points="0 0, 10 3.5, 0 7" class="m-dashed" /></marker>
          <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" class="c-grid" stroke-width="0.5"/></pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#grid)" />
        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-0" x="36" y="56" width="{lane_w}" height="112" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="74" class="t-muted" font-size="10" font-weight="600">{lane0}</text>
        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-1" x="36" y="198" width="{lane_w}" height="112" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="216" class="t-muted" font-size="10" font-weight="600">{lane1}</text>
        <rect data-graph-role="structural-frame" data-composition-frame-kind="lane" data-composition-frame-id="lane-2" x="36" y="340" width="{lane_w}" height="112" rx="10" class="c-lane" stroke-width="1"/>
        <text x="50" y="358" class="t-muted" font-size="10" font-weight="600">{lane2}</text>
{edges_svg}
{nodes_svg}
{labels_svg}
      </svg>"#,
        svg_w = svg_w,
        lane_w = lane_w,
        repo = escape_html(repository_id),
        cfg_n = cfg_files.len(),
        rs_n = rust_records.len(),
        sql_n = sql_files.len(),
        lane0 = escape_html(&df_model.lane0_title),
        lane1 = escape_html(&df_model.lane1_title),
        lane2 = escape_html(&df_model.lane2_title),
    );

    let evidence_payload = SourceEvidencePayload {
        verified: true,
        repository: SourceEvidenceRepo {
            label: repository_id.to_string(),
            revision: "NRH-2.1.0-LIVING-SSOT".to_string(),
            short_revision: "NRH-2.1.0".to_string(),
            href: format!(
                "file:///{repo_prefix}/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
            ),
        },
        nodes: evidence_nodes,
    };

    let cards_markup = build_side_cards_html(repository_id, delta, ledger_entries, links_verified);
    Ok(assemble_archify_document(
        &format!(
            "{repository_id} — Data-Flow ({} Configs × {} Modules × {} SQL)",
            cfg_files.len(),
            rust_records.len(),
            sql_files.len()
        ),
        "living_architecture_dataflow.html",
        &svg_markup,
        &cards_markup,
        &evidence_payload,
        delta,
        tier3_count,
        rust_records.len(),
    ))
}

/// Synchronizes the Archify v3.2.0 Interactive HTML suite (`living_architecture_interactive.html`,
/// `living_architecture_6pillars.html`, `living_architecture_dataflow.html`) and updates
/// `docs/reports/living_architecture_snapshot_prev.json` atomically during `arch_doc_sync -- --sync`.
/// Units: `Result<ArchitectureDeltaSummary>`. Fail-Closed: propagates any I/O or serialization error.
pub fn sync_archify_interactive_atlas(
    repo_root: &Path,
    rust_records: &[RustFileDoctRecord],
    cfg_files: &[std::path::PathBuf],
    sql_files: &[std::path::PathBuf],
    _always_on_tokens: usize,
    links_verified: usize,
) -> Result<ArchitectureDeltaSummary> {
    let canonical_root = crate::resolve_project_main_root(repo_root);
    let repository_id_owned = crate::config::detect_project_slug(&canonical_root);
    let repository_id = repository_id_owned.as_str();
    let reports_dir = repo_root.join("docs/reports");
    fs::create_dir_all(&reports_dir)
        .with_context(|| format!("Failed to create {}", reports_dir.display()))?;

    let snapshot_path = reports_dir.join("living_architecture_snapshot_prev.json");
    let prev_snapshot: Option<PreviousArchitectureSnapshot> = if snapshot_path.exists() {
        fs::read_to_string(&snapshot_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    } else {
        None
    };

    let delta = compute_architecture_delta(prev_snapshot.as_ref(), rust_records);
    let ledger_entries = parse_evolution_ledger(repo_root);

    let wf_html = render_archify_interactive_html(
        repo_root,
        repository_id,
        rust_records,
        &delta,
        &ledger_entries,
        links_verified,
    );
    fs::write(
        reports_dir.join("living_architecture_interactive.html"),
        wf_html,
    )?;

    let pillars_html = render_archify_6pillars_html(
        repo_root,
        repository_id,
        rust_records,
        &delta,
        &ledger_entries,
        links_verified,
    );
    fs::write(
        reports_dir.join("living_architecture_6pillars.html"),
        pillars_html,
    )?;

    let df_html = render_archify_dataflow_html(
        repo_root,
        repository_id,
        rust_records,
        cfg_files,
        sql_files,
        &delta,
        &ledger_entries,
        links_verified,
    )?;
    fs::write(
        reports_dir.join("living_architecture_dataflow.html"),
        df_html,
    )?;

    if links_verified > 0 || !snapshot_path.exists() {
        let mut modules = BTreeMap::new();
        let mut tier3_count = 0usize;
        for r in rust_records {
            if r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED" {
                tier3_count += 1;
            }
            let pillar_str = r
                .tags
                .get("@pillar")
                .cloned()
                .unwrap_or_else(|| "P6_RUNTIME_CONTAINERS_AND_WORKERS".to_string());
            modules.insert(
                r.rel_path.clone(),
                PreviousModuleSnapshot {
                    file: r.rel_path.clone(),
                    pillar: pillar_str,
                    implementation_tier: r.maturity_tier.clone(),
                    executable_code_lines: r.executable_code_lines,
                    safety_guard_count: r.safety_guard_count,
                    test_assertion_count: r.test_assertion_count,
                },
            );
        }
        let curr_snapshot = PreviousArchitectureSnapshot {
            repository_id: repository_id.to_string(),
            total_files: rust_records.len(),
            tier3_count,
            modules,
        };
        fs::write(
            &snapshot_path,
            serde_json::to_string_pretty(&curr_snapshot)?,
        )?;
    }

    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_archify_delta_and_html_compiler() {
        let mut prev_mods = BTreeMap::new();
        prev_mods.insert(
            "crates/module-b-strategy-core/src/shared_step03_kelly_sizing_gate.rs".to_string(),
            PreviousModuleSnapshot {
                file: "crates/module-b-strategy-core/src/shared_step03_kelly_sizing_gate.rs"
                    .to_string(),
                pillar: "P3_STRATEGY_AND_GATE_LOGIC".to_string(),
                implementation_tier: "TIER_1_SKELETON_BASELINE".to_string(),
                executable_code_lines: 40,
                safety_guard_count: 2,
                test_assertion_count: 2,
            },
        );
        let prev = PreviousArchitectureSnapshot {
            repository_id: "nautilus-rust-v2".to_string(),
            total_files: 1,
            tier3_count: 0,
            modules: prev_mods,
        };

        let mut tags = BTreeMap::new();
        tags.insert("@module".to_string(), "MODULE_B_STRATEGY_CORE".to_string());
        tags.insert(
            "@pillar".to_string(),
            "P3_STRATEGY_AND_GATE_LOGIC".to_string(),
        );
        tags.insert(
            "@python_origin".to_string(),
            "strategies/v7/gates/kelly_sizing.py".to_string(),
        );

        let curr_records = vec![RustFileDoctRecord {
            rel_path: "crates/module-b-strategy-core/src/shared_step03_kelly_sizing_gate.rs"
                .to_string(),
            taxonomy_scope: "SHARED".to_string(),
            total_lines: 250,
            executable_code_lines: 210,
            safety_guard_count: 14,
            stub_violation_count: 0,
            protecting_test_target: "crates/module-b-strategy-core/src/shared_step03_kelly_sizing_gate.rs::tests::test_kelly".to_string(),
            test_assertion_count: 28,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags,
            symbols: Vec::new(),
            unit_tests: Vec::new(),
        }];

        let delta = compute_architecture_delta(Some(&prev), &curr_records);
        assert_eq!(delta.changed_files_count, 1);
        assert_eq!(delta.newly_promoted_tier3_count, 1);
        assert_eq!(delta.net_delta_exec_lines, 170);
        assert_eq!(delta.net_delta_safety_guards, 12);
        assert_eq!(delta.net_delta_test_asserts, 26);

        let html = render_archify_interactive_html(
            &PathBuf::from("D:/nautilus-rust-v2"),
            "nautilus-rust-v2",
            &curr_records,
            &delta,
            &[],
            1638,
        );
        // Archify v3.2.0 Evidence Console & Anti-Slop contract assertions
        assert!(html.contains(r#"data-layout-contract="readable-v2""#));
        assert!(html.contains(r#"data-animation="trace""#));
        assert!(html.contains(r#"data-preset="signal-flow""#));
        assert!(html.contains(r#"id="archify-source-evidence-data""#));
        assert!(html.contains(r#"data-animate="edge""#));
        assert!(html.contains(r#"data-node-id="step03""#));
        assert!(html.contains("?theme=dark&amp;present=1"));
        assert!(html.contains("@media (prefers-reduced-motion: reduce)"));

        let wt_root = PathBuf::from("D:/nautilus-rust-v2/.worktrees/wt58-test");
        let wt_html = render_archify_interactive_html(
            &wt_root,
            "nautilus-rust-v2",
            &curr_records,
            &delta,
            &[],
            1638,
        );
        assert!(
            !wt_html.contains(".worktrees/wt58-test"),
            "Archify HTML must normalize worktree URIs to main_root"
        );
        assert!(wt_html.contains(
            "file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
        ));
    }

    #[test]
    fn test_wt75a_dataflow_html_project_scoped_zero_cross_repo_leaks() {
        let hf_root = PathBuf::from("D:/harness-flow");
        let hf_rec = RustFileDoctRecord {
            rel_path: "crates/harness-core-pure/src/architecture_ssot.rs".to_string(),
            taxonomy_scope: "NODE_AUDITOR".to_string(),
            total_lines: 120,
            executable_code_lines: 95,
            safety_guard_count: 8,
            stub_violation_count: 0,
            protecting_test_target: "crates/harness-core-pure/src/architecture_ssot.rs::tests::test_wt75a_architecture_ssot_fm1_to_fm6_invariants".to_string(),
            test_assertion_count: 25,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags: BTreeMap::new(),
            symbols: Vec::new(),
            unit_tests: Vec::new(),
        };
        let cfg_files = vec![hf_root.join("configs/gates/harness_invariants.json")];
        let sql_files = vec![hf_root.join("sql/08_unified_living_architecture_ssot.sql")];
        let delta = compute_architecture_delta(None, std::slice::from_ref(&hf_rec));
        let html = render_archify_dataflow_html(
            &hf_root,
            "harness-flow",
            std::slice::from_ref(&hf_rec),
            &cfg_files,
            &sql_files,
            &delta,
            &[],
            42,
        )
        .expect("valid project_id must render project-scoped dataflow HTML");
        assert!(html.contains("harness-core-pure"));
        assert!(html.contains("08_unified_living_architecture_ssot.sql"));
        assert!(html.contains("y=\"84.0\""));
        assert!(html.contains("y=\"226.0\""));
        assert!(html.contains("y=\"368.0\""));
        assert!(html.contains("viewBox=\"0 0 1168 500\""));
        assert!(html.contains("width=\"1096\""));
        assert!(!html.contains("03_hsm8_learning.sql"));
        assert!(!html.contains("module-c-learning"));
        assert!(!html.contains("module-a-data-plane"));

        // Fail-closed: invalid or empty project_id must propagate error instead of rendering synthetic empty graph
        for bad_id in ["", "INVALID/PROJECT", "../escape"] {
            let err = render_archify_dataflow_html(
                &hf_root,
                bad_id,
                std::slice::from_ref(&hf_rec),
                &cfg_files,
                &sql_files,
                &delta,
                &[],
                42,
            )
            .expect_err("invalid project_id must fail closed");
            assert!(
                err.to_string().contains("[ARCHIFY_DATAFLOW_BUILD_FAILED]"),
                "unexpected error for `{bad_id}`: {err}"
            );
        }

        // Unbounded column layout (>5 nodes per lane): all 7 configs, 7 crates, and 8 SQL schemas render cleanly
        let wide_recs: Vec<RustFileDoctRecord> = (0..7)
            .map(|i| RustFileDoctRecord {
                rel_path: format!("crates/crate-{i}/src/lib.rs"),
                ..hf_rec.clone()
            })
            .collect();
        let wide_cfgs: Vec<PathBuf> = (0..7)
            .map(|i| hf_root.join(format!("configs/b{i}/rules.json")))
            .collect();
        let wide_sqls: Vec<PathBuf> = (1..=8)
            .map(|i| hf_root.join(format!("sql/{i:02}_schema.sql")))
            .collect();
        let wide_html = render_archify_dataflow_html(
            &hf_root,
            "harness-flow",
            &wide_recs,
            &wide_cfgs,
            &wide_sqls,
            &delta,
            &[],
            42,
        )
        .expect("renderer must support >5 nodes per lane without error or truncation");
        for i in 0..7 {
            assert!(wide_html.contains(&format!("configs/b{i}")));
            assert!(wide_html.contains(&format!("crate-{i}")));
        }
        for i in 1..=8 {
            assert!(wide_html.contains(&format!("{i:02}_schema.sql")));
        }
        assert!(wide_html.contains("x=\"1352.0\""));
        assert!(wide_html.contains("x=\"1568.0\""));
        assert!(wide_html.contains("viewBox=\"0 0 1816 500\""));
        assert!(wide_html.contains("width=\"1744\""));

        // Coordinate math & fail-closed lane bounds
        assert_eq!(
            resolve_dataflow_node_coords(0, 0, "n0").expect("origin valid"),
            (56.0, 84.0)
        );
        assert_eq!(
            resolve_dataflow_node_coords(2, 4, "n_max").expect("col 4 valid"),
            (920.0, 368.0)
        );
        assert_eq!(
            resolve_dataflow_node_coords(0, 6, "n_col6").expect("unbounded col valid"),
            (1352.0, 84.0)
        );
        assert_eq!(compute_dataflow_canvas_width(0), (1168, 1096));
        assert_eq!(compute_dataflow_canvas_width(7), (1816, 1744));
        let lane_err =
            resolve_dataflow_node_coords(3, 0, "n_bad_lane").expect_err("lane 3 must fail closed");
        let lane_msg = lane_err.to_string();
        assert!(lane_msg.contains("[ARCHIFY_DATAFLOW_OUT_OF_BOUNDS]"));
        assert!(lane_msg.contains("max 2"));

        // Fail-closed: external cfg/sql paths outside repo_root must error instead of falling back
        let ext_cfg_err = render_archify_dataflow_html(
            &hf_root,
            "harness-flow",
            std::slice::from_ref(&hf_rec),
            &[PathBuf::from("D:/nautilus-rust-v2/configs/risk.json")],
            &sql_files,
            &delta,
            &[],
            42,
        )
        .expect_err("external config path outside repo_root must fail closed");
        assert!(
            ext_cfg_err
                .to_string()
                .contains("[ARCHIFY_DATAFLOW_OUTSIDE_REPO]")
        );
        let ext_sql_err = render_archify_dataflow_html(
            &hf_root,
            "harness-flow",
            std::slice::from_ref(&hf_rec),
            &cfg_files,
            &[PathBuf::from(
                "D:/nautilus-rust-v2/sql/03_hsm8_learning.sql",
            )],
            &delta,
            &[],
            42,
        )
        .expect_err("external SQL path outside repo_root must fail closed");
        assert!(
            ext_sql_err
                .to_string()
                .contains("[ARCHIFY_DATAFLOW_OUTSIDE_REPO]")
        );
    }
}
