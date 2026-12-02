#!/usr/bin/env bash
set -euo pipefail
ROOT="/home/soldesk/cloudpath-analyzer"
if [[ ! -f "$ROOT/backend/analyzer/graph_analyzer.py" || ! -f "$ROOT/frontend/static/topology_viewer.html" || ! -f "$ROOT/scripts/export_topology.py" ]]; then
  echo "[ERROR] Phase 3-1/2-5 파일을 찾지 못했습니다: $ROOT" >&2
  exit 1
fi
cd "$ROOT"
STAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP="/home/soldesk/cloudpath-phase32-backups/$STAMP"
mkdir -p "$BACKUP"
echo "[INFO] Phase 3-2 적용 시작: $ROOT"
echo "[INFO] 백업 위치: $BACKUP"

# backend/output/topology_html.py
mkdir -p "$(dirname "backend/output/topology_html.py")"
if [[ -f "backend/output/topology_html.py" ]]; then mkdir -p "$BACKUP/$(dirname "backend/output/topology_html.py")"; cp -p "backend/output/topology_html.py" "$BACKUP/backend/output/topology_html.py"; fi
cat > 'backend/output/topology_html.py' <<'__CLOUDPATH_PHASE32_FILE_0_END__'
"""Phase 3-2: offline graph rendering with safe, limited resource display metadata."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "frontend" / "static" / "topology_viewer.html"

# Display-only. Never blindly include all Terraform attributes (may contain secrets).
DISPLAY_FIELDS = ("cidr_block", "availability_zone")


def build_resource_display(resources) -> dict[str, dict]:
    """Expose only presentation-safe fields; unresolved Terraform expressions stay unresolved.

    This does not resolve variables/modules and never modifies the routing model.
    """
    output = {}
    for resource in resources:
        attributes = resource.attributes
        if not isinstance(attributes, dict):
            continue
        display = {
            field: attributes[field]
            for field in DISPLAY_FIELDS
            if isinstance(attributes.get(field), str)
        }
        if display:
            output[resource.id] = display
    return output


def render_topology_html(
    graphs: dict,
    output_path: str | Path,
    template_path: str | Path | None = None,
    *,
    resource_display: dict[str, dict] | None = None,
) -> Path:
    """Serialize pre-deployment configuration graphs into a self-contained viewer.

    Backwards-compatible with Phase 3-1 callers that only pass (graphs, path).
    A graph edge is a configuration relationship, not a traversed packet hop.
    """
    for key in ("network_graph", "reference_graph"):
        graph = graphs.get(key)
        if not isinstance(graph, dict):
            raise ValueError(f"Missing graph: {key}")
        if not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
            raise ValueError(f"Invalid nodes/edges in: {key}")

    payload_data = {
        "network_graph": graphs["network_graph"],
        "reference_graph": graphs["reference_graph"],
        "resource_display": resource_display or {},
    }
    template = Path(template_path) if template_path is not None else TEMPLATE
    html = template.read_text(encoding="utf-8")
    marker = "__CLOUDPATH_GRAPH_DATA__"
    if html.count(marker) != 1:
        raise ValueError("HTML template requires exactly one graph data placeholder")

    # Prevent closing the JSON script tag using malicious labels/values.
    payload = json.dumps(payload_data, ensure_ascii=False, separators=(",", ":"))
    payload = (payload.replace("&", "\\u0026")
                      .replace("<", "\\u003c")
                      .replace(">", "\\u003e")
                      .replace("\u2028", "\\u2028")
                      .replace("\u2029", "\\u2029"))
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html.replace(marker, payload), encoding="utf-8")
    return target

__CLOUDPATH_PHASE32_FILE_0_END__

# frontend/static/topology_viewer.html
mkdir -p "$(dirname "frontend/static/topology_viewer.html")"
if [[ -f "frontend/static/topology_viewer.html" ]]; then mkdir -p "$BACKUP/$(dirname "frontend/static/topology_viewer.html")"; cp -p "frontend/static/topology_viewer.html" "$BACKUP/frontend/static/topology_viewer.html"; fi
cat > 'frontend/static/topology_viewer.html' <<'__CLOUDPATH_PHASE32_FILE_1_END__'
<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>CloudPath Analyzer · Infrastructure Viewer</title>
  <style>
    :root { font-family: system-ui,-apple-system,"Noto Sans KR","Segoe UI",sans-serif; color:#16253c; background:#eef3f9; }
    * { box-sizing:border-box; }
    body { margin:0; min-height:100vh; }
    .header { background:#102744; color:white; padding:20px 28px; display:flex; align-items:center; gap:20px; justify-content:space-between; flex-wrap:wrap; }
    .brand { font-weight:800; font-size:21px; letter-spacing:-.6px; }
    .brand span { color:#8cc4ff; }
    .subtitle { color:#afc4dc; margin-top:4px; font-size:12px; }
    .tabs { display:flex; background:#1b385a; padding:4px; border-radius:10px; gap:5px; }
    .tab { border:0; border-radius:7px; background:transparent; color:#cfdeef; padding:10px 14px; cursor:pointer; font-weight:700; }
    .tab[aria-pressed="true"] { background:#f7fbff; color:#183a64; }
    .shell { padding:22px; max-width:1800px; margin:0 auto; }
    .notice { border:1px solid #cbdaf0; background:#e8f0fe; color:#29466f; padding:11px 15px; border-radius:10px; margin-bottom:16px; font-size:13px; }
    .metrics { display:flex; gap:10px; margin-bottom:16px; flex-wrap:wrap; }
    .metric { background:#fff; box-shadow:0 2px 9px #182d5010; padding:10px 15px; border-radius:10px; min-width:134px; }
    .metric b { font-size:21px; display:block; }
    .metric span { color:#647791; font-size:12px; }
    .content { display:grid; grid-template-columns:minmax(0,1fr) 315px; gap:16px; align-items:start; }
    .panel { background:#fff; border:1px solid #e0e7f1; border-radius:13px; overflow:hidden; box-shadow:0 3px 13px #1937540c; }
    .panel-head { padding:15px 17px; border-bottom:1px solid #e3e9f2; display:flex; justify-content:space-between; gap:15px; align-items:center; }
    .panel-title { font-size:15px; font-weight:800; }
    .panel-sub { font-size:11px; color:#6f8095; margin-top:3px; }
    .legend { display:flex; gap:12px; flex-wrap:wrap; padding:10px 17px; border-bottom:1px solid #eef1f5; color:#66778c; font-size:11px; }
    .legend-item { display:flex; gap:6px; align-items:center; }
    .line { width:22px; border-top:2px solid #7c91a9; }
    .line.dashed { border-top:2px dashed #d58e24; }
    .line.route { border-top:2px dashed #24a184; }
    .scroll-area { width:100%; overflow:auto; background:radial-gradient(#dfe6ef 1px, transparent 1px) 0 0/22px 22px,#f9fbfe; max-height:75vh; min-height:420px; }
    #topology { position:relative; min-height:420px; }
    #links { position:absolute; inset:0; pointer-events:none; overflow:visible; z-index:2; }
    #regions { position:absolute; inset:0; z-index:1; pointer-events:none; }
    #nodes { position:absolute; inset:0; z-index:3; pointer-events:none; }
    .region { position:absolute; border:2px solid #81a4d3; border-radius:17px; background:#e8f1ff90; box-shadow:inset 0 0 0 1px #fff; }
    .region-label { position:absolute; top:10px; left:15px; font-size:11px; color:#4a6c94; font-weight:700; letter-spacing:.2px; }
    .node { position:absolute; text-align:left; background:#fff; width:218px; min-height:64px; border:1px solid #cbd7e6; border-left:4px solid #87a0bd; border-radius:10px; padding:10px 11px; cursor:pointer; pointer-events:auto; box-shadow:0 4px 11px #142a4211; transition:border-color .12s,transform .12s,box-shadow .12s; }
    .node:hover { transform:translateY(-2px); box-shadow:0 6px 15px #142a4225; }
    .node.selected { border-color:#1461b4; outline:2px solid #4b95eb55; }
    .node.vpc { background:#204d86; border-color:#204d86; color:#fff; }
    .node.subnet { border-left-color:#3294db; }
    .node.route_table,.node.default_route_table { border-left-color:#d58e24; }
    .node.internet_gateway,.node.nat_gateway { border-left-color:#27a17e; }
    .node.security_group,.node.network_acl { border-left-color:#915fe2; }
    .node .type { text-transform:uppercase; font-size:10px; opacity:.78; font-weight:700; letter-spacing:.4px; }
    .node .name { font-size:13px; font-weight:800; margin:3px 0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .node .id { font-family:monospace; font-size:9.5px; opacity:.76; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .node.synthetic { border-style:dashed; }
    .side-content { padding:18px; }
    .side-content p { color:#697b91; font-size:13px; line-height:1.6; }
    .detail-label { font-size:11px; font-weight:800; color:#71839a; text-transform:uppercase; margin-top:15px; }
    .detail-value { margin-top:5px; font-size:13px; overflow-wrap:anywhere; }
    .chip { background:#edf4fd; padding:4px 8px; border-radius:7px; display:inline-block; font-size:11px; color:#315d91; margin:4px 4px 0 0; }
    .chip.warn { background:#fff4dd; color:#9b6614; }
    .route-list { margin:5px 0 0; padding:0; list-style:none; }
    .route-list li { font-family:monospace; font-size:11px; line-height:1.5; background:#f1f5fa; padding:9px; border-radius:7px; margin-top:6px; overflow-wrap:anywhere; }
    pre { background:#f1f5fa; border-radius:8px; padding:12px; font-size:11px; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; }
    .issue-box { margin-top:12px; background:#fff6e7; color:#795115; padding:10px; border-radius:8px; font-size:12px; max-height:160px; overflow:auto; }
    .foot { color:#76889c; font-size:11px; margin-top:12px; line-height:1.7; }
    @media(max-width:850px) { .content { grid-template-columns:1fr; } .scroll-area { max-height:55vh; } .shell { padding:12px; } .header { padding:16px; } }
      /* Phase 3-2 navigation only; theme/color decisions remain under research. */
    .diagram-heading { flex-wrap:wrap; }
    .zoom-tools { display:flex; align-items:center; flex-wrap:wrap; gap:5px; }
    .zoom-tools button { min-width:34px; border:1px solid #c8d6e6; border-radius:7px; background:#f8fbff; color:#223c60; padding:7px 9px; font:600 12px system-ui,sans-serif; cursor:pointer; }
    .zoom-tools button:hover,.zoom-tools button:focus-visible { background:#e3effe; outline-color:#3a7fc9; }
    #zoom-label { min-width:45px; text-align:center; color:#536780; font-size:12px; font-variant-numeric:tabular-nums; }
    .scroll-area { height:min(65vh,720px); max-height:none; min-height:420px; cursor:grab; touch-action:pan-x pan-y; }
    .scroll-area.dragging { cursor:grabbing; user-select:none; }
    #canvas-stage { position:relative; margin-inline:auto; }
    #topology { position:absolute; left:0; top:0; transform-origin:top left; }
    .node .cidr { font:600 10px ui-monospace,monospace; opacity:.82; margin:2px 0; }
    .node { min-height:70px; transition:opacity .15s,border-color .12s,box-shadow .12s; }
    .node.dimmed { opacity:.32; }
    .node.connected { box-shadow:0 0 0 2px #80b5eb88,0 4px 10px #142a421a; }
    .link-path { transition:opacity .15s,stroke-width .15s; }
    .link-path.dimmed { opacity:.14; }
    .link-path.focused { stroke-width:3.5; stroke-opacity:1; }
    .raw-metadata { margin-top:16px; }
    .raw-metadata summary { cursor:pointer; color:#617996; font-size:12px; font-weight:700; }
    .scroll-area:focus-visible { outline:2px solid #3e83c8; outline-offset:-2px; }
    @media (prefers-reduced-motion:reduce) { .node,.link-path { transition:none; } }
  </style>
</head>
<body>
  <script type="application/json" id="graph-data">__CLOUDPATH_GRAPH_DATA__</script>
  <header class="header">
    <div><div class="brand">CloudPath <span>Analyzer</span></div><div class="subtitle">Phase 3-2 · 배포 없는 가상 인프라 시각화</div></div>
    <nav id="graph-mode" class="tabs" aria-label="그래프 종류">
      <button class="tab" data-mode="network_graph" aria-pressed="true">Network Topology</button>
      <button class="tab" data-mode="reference_graph" aria-pressed="false">Terraform References</button>
    </nav>
  </header>
  <main class="shell">
    <div class="notice"><strong>구성 관계도</strong> · 연결선은 리소스의 포함·연결·정책·참조 관계를 나타냅니다. <strong>실제 패킷 이동 경로가 아닙니다.</strong> 통신 가능 여부는 별도 시뮬레이션에서 판정합니다.</div>
    <div class="metrics"><div class="metric"><b id="node-count">—</b><span>Resources / Nodes</span></div><div class="metric"><b id="edge-count">—</b><span>Configuration Links</span></div><div class="metric"><b id="route-count">—</b><span>Route Rules</span></div><div class="metric"><b id="issue-count">—</b><span>Graph Issues</span></div></div>
    <div class="content">
      <section class="panel" aria-label="인프라 구성도">
        <div class="panel-head diagram-heading">
          <div><div id="view-title" class="panel-title">가상 네트워크 토폴로지</div><div class="panel-sub">리소스 클릭: 관련 연결 강조 · 빈 공간 드래그: 이동 · Ctrl+휠: 확대/축소</div></div>
          <div class="zoom-tools" role="group" aria-label="그래프 확대 및 이동">
            <button type="button" id="zoom-out" aria-label="축소">−</button>
            <output id="zoom-label" aria-live="polite" aria-label="확대 비율">100%</output>
            <button type="button" id="zoom-in" aria-label="확대">+</button>
            <button type="button" id="zoom-reset" title="100% 크기">100%</button>
            <button type="button" id="zoom-fit" title="모든 노드를 화면에 맞춤">화면 맞춤</button>
          </div>
        </div>
        <div class="legend"><span class="legend-item"><span class="line"></span> 포함 관계: VPC 영역 표시</span><span class="legend-item"><span class="line dashed"></span> 설정·정책 연결</span><span class="legend-item"><span class="line route"></span> 라우팅 규칙의 대상 (패킷 경로 아님)</span></div>
        <div class="scroll-area" id="canvas-viewport" tabindex="0" aria-label="인프라 구성도 이동 및 확대 가능 영역"><div id="canvas-stage"><div id="topology"><svg id="links" aria-hidden="true"></svg><div id="regions"></div><div id="nodes"></div></div></div></div>
      </section>
      <aside class="panel" aria-label="리소스 상세 정보">
        <div class="panel-head"><div class="panel-title">리소스 상세</div></div>
        <div id="details" class="side-content"><p>왼쪽 구성도에서 리소스를 선택해 주세요.</p></div>
      </aside>
    </div>
    <div class="foot">CloudPath Analyzer · Terraform 구성 파일로 생성한 논리 그래프입니다. 실제 AWS 리소스를 생성하거나 조회하지 않았습니다. 구성 정보가 불완전하면 연결을 임의로 보완하지 않습니다.</div>
  </main>
  <script>
"use strict";
// Phase 3-2: configuration diagrams only, NEVER simulated packet hops.
const GRAPHS = JSON.parse(document.getElementById('graph-data').textContent);
const ns = 'http://www.w3.org/2000/svg';
const topology = document.getElementById('topology');
const stage = document.getElementById('canvas-stage');
const viewport = document.getElementById('canvas-viewport');
const nodeLayer = document.getElementById('nodes');
const regionLayer = document.getElementById('regions');
const linkLayer = document.getElementById('links');
const details = document.getElementById('details');
const zoomLabel = document.getElementById('zoom-label');
const POS_W = 218, POS_H = 70, STEP_X = 263;
const MIN_ZOOM = 0.20, MAX_ZOOM = 2.25;
let mode = 'network_graph';
let selectedId = null;
let focusActive = false;
let currentLayout = null;
let zoom = 1;

const text = (value) => String(value == null ? '—' : value);
const make = (tag, className, value) => {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== undefined) element.textContent = text(value);
  return element;
};
const svgEl = (tag, attrs) => {
  const element = document.createElementNS(ns, tag);
  Object.entries(attrs).forEach(([key,value]) => element.setAttribute(key,String(value)));
  return element;
};
const clamp = (value, min, max) => Math.max(min,Math.min(max,value));
const displayOf = (id) => (GRAPHS.resource_display || {})[id] || {};
const unresolved = (value) => typeof value === 'string' && /\$\{|\bvar\.|\blocal\./.test(value);
const renderDetailRow = (label, value) => {
  details.append(make('div', 'detail-label', label));
  details.append(make('div', 'detail-value', value));
};
function selectNode(id, byUser = true) {
  selectedId = id;
  if (byUser) focusActive = true;
  const graph = GRAPHS[mode];
  const node = graph.nodes.find(item => item.id === id);
  details.replaceChildren();
  if (!node) {
    details.append(make('p', '', '리소스를 선택해 주세요.'));
    updateFocus();
    return;
  }
  details.append(make('h3', '', node.name || node.id));
  renderDetailRow('리소스 ID', node.id);
  renderDetailRow('리소스 종류', node.resource_type || node.type || 'unknown');
  renderDetailRow('Provider', node.provider || '—');
  const display = displayOf(id);
  if (display.cidr_block) {
    renderDetailRow(unresolved(display.cidr_block) ? 'CIDR (미해결 표현식)' : 'CIDR',display.cidr_block);
  }
  if (display.availability_zone) {
    renderDetailRow('가용 영역', display.availability_zone);
  }
  if (node.synthetic) renderDetailRow('주의', '분석기가 추론한 가상 리소스 (실제 AWS ID 아님)');
  const relationships = graph.edges.filter(edge => edge.source === id || edge.target === id);
  details.append(make('div','detail-label',`관련 연결 (${relationships.length})`));
  if (!relationships.length) details.append(make('p','','표시 가능한 연결 관계가 없습니다.'));
  relationships.forEach(edge => {
    const other = edge.source === id ? edge.target : edge.source;
    details.append(make('span','chip',`${edge.relation}: ${other}`));
  });
  if (mode === 'network_graph') {
    const rules = (graph.route_rules || []).filter(rule => rule.route_table === id || rule.target === id);
    if (rules.length) {
      details.append(make('div','detail-label',`연관 라우팅 규칙 (${rules.length})`));
      const list = make('ul','route-list');
      rules.forEach(rule => list.append(make('li','',`${rule.destination} → ${rule.target || '미확인'} [${rule.status}]`)));
      details.append(list);
    }
  }
  const raw = make('details','raw-metadata');
  const summary = make('summary','','그래프 노드 JSON 보기');
  raw.append(summary,make('pre','',JSON.stringify(node,null,2)));
  details.append(raw);
  updateFocus();
}
function updateFocus() {
  const graph = GRAPHS[mode];
  const active = focusActive && selectedId && graph.nodes.some(node => node.id === selectedId);
  const near = new Set(active ? [selectedId] : []);
  if (active) {
    for (const edge of graph.edges) {
      if (edge.source === selectedId) near.add(edge.target);
      if (edge.target === selectedId) near.add(edge.source);
    }
    if (mode === 'network_graph') for (const rule of graph.route_rules || []) {
      if (rule.route_table === selectedId && rule.target) near.add(rule.target);
      if (rule.target === selectedId) near.add(rule.route_table);
    }
  }
  nodeLayer.querySelectorAll('.node').forEach(element => {
    element.classList.toggle('selected', element.dataset.id === selectedId);
    element.classList.toggle('dimmed', Boolean(active) && !near.has(element.dataset.id));
    element.classList.toggle('connected', Boolean(active) && near.has(element.dataset.id) && element.dataset.id !== selectedId);
  });
  linkLayer.querySelectorAll('.link-path').forEach(element => {
    const connected = element.dataset.source === selectedId || element.dataset.target === selectedId;
    element.classList.toggle('dimmed', Boolean(active) && !connected);
    element.classList.toggle('focused', Boolean(active) && connected);
  });
}
function positionNetwork(graph) {
  const nodes = graph.nodes;
  const vpcs = nodes.filter(item => item.resource_type === 'vpc').sort((a,b) => a.id.localeCompare(b.id));
  const index = new Map(nodes.map(item => [item.id,item]));
  const assigned = new Set(), positions = new Map(), regions = [], parent = new Map();
  for (const edge of graph.edges) {
    if ((edge.relation === 'contains' || edge.relation === 'attached_to') && index.get(edge.source)?.resource_type === 'vpc') {
      if (!parent.has(edge.target)) parent.set(edge.target,edge.source);
    }
  }
  const kinds = ['subnet','instance','network_interface','route_table','default_route_table','internet_gateway','nat_gateway','security_group','network_acl'];
  let cursorY = 32, widest = 650;
  for (const vpc of vpcs) {
    assigned.add(vpc.id);
    const members = nodes.filter(item => parent.get(item.id) === vpc.id && item.id !== vpc.id);
    members.forEach(item => assigned.add(item.id));
    members.sort((a,b) => (kinds.indexOf(a.resource_type) === -1 ? 99 : kinds.indexOf(a.resource_type)) - (kinds.indexOf(b.resource_type) === -1 ? 99 : kinds.indexOf(b.resource_type)) || a.id.localeCompare(b.id));
    const groups = [];
    for (const item of members) {
      let group = groups.find(g => g.kind === item.resource_type);
      if (!group) { group = {kind:item.resource_type,items:[]}; groups.push(group); }
      group.items.push(item);
    }
    const cols = Math.min(3,Math.max(2,...groups.map(g => g.items.length)));
    const regionLeft = 30, regionWidth = Math.max(615,80+cols*STEP_X);
    positions.set(vpc.id,{x:regionLeft+28,y:cursorY+35,w:POS_W,h:POS_H});
    let y = cursorY + 127;
    for (const group of groups) {
      for (let i=0; i<group.items.length; i++) {
        const row = Math.floor(i/cols), col = i%cols;
        positions.set(group.items[i].id,{x:regionLeft+30+col*STEP_X,y:y+row*99,w:POS_W,h:POS_H});
      }
      y += Math.max(1,Math.ceil(group.items.length/cols))*99+12;
    }
    const height = Math.max(270,y-cursorY+12);
    regions.push({x:regionLeft,y:cursorY,w:regionWidth,h:height,name:`VPC · ${vpc.name || vpc.id}`});
    widest = Math.max(widest,regionLeft+regionWidth+30);
    cursorY += height + 35;
  }
  const loose = nodes.filter(item => !assigned.has(item.id)).sort((a,b) => a.id.localeCompare(b.id));
  if (loose.length) {
    const cols = Math.min(3,Math.max(2,loose.length));
    const w = Math.max(615,80+cols*STEP_X), h = 100+Math.ceil(loose.length/cols)*98;
    regions.push({x:30,y:cursorY,w,h,name:'연결 관계가 확인되지 않은 리소스'});
    loose.forEach((item,i) => positions.set(item.id,{x:60+(i%cols)*STEP_X,y:cursorY+56+Math.floor(i/cols)*98,w:POS_W,h:POS_H}));
    cursorY += h+35;
    widest = Math.max(widest,30+w+30);
  }
  return {positions,regions,width:widest,height:Math.max(450,cursorY+30)};
}
function positionReference(graph) {
  const nodes = [...graph.nodes].sort((a,b) => a.id.localeCompare(b.id));
  const ids = new Set(nodes.map(item=>item.id));
  const dependencies = new Map(nodes.map(item=>[item.id,new Set()]));
  for (const edge of graph.edges) {
    if (ids.has(edge.source) && ids.has(edge.target) && edge.source !== edge.target) dependencies.get(edge.source).add(edge.target);
  }
  const depthCache = new Map();
  function level(id,stack = new Set()) {
    if (depthCache.has(id)) return depthCache.get(id);
    if (stack.has(id)) return 0; // cycles are not interpreted as packet paths
    const nextStack = new Set(stack); nextStack.add(id);
    let depth = 0;
    for (const dep of dependencies.get(id) || []) depth = Math.max(depth,1+level(dep,nextStack));
    depth = Math.min(depth,nodes.length);
    depthCache.set(id,depth);
    return depth;
  }
  const levels = new Map();
  for (const node of nodes) {
    const d = level(node.id);
    if (!levels.has(d)) levels.set(d,[]);
    levels.get(d).push(node);
  }
  const positions = new Map();
  const maxColumns = nodes.length > 12 ? 4 : 3;
  const width = 90+maxColumns*275;
  let y = 55;
  for (const key of [...levels.keys()].sort((a,b)=>a-b)) {
    const row = levels.get(key);
    row.sort((a,b) => {
      const bary = item => {
        const deps = [...(dependencies.get(item.id) || [])].filter(id=>positions.has(id));
        if (!deps.length) return Number.POSITIVE_INFINITY;
        return deps.reduce((sum,id)=>sum+positions.get(id).x,0)/deps.length;
      };
      return bary(a)-bary(b) || a.id.localeCompare(b.id);
    });
    const rowsNeeded = Math.ceil(row.length/maxColumns);
    row.forEach((item,i) => {
      const thisRow = Math.floor(i/maxColumns), count = Math.min(maxColumns,row.length-thisRow*maxColumns);
      const col = i%maxColumns, offset = (maxColumns-count)*275/2;
      positions.set(item.id,{x:55+offset+col*275,y:y+thisRow*113,w:POS_W,h:POS_H});
    });
    y += rowsNeeded*113+22;
  }
  return {positions,regions:[],width,height:Math.max(450,y+35)};
}
function lineBetween(from,to,color,dash,relation,source,target) {
  const c1 = {x:from.x+from.w/2,y:from.y+from.h/2};
  const c2 = {x:to.x+to.w/2,y:to.y+to.h/2};
  const dx=c2.x-c1.x,dy=c2.y-c1.y;
  // Anchor links on node borders, not their centers.
  const horizontal = Math.abs(dx)/from.w > Math.abs(dy)/from.h;
  const x1 = horizontal ? c1.x+Math.sign(dx)*from.w/2 : c1.x;
  const y1 = horizontal ? c1.y : c1.y+Math.sign(dy)*from.h/2;
  const x2 = horizontal ? c2.x-Math.sign(dx)*to.w/2 : c2.x;
  const y2 = horizontal ? c2.y : c2.y-Math.sign(dy)*to.h/2;
  const delta = horizontal ? Math.max(30,Math.abs(x2-x1)*.45) : Math.max(30,Math.abs(y2-y1)*.45);
  const pathDef = horizontal
    ? `M${x1},${y1} C${x1+Math.sign(dx)*delta},${y1} ${x2-Math.sign(dx)*delta},${y2} ${x2},${y2}`
    : `M${x1},${y1} C${x1},${y1+Math.sign(dy)*delta} ${x2},${y2-Math.sign(dy)*delta} ${x2},${y2}`;
  const path = svgEl('path',{d:pathDef,fill:'none',stroke:color,'stroke-width':'2','stroke-opacity':'.85','stroke-dasharray':dash || 'none',class:'link-path'});
  path.dataset.source = source;
  path.dataset.target = target;
  const title=svgEl('title',{}); title.textContent=relation;
  path.append(title); linkLayer.append(path);
}
function setZoom(nextZoom,centerX,centerY) {
  if (!currentLayout) return;
  const oldZoom = zoom;
  const worldX = centerX === undefined ? (viewport.scrollLeft+viewport.clientWidth/2)/oldZoom : centerX;
  const worldY = centerY === undefined ? (viewport.scrollTop+viewport.clientHeight/2)/oldZoom : centerY;
  zoom = clamp(nextZoom,MIN_ZOOM,MAX_ZOOM);
  topology.style.transform=`scale(${zoom})`;
  stage.style.width=`${Math.ceil(currentLayout.width*zoom)}px`;
  stage.style.height=`${Math.ceil(currentLayout.height*zoom)}px`;
  zoomLabel.textContent=`${Math.round(zoom*100)}%`;
  viewport.scrollLeft=worldX*zoom-viewport.clientWidth/2;
  viewport.scrollTop=worldY*zoom-viewport.clientHeight/2;
}
function fitView() {
  if (!currentLayout) return;
  const availableW=Math.max(100,viewport.clientWidth-30);
  const availableH=Math.max(100,viewport.clientHeight-30);
  const fit=clamp(Math.min(availableW/currentLayout.width,availableH/currentLayout.height,1.5),MIN_ZOOM,MAX_ZOOM);
  setZoom(fit,currentLayout.width/2,currentLayout.height/2);
}
function render() {
  const graph=GRAPHS[mode];
  if (!graph) return;
  document.querySelectorAll('.tab').forEach(button => button.setAttribute('aria-pressed',String(button.dataset.mode===mode)));
  document.getElementById('view-title').textContent=mode==='network_graph'?'가상 네트워크 토폴로지':'Terraform 리소스 참조 관계';
  document.getElementById('node-count').textContent=graph.nodes.length;
  document.getElementById('edge-count').textContent=graph.edges.length;
  document.getElementById('route-count').textContent=(graph.route_rules||[]).length;
  document.getElementById('issue-count').textContent=(graph.issues||[]).length;
  const layout=mode==='network_graph'?positionNetwork(graph):positionReference(graph);
  currentLayout=layout;
  topology.style.width=`${layout.width}px`;
  topology.style.height=`${layout.height}px`;
  linkLayer.setAttribute('width',String(layout.width));linkLayer.setAttribute('height',String(layout.height));
  linkLayer.setAttribute('viewBox',`0 0 ${layout.width} ${layout.height}`);
  nodeLayer.replaceChildren(); regionLayer.replaceChildren(); linkLayer.replaceChildren();
  layout.regions.forEach(region => {
    const element=make('div','region');
    Object.assign(element.style,{left:`${region.x}px`,top:`${region.y}px`,width:`${region.w}px`,height:`${region.h}px`});
    element.append(make('div','region-label',region.name));regionLayer.append(element);
  });
  graph.edges.forEach(edge => {
    if (mode==='network_graph' && edge.relation==='contains') return;
    const from=layout.positions.get(edge.source),to=layout.positions.get(edge.target);
    if (!from || !to) return;
    const color=mode==='reference_graph'?'#9eacbb':edge.relation==='uses_route_table'?'#d58e24':'#7897c5';
    lineBetween(from,to,color,mode==='reference_graph'?'3 5':'6 5',edge.relation,edge.source,edge.target);
  });
  if (mode==='network_graph') (graph.route_rules||[]).forEach(rule => {
    const from=layout.positions.get(rule.route_table),to=layout.positions.get(rule.target);
    if (from&&to) lineBetween(from,to,'#24a184','3 6',`라우팅 규칙 ${rule.destination} (패킷 경로 아님)`,rule.route_table,rule.target);
  });
  graph.nodes.forEach(node => {
    const p=layout.positions.get(node.id);if(!p)return;
    const type=node.resource_type || node.type || 'resource';
    const element=make('button','node '+type+(node.synthetic?' synthetic':''));
    element.type='button';element.dataset.id=node.id;element.title=node.id;
    Object.assign(element.style,{left:`${p.x}px`,top:`${p.y}px`,width:`${p.w}px`});
    element.append(make('div','type',type.replaceAll('_',' ')));
    element.append(make('div','name',node.name||node.id));
    const cidr=displayOf(node.id).cidr_block;
    if (cidr) element.append(make('div','cidr',unresolved(cidr)?'CIDR: 미해결':cidr));
    element.append(make('div','id',node.id));
    element.addEventListener('click',()=>selectNode(node.id,true));
    nodeLayer.append(element);
  });
  if (!selectedId || !graph.nodes.some(node=>node.id===selectedId)) {
    selectedId=graph.nodes.length ? graph.nodes[0].id : null;
    focusActive=false;
  }
  if (selectedId) selectNode(selectedId,false);
  else details.replaceChildren(make('p','','표시할 인프라 리소스가 없습니다.'));
  if ((graph.issues||[]).length) {
    const issueBox=make('div','issue-box');
    issueBox.append(make('strong','',`그래프 문제: ${graph.issues.length}건`));
    graph.issues.slice(0,10).forEach(issue=>issueBox.append(make('p','',JSON.stringify(issue))));
    details.append(issueBox);
  }
  fitView();
}
// Interactive controls
for (const button of document.querySelectorAll('.tab')) {
  button.addEventListener('click',()=>{mode=button.dataset.mode;render();});
}
document.getElementById('zoom-in').addEventListener('click',()=>setZoom(zoom*1.2));
document.getElementById('zoom-out').addEventListener('click',()=>setZoom(zoom/1.2));
document.getElementById('zoom-fit').addEventListener('click',fitView);
document.getElementById('zoom-reset').addEventListener('click',()=>setZoom(1));
viewport.addEventListener('wheel',event=>{
  if (!event.ctrlKey || !currentLayout) return;
  event.preventDefault();
  const bounds=viewport.getBoundingClientRect();
  const wx=(viewport.scrollLeft+event.clientX-bounds.left)/zoom;
  const wy=(viewport.scrollTop+event.clientY-bounds.top)/zoom;
  const factor=event.deltaY<0 ? 1.12 : 1/1.12;
  // Keep the mouse coordinate anchored.
  const next=clamp(zoom*factor,MIN_ZOOM,MAX_ZOOM);
  zoom=next;
  topology.style.transform=`scale(${zoom})`;
  stage.style.width=`${Math.ceil(currentLayout.width*zoom)}px`;
  stage.style.height=`${Math.ceil(currentLayout.height*zoom)}px`;
  zoomLabel.textContent=`${Math.round(zoom*100)}%`;
  viewport.scrollLeft=wx*zoom-(event.clientX-bounds.left);
  viewport.scrollTop=wy*zoom-(event.clientY-bounds.top);
},{passive:false});
let drag=null;
viewport.addEventListener('pointerdown',event=>{
  if (event.button!==0 || event.target.closest('.node') || event.target.closest('button')) return;
  drag={x:event.clientX,y:event.clientY,left:viewport.scrollLeft,top:viewport.scrollTop};
  viewport.classList.add('dragging');
  viewport.setPointerCapture(event.pointerId);
});
viewport.addEventListener('pointermove',event=>{
  if (!drag) return;
  viewport.scrollLeft=drag.left-(event.clientX-drag.x);
  viewport.scrollTop=drag.top-(event.clientY-drag.y);
});
function finishDrag(){drag=null;viewport.classList.remove('dragging');}
viewport.addEventListener('pointerup',finishDrag);
viewport.addEventListener('pointercancel',finishDrag);
viewport.addEventListener('keydown',event=>{
  if (event.key==='+' || event.key==='=') {event.preventDefault();setZoom(zoom*1.2);}
  if (event.key==='-') {event.preventDefault();setZoom(zoom/1.2);}
  if (event.key==='0') {event.preventDefault();fitView();}
});
render();
  </script>
</body>
</html>

__CLOUDPATH_PHASE32_FILE_1_END__

# scripts/export_topology.py
mkdir -p "$(dirname "scripts/export_topology.py")"
if [[ -f "scripts/export_topology.py" ]]; then mkdir -p "$BACKUP/$(dirname "scripts/export_topology.py")"; cp -p "scripts/export_topology.py" "$BACKUP/scripts/export_topology.py"; fi
cat > 'scripts/export_topology.py' <<'__CLOUDPATH_PHASE32_FILE_2_END__'
"""Export deployment-free Terraform infrastructure topology to interactive HTML."""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.iac.terraform_parser import parse_terraform
from backend.analyzer.graph_analyzer import analyze_graphs
from backend.output.topology_html import build_resource_display, render_topology_html


def main():
    parser = argparse.ArgumentParser(description="CloudPath Analyzer Phase 3-2 HTML exporter")
    parser.add_argument("--terraform", default="samples/terraform/main.tf", help="Terraform HCL file")
    parser.add_argument("--output", default="outputs/topology.html", help="Generated offline HTML file")
    args = parser.parse_args()
    terraform = Path(args.terraform)
    if not terraform.is_absolute():
        terraform = PROJECT_ROOT / terraform
    target = Path(args.output)
    if not target.is_absolute():
        target = PROJECT_ROOT / target

    resources = parse_terraform(terraform)
    graphs = analyze_graphs(resources)
    display = build_resource_display(resources)
    result = render_topology_html(graphs, target, resource_display=display)
    print(f"[OK] HTML topology generated: {result}")
    for name, graph in graphs.items():
        print(f"  {name}: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges, {len(graph.get('issues', []))} issues")
    print("Note: configuration links are NOT packet paths; unresolved Terraform values remain unresolved.")


if __name__ == "__main__":
    main()

__CLOUDPATH_PHASE32_FILE_2_END__

# tests/test_topology_navigation.py
mkdir -p "$(dirname "tests/test_topology_navigation.py")"
if [[ -f "tests/test_topology_navigation.py" ]]; then mkdir -p "$BACKUP/$(dirname "tests/test_topology_navigation.py")"; cp -p "tests/test_topology_navigation.py" "$BACKUP/tests/test_topology_navigation.py"; fi
cat > 'tests/test_topology_navigation.py' <<'__CLOUDPATH_PHASE32_FILE_3_END__'
"""Phase 3-2 regression checks for view navigation and safe CIDR labels."""

import json
import re
from pathlib import Path

from backend.iac.terraform_parser import parse_terraform
from backend.analyzer.graph_analyzer import analyze_graphs
from backend.output.topology_html import build_resource_display, render_topology_html


def _graphs_and_resources():
    resources = parse_terraform("samples/terraform/main.tf")
    return analyze_graphs(resources), resources


def _payload(html):
    match = re.search(r'<script type="application/json" id="graph-data">(.*?)</script>', html, re.S)
    assert match, "graph-data JSON script missing"
    return json.loads(match.group(1))


def test_display_metadata_includes_defined_cidr():
    _, resources = _graphs_and_resources()
    display = build_resource_display(resources)
    assert display["aws_vpc.main"]["cidr_block"] == "10.0.0.0/16"
    assert display["aws_subnet.public"]["cidr_block"] == "10.0.1.0/24"


def test_display_metadata_allowlist_does_not_publish_secrets():
    _, resources = _graphs_and_resources()
    resources[0].attributes["secret_token"] = "DO_NOT_EXPORT"
    resources[0].attributes["password"] = "DO_NOT_EXPORT"
    display = build_resource_display(resources)
    assert "DO_NOT_EXPORT" not in json.dumps(display)
    assert set(display[resources[0].id]) <= {"cidr_block", "availability_zone"}


def test_exporter_includes_optional_metadata_and_both_graphs(tmp_path):
    graphs, resources = _graphs_and_resources()
    output = render_topology_html(graphs, tmp_path / "viewer.html",resource_display=build_resource_display(resources))
    payload = _payload(output.read_text(encoding="utf-8"))
    assert payload["resource_display"]["aws_vpc.main"]["cidr_block"] == "10.0.0.0/16"
    assert payload["network_graph"]["metadata"]["packet_path_available"] is False
    assert payload["reference_graph"]["nodes"]


def test_phase31_exporter_signature_unchanged(tmp_path):
    graphs, _ = _graphs_and_resources()
    output = render_topology_html(graphs, tmp_path / "viewer.html")
    assert _payload(output.read_text(encoding="utf-8"))["resource_display"] == {}


def test_user_controlled_metadata_script_escape(tmp_path):
    graphs, _ = _graphs_and_resources()
    attack = '</script><script>alert("injection")</script>'
    output = render_topology_html(graphs,tmp_path / "viewer.html", resource_display={"aws_vpc.main":{"cidr_block":attack}})
    html = output.read_text(encoding="utf-8")
    assert attack not in html
    assert _payload(html)["resource_display"]["aws_vpc.main"]["cidr_block"] == attack


def test_html_has_zoom_pan_fit_and_accessible_labels(tmp_path):
    graphs, _ = _graphs_and_resources()
    html = render_topology_html(graphs,tmp_path / "viewer.html").read_text(encoding="utf-8")
    for part in ('id="canvas-viewport"','id="canvas-stage"','id="zoom-in"',
                 'id="zoom-out"','id="zoom-fit"','id="zoom-reset"',
                 'id="zoom-label"','aria-label="확대"','aria-label="축소"'):
        assert part in html
    assert 'function fitView()' in html
    assert 'function setZoom(' in html


def test_node_highlighting_and_reference_mode_stay_separate(tmp_path):
    graphs,_ = _graphs_and_resources()
    html = render_topology_html(graphs,tmp_path / "viewer.html").read_text(encoding="utf-8")
    assert "function updateFocus()" in html
    assert "function positionReference(graph)" in html
    assert "function positionNetwork(graph)" in html
    assert "packet_traversable" in html
    assert "실제 패킷 이동 경로가 아닙니다" in html


def test_unresolved_cidr_is_not_mislabeled_resolved(tmp_path):
    graphs,_ = _graphs_and_resources()
    html = render_topology_html(
        graphs,tmp_path / "viewer.html",resource_display={"aws_vpc.main":{"cidr_block":"${var.vpc_cidr}"}}
    ).read_text(encoding="utf-8")
    assert '${var.vpc_cidr}' in _payload(html)["resource_display"]["aws_vpc.main"]["cidr_block"]
    assert "CIDR: 미해결" in html

__CLOUDPATH_PHASE32_FILE_3_END__

# docs/PHASE_3_2_DESIGN.md
mkdir -p "$(dirname "docs/PHASE_3_2_DESIGN.md")"
if [[ -f "docs/PHASE_3_2_DESIGN.md" ]]; then mkdir -p "$BACKUP/$(dirname "docs/PHASE_3_2_DESIGN.md")"; cp -p "docs/PHASE_3_2_DESIGN.md" "$BACKUP/docs/PHASE_3_2_DESIGN.md"; fi
cat > 'docs/PHASE_3_2_DESIGN.md' <<'__CLOUDPATH_PHASE32_FILE_4_END__'
# CloudPath Analyzer — Phase 3-2: Topology Navigation

- 기준: `PROJECT_VISION.md` v1.2 / `project_manifest.json` v1.2
- 범위: **구성 관계 그래프를 탐색하는 UX 개선**
- 실제 클라우드 리소스 배포 / AWS API 호출: 없음
- 테마·리소스별 색상·장애 표시 색상: **미확정이며 이번 단계에서 결정하지 않음**

## 구현 항목

1. **화면 맞춤 및 배율 제어**: Fit, 확대/축소, 100%, Ctrl+휠. 캔버스의 뷰포트 크기가 변할 때 스크롤 가능한 영역을 해당 배율에 맞춰 갱신한다.
2. **이동**: 빈 캔버스를 드래그해서 이동. Node의 기본 클릭 동작은 보존한다. 키보드 포커스 시 `+`, `-`, `0` 단축키 제공.
3. **연관 관계 강조**: 사용자가 노드를 선택하면 직접 연결된 노드와 연결선이 강조되고 관계없는 요소는 흐려진다. VPC의 `contains` 관계는 패킷 홉이 아니라 영역으로 표현한다.
4. **CIDR 등 안전한 표시 정보**: 기존 그래프 모델을 수정하지 않고 `resource_display`로 `cidr_block`, `availability_zone`만 전달한다. Terraform의 다른 전체 속성은 HTML에 자동 삽입하지 않는다. `${var...}` 등 미해결 표현식은 해결된 값으로 표시하지 않는다.
5. **정보 패널 간소화**: 주요 식별 정보와 관계/라우팅 규칙 우선, 원본 노드 JSON은 펼치기 선택형으로 표시.
6. **참조 그래프 배치 개선**: 참조 의존성 깊이와 연결 관계를 고려한 결정적 계층 배치. 순환 참조를 실제 경로로 해석하지 않는다.

## 계층 및 데이터 의미

- `network_graph`: 구성 관계. `contains`, `uses_route_table`, `attached_to` 등의 간선은 패킷 경유 여부가 아님.
- `reference_graph`: HCL 리소스 참조 관계. 실제 통신 가능성 아님.
- `resource_display`: 표시용 최소 속성. 분석기 판단에 반영되지 않음.
- `Packet Trace View`: 별도 화면으로 설계 확정, **현재 미구현**. 여기의 구성 간선을 가짜 패킷 경로로 그리지 않는다.
- 새로운 `build_resource_display`는 별도 렌더링 계층으로, 기존 `analyze_graphs`, `analyze_route`, `analyze_communication`의 API는 유지된다.

## 파일

- `frontend/static/topology_viewer.html` : 배율, 화면 맞춤, 노드 하이라이트, 배치, 상세 패널
- `backend/output/topology_html.py` : 선택 속성 전달 및 안전한 JSON 삽입
- `scripts/export_topology.py` : Terraform 리소스에서 표시 메타데이터를 추출하여 렌더러로 전달
- `tests/test_topology_navigation.py` : 새 회귀 테스트 8개

## 검증 목표

- 기존 57개 회귀 테스트 + 신규 8개 = **65 PASS 목표**
- 두 그래프 전환, Fit/Zoom/100%, 노드 클릭 강조, CIDR 표시, 원본 JSON 접기 확인
- 입력 CIDR에 HTML/스크립트 특수문자가 포함되더라도 실행 가능한 HTML로 삽입되지 않음
- 표시할 CIDR이 없는 리소스에는 값을 임의 생성하지 않음

## 알려진 제한

- 참조 그래프의 레이아웃은 외부 배치 엔진 없이 적용한 결정적 휴리스틱이다. 연결선 교차 최소화, 대규모 VPC 자동 영역화, 사용자 개별 노드 배치 저장은 다음 과제이다.
- 축소해서 볼 때 글자도 작아지므로 실제 분석에서는 확대 상태의 상세 패널을 함께 활용한다.
- 장애 진단 오버레이 / 시뮬레이션 애니메이션은 실제 패킷 분석 엔진 구현 후 별도 `Packet Trace View`에 적용한다.
- 성능 병목은 이번 단계에 포함되지 않으며 `Graph Issues: 0`은 인프라 정상 통신의 증명이 아니다.

## 다음 작업 후보

- Phase 3-3: 여러 VPC, AZ, Subnet 및 리소스가 포함된 대규모 시나리오에서 레이아웃/가독성 평가
- `docs/UI_VISUALIZATION_RESEARCH.md`에서 다크/라이트, 장애 표시, 리소스 색상, 간선 표현 후보 검증
- Package-friendly 모듈형 프런트엔드 구조로 전환 여부 검토 (기능 필요성에 따라 결정)

__CLOUDPATH_PHASE32_FILE_4_END__

echo "[1/3] Python 문법 검사"
python -m py_compile \
  backend/output/topology_html.py \
  scripts/export_topology.py \
  tests/test_topology_navigation.py

echo "[2/3] 전체 pytest 검사 (기존 57 + 신규 8 = 65 예상)"
python -m pytest -q

echo "[3/3] HTML 재생성"
python scripts/export_topology.py --terraform samples/terraform/main.tf --output outputs/topology.html

echo "[OK] Phase 3-2 설치 및 로컬 테스트 완료"
echo "[INFO] 브라우저 URL: http://localhost:8000/outputs/topology.html"
echo "[INFO] 브라우저 캐시가 보이면 Ctrl+Shift+R로 새로고침하세요."
echo "[INFO] Git 변경 사항:"
git status --short 2>/dev/null || true
