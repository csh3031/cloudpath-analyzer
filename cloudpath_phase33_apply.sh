#!/usr/bin/env bash
set -euo pipefail
ROOT="/home/soldesk/cloudpath-analyzer"
if [[ ! -f "$ROOT/backend/analyzer/graph_analyzer.py" || ! -f "$ROOT/backend/output/topology_html.py" || ! -f "$ROOT/frontend/static/topology_viewer.html" || ! -f "$ROOT/scripts/export_topology.py" ]]; then
  echo "[ERROR] Phase 3-2 프로젝트 파일을 찾지 못했습니다: $ROOT" >&2
  exit 1
fi
cd "$ROOT"
STAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP="/home/soldesk/cloudpath-phase33-backups/$STAMP"
mkdir -p "$BACKUP"
echo "[INFO] Phase 3-3: 의미 기반 네트워크 구성도 / IaC 참조 그래프"
echo "[INFO] 백업 경로: $BACKUP"

mkdir -p "$(dirname "frontend/static/topology_viewer.html")"
if [[ -f "frontend/static/topology_viewer.html" ]]; then
  mkdir -p "$BACKUP/$(dirname "frontend/static/topology_viewer.html")"
  cp -p "frontend/static/topology_viewer.html" "$BACKUP/frontend/static/topology_viewer.html"
fi
cat > 'frontend/static/topology_viewer.html' <<'__CLOUDPATH_PHASE33_FILE_0_END__'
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
    .node-note { font-size:9px; color:#526780; margin:4px 0 2px; line-height:1.3; }
    .node.vpc .node-note { color:#f3f7ff; }
    .node { min-height:80px; }
    .region { pointer-events:none; }
    .egress-region { border:1px solid #9fd2d3; background:#e0f7f21f; }
    .internal-region { border:1px dashed #a9bcd5; background:#eff2f83b; }
    .external-region { border:1px dashed #c2c7d0; background:#f5f7fb; }
    .other-region,.unresolved-region { border:1px dashed #afb7c6; background:#f3f5f8; }
    .reference-column { border:1px dashed #c3cfdf; background:#eef3f93b; }
    .region-label { max-width:95%; line-height:1.4; }
    .node.route_table { background:#fffdf8; }
    .node.route_table_association { background:#f7f9fc; border-left-width:2px; }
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
    <div><div class="brand">CloudPath <span>Analyzer</span></div><div class="subtitle">Phase 3-3 · 의미 기반 인프라 구성도</div></div>
    <nav id="graph-mode" class="tabs" aria-label="그래프 종류">
      <button class="tab" data-mode="network_graph" aria-pressed="true">Network Topology</button>
      <button class="tab" data-mode="reference_graph" aria-pressed="false">IaC 참조 관계</button>
    </nav>
  </header>
  <main class="shell">
    <div class="notice" id="mode-notice"><strong>구성 관계도</strong> · 라우팅 대상과 정책 연결을 나타냅니다. <strong>실제 패킷 이동 경로가 아닙니다.</strong> 서브넷 분류는 확인 가능한 경로 설정에 근거하며, 인터넷 접속 성공을 보장하지 않습니다.</div>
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
        <div id="graph-legend" class="legend"><span class="legend-item"><span class="line"></span> VPC·Subnet 논리 영역</span><span class="legend-item"><span class="line dashed"></span> Route Table 적용 관계</span><span class="legend-item"><span class="line route"></span> 라우트 대상 (패킷 경로 아님)</span></div>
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
// Phase 3-3: semantic configuration diagrams, NEVER simulated packet hops.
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
function routeEvidenceForSubnet(graph, subnetId, tableId, vpcId, index) {
  // Never determine public/private status from a subnet name or UI position.
  if (!tableId) return {kind:'unknown',label:'Route Table 확인 불가',reason:'경로 미확인'};
  const rules = (graph.route_rules || []).filter(rule => rule.route_table === tableId);
  const defaultRules = rules.filter(rule => rule.destination === '0.0.0.0/0');
  if (defaultRules.some(rule => rule.status !== 'RESOLVED'))
    return {kind:'unknown',label:'기본경로 해석 불가',reason:'미해결 라우팅 규칙'};
  const internet = defaultRules.find(rule => {
    if (rule.target_kind !== 'gateway_id' || rule.status !== 'RESOLVED') return false;
    if (index.get(rule.target)?.resource_type !== 'internet_gateway') return false;
    return graph.edges.some(edge => edge.source === vpcId && edge.target === rule.target && edge.relation === 'attached_to');
  });
  if (internet) return {kind:'igw',label:'IGW 기본경로 구성',reason:'0.0.0.0/0 → IGW (접속 성공 미판정)'};
  if (defaultRules.some(rule => rule.status === 'RESOLVED' && rule.target_kind === 'nat_gateway_id'))
    return {kind:'nat',label:'NAT 기본경로 구성',reason:'0.0.0.0/0 → NAT (직접 IGW 아님)'};
  if (defaultRules.length) return {kind:'other',label:'기타 기본경로 구성',reason:'0.0.0.0/0 대상 확인 필요'};
  return {kind:'no_igw',label:'IGW 기본경로 없음',reason:'제공된 구성에 IGW 기본경로 없음 (격리 판정 아님)'};
}
function positionNetwork(graph) {
  // Presentation layout: placement and routing policy, not a packet forwarding graph.
  const nodes = graph.nodes, index = new Map(nodes.map(node => [node.id,node]));
  const vpcs = nodes.filter(n => n.resource_type === 'vpc').sort((a,b)=>a.id.localeCompare(b.id));
  const positions = new Map(), regions = [], labels = new Map(), assigned = new Set();
  const parent = new Map(), subnetTable = new Map();
  for (const edge of graph.edges) {
    if (edge.relation === 'contains' || edge.relation === 'attached_to') parent.set(edge.target,edge.source);
    if (edge.relation === 'uses_route_table') subnetTable.set(edge.source,edge.target);
  }
  function rootVpc(id) {
    let cur=id;const seen = new Set();
    while (parent.has(cur) && !seen.has(cur)) {
      seen.add(cur);cur=parent.get(cur);
      if (index.get(cur)?.resource_type === 'vpc') return cur;
    }
    return null;
  }
  let cursorY=120, maxWidth=1230;
  for (const vpc of vpcs) {
    const baseX=38, width=1140, leftX=90, rightX=624, laneW=500;
    const allSubnets = nodes.filter(n => n.resource_type==='subnet' && rootVpc(n.id)===vpc.id).sort((a,b)=>a.id.localeCompare(b.id));
    const groups={igw:[],nat:[],no_igw:[],other:[],unknown:[]};
    for (const subnet of allSubnets) {
      const label=routeEvidenceForSubnet(graph,subnet.id,subnetTable.get(subnet.id),vpc.id,index);
      groups[label.kind].push(subnet);labels.set(subnet.id,label.reason);
    }
    // Public-facing and internal are path configuration *groups* rather than physical serial hops.
    const outbound=[...groups.igw,...groups.nat];
    const internal=[...groups.no_igw,...groups.other,...groups.unknown];
    const maxLane=Math.max(1,outbound.length,internal.length);
    const laneY=cursorY+198, pairStep=194;
    const minHeight=laneY-cursorY+maxLane*pairStep+114;
    const height=Math.max(460,minHeight);
    const internetGateways=nodes.filter(n=>n.resource_type==='internet_gateway' && parent.get(n.id)===vpc.id).sort((a,b)=>a.id.localeCompare(b.id));
    regions.push({x:baseX,y:cursorY,w:width,h:height,name:`VPC 구성 영역 · ${vpc.name||vpc.id}`,kind:'vpc-region'});
    if (internetGateways.length) {
      regions.push({x:baseX+680,y:cursorY-94,w:380,h:66,name:'외부 인터넷 (설명용 영역 · 실제 AWS 리소스 아님)',kind:'external-region'});
    }
    regions.push({x:leftX-15,y:laneY-57,w:laneW,h:height-(laneY-cursorY)+5,name:'기본 출구 경로가 정의된 서브넷 (직접 IGW 또는 NAT)',kind:'egress-region'});
    regions.push({x:rightX-15,y:laneY-57,w:laneW,h:height-(laneY-cursorY)+5,name:'IGW 기본경로 미설정·기타·미확인 서브넷',kind:'internal-region'});
    positions.set(vpc.id,{x:baseX+26,y:cursorY+27,w:POS_W,h:POS_H});assigned.add(vpc.id);
    internetGateways.forEach((igw,i)=>{
      positions.set(igw.id,{x:baseX+width-252-(i%2)*232,y:cursorY+45+Math.floor(i/2)*77,w:POS_W,h:POS_H});assigned.add(igw.id);
    });
    const placedTables=new Set();
    function positionLane(subnets,x) {
      subnets.forEach((subnet,i)=>{
        const y=laneY+i*pairStep;
        positions.set(subnet.id,{x,y,w:POS_W,h:POS_H});assigned.add(subnet.id);
        const tableId=subnetTable.get(subnet.id);
        if (tableId && index.has(tableId) && !placedTables.has(tableId)) {
          positions.set(tableId,{x:x+229,y:y+2,w:POS_W,h:POS_H});
          assigned.add(tableId);placedTables.add(tableId);
          labels.set(tableId,'서브넷에 적용된 라우팅 정책 (패킷 홉 아님)');
        }
        // Children of the subnet appear beneath it only when a real contains relation exists.
        const children=nodes.filter(n=>parent.get(n.id)===subnet.id && !assigned.has(n.id))
          .sort((a,b)=>a.id.localeCompare(b.id));
        children.forEach((n,j)=>{
          positions.set(n.id,{x:x+(j%2)*214,y:y+83+Math.floor(j/2)*78,w:POS_W,h:POS_H});assigned.add(n.id);
        });
      });
    }
    positionLane(outbound,leftX); positionLane(internal,rightX);
    const loose=nodes.filter(n=>!assigned.has(n.id) && rootVpc(n.id)===vpc.id && n.resource_type!=='subnet');
    const remainingTables=loose.filter(n=>n.resource_type==='route_table');
    const remainingOther=loose.filter(n=>n.resource_type!=='route_table');
    const remaining=[...remainingTables,...remainingOther].sort((a,b)=>a.id.localeCompare(b.id));
    if (remaining.length) {
      const otherY=cursorY+height-16;
      regions.push({x:leftX-15,y:otherY,w:1034,h:107+Math.floor((remaining.length-1)/4)*90,name:'기타 VPC 정책·리소스 (적용 관계 또는 속성 미확인)',kind:'other-region'});
      remaining.forEach((n,i)=>{
        positions.set(n.id,{x:leftX+(i%4)*256,y:otherY+36+Math.floor(i/4)*90,w:POS_W,h:POS_H});assigned.add(n.id);
      });
      cursorY=otherY+150+Math.floor((remaining.length-1)/4)*90+60;
    } else cursorY+=height+135;
  }
  const loose = nodes.filter(n=>!assigned.has(n.id)).sort((a,b)=>a.id.localeCompare(b.id));
  if (loose.length) {
    const rows=Math.ceil(loose.length/4);
    regions.push({x:38,y:cursorY,w:1140,h:75+rows*95,name:'연결 관계 미확인·VPC 외부 리소스 (임의 연결 없음)',kind:'unresolved-region'});
    loose.forEach((node,i)=>positions.set(node.id,{x:72+(i%4)*265,y:cursorY+45+Math.floor(i/4)*95,w:POS_W,h:POS_H}));
    cursorY+=75+rows*95+40;
  }
  return {positions,regions,labels,width:maxWidth,height:Math.max(470,cursorY+30)};
}
function positionReference(graph) {
  // A code-dependency graph. Classify by Terraform resource roles, not packet flow.
  const nodes=[...graph.nodes].sort((a,b)=>a.id.localeCompare(b.id));
  const groups=[
    {name:'기반 리소스 (VPC)',types:new Set(['vpc'])},
    {name:'네트워크 구성 (Subnet / Gateway / Route Table)',types:new Set(['subnet','route_table','default_route_table','internet_gateway','nat_gateway'])},
    {name:'관계 정의 (Association / Route)',types:new Set(['route_table_association','main_route_table_association','route'])},
    {name:'기타 리소스·정책',types:null},
  ];
  const groupsWithNodes=groups.map(g=>({name:g.name,nodes:nodes.filter(n=>g.types?g.types.has(n.resource_type):!groups.slice(0,3).some(prev=>prev.types.has(n.resource_type)))})).filter(g=>g.nodes.length);
  const positions=new Map(),regions=[],labels=new Map();
  const x=40,w=265,gap=22,y=60;
  let maxH=380;
  groupsWithNodes.forEach((group,i)=>{
    const colX=x+i*(w+gap);
    const regionHeight=80+group.nodes.length*102;
    maxH=Math.max(maxH,regionHeight);
    regions.push({x:colX,y:25,w,h:regionHeight,name:group.name,kind:'reference-column'});
    group.nodes.forEach((node,j)=>{
      positions.set(node.id,{x:colX+24,y:y+j*102,w:POS_W,h:POS_H});
      if (node.resource_type==='route_table_association') labels.set(node.id,'서브넷 ↔ Route Table 연결 정의');
    });
  });
  return {positions,regions,labels,width:Math.max(690,55+groupsWithNodes.length*(w+gap)),height:maxH+70};
}
function lineBetween(from,to,color,dash,relation,source,target,directed=false) {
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
  const path = svgEl('path',{d:pathDef,fill:'none',stroke:color,'stroke-width':'2','stroke-opacity':'.85','stroke-dasharray':dash || 'none',class:'link-path',...(directed?{'marker-end':'url(#reference-arrow)'}:{})});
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
  document.getElementById('view-title').textContent=mode==='network_graph'?'가상 네트워크 구성도 (라우팅 정책 포함)':'IaC 참조·의존성 그래프 (패킷 경로 아님)';
  document.getElementById('mode-notice').textContent=mode==='network_graph'
    ? '서브넷은 확인된 기본 경로 대상에 따라 그룹화했습니다. 위치는 실제 통신 순서가 아니며, IGW 경로만으로 인터넷 접속 성공을 보장하지 않습니다.'
    : '참조 방향은 Terraform에서 A가 B를 참조하는 A → B 방향입니다. 배치된 상자와 선은 네트워크의 패킷 이동을 뜻하지 않습니다.';
  document.getElementById('graph-legend').textContent=mode==='network_graph'
    ? '구조도: VPC 내부의 서브넷·정책 적용 관계 / 청록색 점선은 Route Table에 정의된 대상 (패킷 홉 아님)'
    : 'IaC 참조 그래프: 기반 리소스 → 네트워크 구성 → 연결 정의로 분류 (참조 방향은 화살표로 표시)';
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
  // SVG arrowheads only indicate Terraform reference direction, never packet direction.
  if (mode==='reference_graph') {
    const defs=svgEl('defs',{});
    const marker=svgEl('marker',{id:'reference-arrow',markerWidth:'8',markerHeight:'8',refX:'7',refY:'3',orient:'auto',markerUnits:'strokeWidth'});
    marker.append(svgEl('path',{d:'M0,0 L0,6 L7,3 z',fill:'#7D91A8'}));
    defs.append(marker);linkLayer.append(defs);
  }
  layout.regions.forEach(region => {
    const element=make('div','region '+(region.kind||''));
    Object.assign(element.style,{left:`${region.x}px`,top:`${region.y}px`,width:`${region.w}px`,height:`${region.h}px`});
    element.append(make('div','region-label',region.name));regionLayer.append(element);
  });
  graph.edges.forEach(edge => {
    if (mode==='network_graph' && edge.relation==='contains') return;
    const from=layout.positions.get(edge.source),to=layout.positions.get(edge.target);
    if (!from || !to) return;
    const color=mode==='reference_graph'?'#7D91A8':edge.relation==='uses_route_table'?'#d58e24':'#7897c5';
    // Reference edges are direction-aware; topology edges are configuration only.
    lineBetween(from,to,color,mode==='reference_graph'?'3 5':'6 5',edge.relation,edge.source,edge.target,mode==='reference_graph');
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
    const nodeNote=layout.labels && layout.labels.get(node.id);
    if (nodeNote) element.append(make('div','node-note',nodeNote));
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
__CLOUDPATH_PHASE33_FILE_0_END__

mkdir -p "$(dirname "tests/test_topology_semantic_layout.py")"
if [[ -f "tests/test_topology_semantic_layout.py" ]]; then
  mkdir -p "$BACKUP/$(dirname "tests/test_topology_semantic_layout.py")"
  cp -p "tests/test_topology_semantic_layout.py" "$BACKUP/tests/test_topology_semantic_layout.py"
fi
cat > 'tests/test_topology_semantic_layout.py' <<'__CLOUDPATH_PHASE33_FILE_1_END__'
"""Phase 3-3: semantic UI regression tests with no browser dependency.

These tests exercise the exported HTML contract, not packet reachability.
"""

import json
import re
from pathlib import Path

from backend.iac.terraform_parser import parse_terraform
from backend.analyzer.graph_analyzer import analyze_graphs
from backend.output.topology_html import build_resource_display, render_topology_html


def html_for_sample(tmp_path):
    resources = parse_terraform("samples/terraform/main.tf")
    graphs = analyze_graphs(resources)
    exported = render_topology_html(
        graphs,
        tmp_path / "topology.html",
        resource_display=build_resource_display(resources),
    )
    return exported.read_text(encoding="utf-8")


def payload_of(html):
    match = re.search(r'<script type="application/json" id="graph-data">(.*?)</script>', html, re.S)
    assert match
    return json.loads(match.group(1))


def test_semantic_network_and_iac_views_remain_separate(tmp_path):
    html = html_for_sample(tmp_path)
    assert 'data-mode="network_graph"' in html
    assert 'data-mode="reference_graph"' in html
    assert 'IaC 참조 관계' in html
    assert '가상 네트워크 구성도' in html


def test_subnet_role_comes_from_route_rules_not_resource_names(tmp_path):
    html = html_for_sample(tmp_path)
    assert 'function routeEvidenceForSubnet(graph, subnetId, tableId, vpcId, index)' in html
    assert "rule.destination === '0.0.0.0/0'" in html
    assert "rule.target_kind !== 'gateway_id'" in html
    assert "edge.relation === 'attached_to'" in html
    assert "subnet.name === 'public'" not in html
    assert "subnet.name === 'private'" not in html


def test_vpc_and_subnet_policy_layout_are_not_packet_hops(tmp_path):
    html = html_for_sample(tmp_path)
    for segment in (
        'function positionNetwork(graph)',
        'subnetTable = new Map()',
        "edge.relation === 'uses_route_table'",
        "kind:'egress-region'",
        "kind:'internal-region'",
        "kind:'external-region'",
        '서브넷에 적용된 라우팅 정책 (패킷 홉 아님)',
    ):
        assert segment in html
    data = payload_of(html)
    assert all(e['packet_traversable'] is False for e in data['network_graph']['edges'])
    assert all(r['packet_traversable'] is False for r in data['network_graph']['route_rules'])


def test_no_fake_external_internet_resource_in_graph(tmp_path):
    html = html_for_sample(tmp_path)
    data = payload_of(html)
    ids = {node['id'] for node in data['network_graph']['nodes']}
    assert 'internet' not in ids
    assert not any(node['resource_type'] == 'internet' for node in data['network_graph']['nodes'])
    assert '외부 인터넷 (설명용 영역 · 실제 AWS 리소스 아님)' in html


def test_reference_view_shows_dependency_direction_without_packet_claim(tmp_path):
    html = html_for_sample(tmp_path)
    assert 'function positionReference(graph)' in html
    assert "name:'기반 리소스 (VPC)'" in html
    assert "name:'관계 정의 (Association / Route)'" in html
    assert "id:'reference-arrow'" in html
    assert 'Terraform에서 A가 B를 참조하는 A → B 방향' in html


def test_preexisting_zoom_and_selection_behaviors_preserved(tmp_path):
    html = html_for_sample(tmp_path)
    assert 'function fitView()' in html
    assert 'function updateFocus()' in html
    assert 'function setZoom(' in html
    for button in ('zoom-in', 'zoom-out', 'zoom-fit', 'zoom-reset'):
        assert f'id="{button}"' in html


def test_rendered_graph_counts_and_route_policy_are_unchanged(tmp_path):
    html = html_for_sample(tmp_path)
    payload = payload_of(html)
    assert len(payload['network_graph']['nodes']) == 6
    assert len(payload['network_graph']['edges']) == 7
    assert len(payload['reference_graph']['nodes']) == 8
    assert len(payload['reference_graph']['edges']) == 10
    assert payload['network_graph']['route_rules'][0]['target'] == 'aws_internet_gateway.main'


def test_html_script_escaping_preserved(tmp_path):
    resources = parse_terraform("samples/terraform/main.tf")
    graphs = analyze_graphs(resources)
    hostile = '</script><script>alert("bad")</script>'
    result = render_topology_html(graphs, tmp_path / 'safe.html', resource_display={'aws_vpc.main': {'cidr_block': hostile}})
    html = result.read_text(encoding='utf-8')
    assert hostile not in html
    assert payload_of(html)['resource_display']['aws_vpc.main']['cidr_block'] == hostile
__CLOUDPATH_PHASE33_FILE_1_END__

mkdir -p "$(dirname "docs/PHASE_3_3_DESIGN.md")"
if [[ -f "docs/PHASE_3_3_DESIGN.md" ]]; then
  mkdir -p "$BACKUP/$(dirname "docs/PHASE_3_3_DESIGN.md")"
  cp -p "docs/PHASE_3_3_DESIGN.md" "$BACKUP/docs/PHASE_3_3_DESIGN.md"
fi
cat > 'docs/PHASE_3_3_DESIGN.md' <<'__CLOUDPATH_PHASE33_FILE_2_END__'
# CloudPath Analyzer — Phase 3-3 (의미 기반 토폴로지)

## 개발 목적

Phase 3-2의 그래프는 정확한 구성 관계를 데이터로 보유하고 있었지만, 시각적으로는 VPC의 리소스가 불규칙하게 배치되거나 코드 참조 관계가 네트워크 경로처럼 보일 수 있었다. Phase 3-3은 **실제 네트워크 경로를 계산했다고 주장하지 않으면서** 인프라 계층과 정책의 역할이 읽히도록 배치한다.

## 확정 원칙

1. **Network Topology / IaC Reference Graph를 별도 화면으로 유지한다.**
2. 실제 AWS 리소스를 배포하지 않고 Terraform 분석 결과로만 그림을 생성한다.
3. VPC는 영역, Subnet은 VPC 소속 요소, Route Table은 서브넷에 적용되는 **라우팅 정책**으로 배치한다.
4. IGW는 VPC에 부착된 리소스다. **Private Subnet이 Public Subnet 뒤에 직렬로 연결된 것은 아니다.** 같은 VPC의 서로 다른 서브넷이며, 인터넷 경로 성격은 라우팅 규칙으로 결정한다.
5. `0.0.0.0/0 → IGW`가 확인되는 서브넷은 **IGW 기본 경로 구성** 그룹으로 분류한다. 해당 사실만으로 인터넷 통신이 가능하다거나 퍼블릭 IP가 있다는 뜻은 아니다.
6. NAT 기본 경로, 다른 기본 경로, 미확인 경로, IGW 기본 경로 없음은 구분한다. 존재하지 않는 패킷 홉 또는 외부 네트워크 리소스를 임의 생성하지 않는다.
7. Route Table ↔ IGW 선은 라우팅 **설정** 관계다. 실제 패킷이 통과했다는 의미가 아니다.
8. Terraform 참조 그래프에서 연결 방향은 **참조하는 리소스 → 참조받는 리소스**다. 상자는 역할별 열로 그룹화한다.
9. 현재의 색상과 배경은 Phase 3-2 상태를 유지한다. 다크 테마와 장애 강조 디자인은 연구 중이며 확정하지 않는다.
10. Phase 2-4의 비중단 다중 문제 진단은 유지한다. 이 단계에서 종단 간 Packet Trace를 구현했다고 주장하지 않는다.

## 이번 구현 범위

- VPC 단위의 영역 표시
- 확인된 기본 경로 대상에 따라 서브넷의 구성 그룹 배치
- 서브넷 옆에 적용 Route Table 노드를 배치하고 설정 연결선 유지
- VPC 경계 인근의 IGW, 외부망 설명용 영역 (가상 리소스 아님)
- IaC Reference Graph: VPC / 네트워크 구성 / Association 등 역할별 분리, 참조 방향 화살표
- 기존 상세정보, 확대/축소, 화면 맞춤, 선택 강조, JSON 출력, 모든 기존 분석기 API 보존

## 제한 사항

- **기본 경로 유무**와 인터넷 실제 통신 가능성은 별개다 (퍼블릭 IP, SG, NACL, 반환 경로 등 미평가)
- NAT Gateway, 다중 Subnet/AZ/VPC가 늘어나면 배치 성능과 교차선을 추가 검증해야 한다
- 실제 패킷 경유 홉, 추론된 종단 간 경로, IAM·CORS, 장애 애니메이션은 아직 구현하지 않는다
- 토폴로지 그래프에 `packet_traversable=false`를 유지한다

## 실행 및 검증

```bash
cd /home/soldesk/cloudpath-analyzer
source .venv/bin/activate
python -m pytest -q
python scripts/export_topology.py --terraform samples/terraform/main.tf --output outputs/topology.html
python -m http.server 8000 --bind 127.0.0.1
```

브라우저: http://localhost:8000/outputs/topology.html

테마·시각적인 최종 디자인은 UI 연구 문서에서 결정한다.
__CLOUDPATH_PHASE33_FILE_2_END__

PYTHON="${ROOT}/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then PYTHON="$(command -v python3)"; fi
echo "[1/3] HTML / 테스트 파일 설치 완료"
"$PYTHON" -m py_compile tests/test_topology_semantic_layout.py backend/output/topology_html.py
echo "[2/3] 전체 pytest 실행"
"$PYTHON" -m pytest -q
echo "[3/3] HTML 내보내기"
"$PYTHON" scripts/export_topology.py --terraform samples/terraform/main.tf --output outputs/topology.html
echo "[OK] Phase 3-3 적용 완료"
echo "[INFO] http://localhost:8000/outputs/topology.html"
echo "[INFO] 예상 테스트 수: 기존 65 + 신규 8 = 73 (로컬 테스트 수에 따라 달라질 수 있음)"
git status --short || true
