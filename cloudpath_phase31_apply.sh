#!/usr/bin/env bash
set -euo pipefail
ROOT="/home/soldesk/cloudpath-analyzer"
cd "$ROOT"
if [[ ! -f backend/analyzer/graph_analyzer.py ]]; then
  echo "[ERROR] Phase 2-5 graph_analyzer.py not found. Check project directory." >&2
  exit 1
fi
STAMP="$(date +%Y%m%d_%H%M%S)"
echo "[INFO] Installing Phase 3-1 in $ROOT"
mkdir -p "$(dirname "backend/output/topology_html.py")"
if [[ -f "backend/output/topology_html.py" ]]; then cp -p "backend/output/topology_html.py" "backend/output/topology_html.py.bak.$STAMP"; fi
cat > 'backend/output/topology_html.py' <<'__CP_PHASE31_1_FILE_END__'
"""Phase 3-1: export resource configuration graphs to an offline HTML viewer."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "frontend" / "static" / "topology_viewer.html"


def render_topology_html(graphs: dict, output_path: str | Path, template_path: str | Path | None = None) -> Path:
    """Serialize network/reference graphs into a local interactive document.

    The exporter does not run AWS calls and does not imply packet reachability.
    """
    for key in ("network_graph", "reference_graph"):
        graph = graphs.get(key)
        if not isinstance(graph, dict):
            raise ValueError(f"Missing graph: {key}")
        if not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
            raise ValueError(f"Invalid nodes/edges in: {key}")

    template = Path(template_path) if template_path is not None else TEMPLATE
    html = template.read_text(encoding="utf-8")
    marker = "__CLOUDPATH_GRAPH_DATA__"
    if html.count(marker) != 1:
        raise ValueError("HTML template requires exactly one graph data placeholder")

    # Escape HTML-significant characters so even untrusted IaC labels cannot
    # terminate a <script type='application/json'> tag or inject HTML.
    payload = json.dumps(graphs, ensure_ascii=False, separators=(",", ":"))
    payload = (payload.replace("&", "\\u0026")
                      .replace("<", "\\u003c")
                      .replace(">", "\\u003e")
                      .replace("\u2028", "\\u2028")
                      .replace("\u2029", "\\u2029"))
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html.replace(marker, payload), encoding="utf-8")
    return target
__CP_PHASE31_1_FILE_END__
mkdir -p "$(dirname "frontend/static/topology_viewer.html")"
if [[ -f "frontend/static/topology_viewer.html" ]]; then cp -p "frontend/static/topology_viewer.html" "frontend/static/topology_viewer.html.bak.$STAMP"; fi
cat > 'frontend/static/topology_viewer.html' <<'__CP_PHASE31_2_FILE_END__'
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
  </style>
</head>
<body>
  <script type="application/json" id="graph-data">__CLOUDPATH_GRAPH_DATA__</script>
  <header class="header">
    <div><div class="brand">CloudPath <span>Analyzer</span></div><div class="subtitle">Phase 3-1 · 배포 없는 가상 인프라 시각화</div></div>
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
        <div class="panel-head"><div><div id="view-title" class="panel-title">가상 네트워크 토폴로지</div><div class="panel-sub">노드를 클릭하면 세부 정보를 확인할 수 있습니다 · 스크롤로 전체 확인</div></div></div>
        <div class="legend"><span class="legend-item"><span class="line"></span> 포함 관계: VPC 영역 표시</span><span class="legend-item"><span class="line dashed"></span> 설정·정책 연결</span><span class="legend-item"><span class="line route"></span> 라우팅 규칙의 대상 (패킷 경로 아님)</span></div>
        <div class="scroll-area"><div id="topology"><svg id="links" aria-hidden="true"></svg><div id="regions"></div><div id="nodes"></div></div></div>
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
    const GRAPHS = JSON.parse(document.getElementById('graph-data').textContent);
    const ns = 'http://www.w3.org/2000/svg';
    const topology = document.getElementById('topology');
    const nodeLayer = document.getElementById('nodes');
    const regionLayer = document.getElementById('regions');
    const linkLayer = document.getElementById('links');
    const details = document.getElementById('details');
    let mode = 'network_graph';
    let selectedId = null;
    const POS_W = 218, POS_H = 68;
    const text = (value) => String(value == null ? '—' : value);
    const make = (tag, className, value) => {
      const el = document.createElement(tag);
      if (className) el.className = className;
      if (value !== undefined) el.textContent = text(value);
      return el;
    };
    const svgEl = (tag, attrs) => {
      const el = document.createElementNS(ns, tag);
      Object.entries(attrs).forEach(([key, value]) => el.setAttribute(key, String(value)));
      return el;
    };
    const renderDetailRow = (label, value) => {
      details.append(make('div', 'detail-label', label));
      details.append(make('div', 'detail-value', value));
    };
    function selectNode(id) {
      selectedId = id;
      document.querySelectorAll('.node').forEach(node => node.classList.toggle('selected', node.dataset.id === id));
      details.replaceChildren();
      const graph = GRAPHS[mode], node = graph.nodes.find(n => n.id === id);
      if (!node) { details.append(make('p', '', '리소스를 선택해 주세요.')); return; }
      details.append(make('h3', '', node.name || node.id));
      renderDetailRow('리소스 ID', node.id);
      renderDetailRow('리소스 종류', node.resource_type || node.type || 'unknown');
      renderDetailRow('Provider', node.provider || '—');
      if (node.synthetic) renderDetailRow('주의', '분석기가 추론한 가상 리소스 (실제 AWS ID 아님)');
      const relationships = graph.edges.filter(edge => edge.source === id || edge.target === id);
      details.append(make('div', 'detail-label', `관련 연결 (${relationships.length})`));
      if (!relationships.length) details.append(make('p', '', '표시 가능한 연결 관계가 없습니다.'));
      relationships.forEach(edge => {
        const other = edge.source === id ? edge.target : edge.source;
        const chip = make('span', 'chip', `${edge.relation}: ${other}`);
        details.append(chip);
      });
      if (mode === 'network_graph') {
        const rules = (graph.route_rules || []).filter(rule => rule.route_table === id || rule.target === id);
        if (rules.length) {
          details.append(make('div', 'detail-label', `연관 라우팅 규칙 (${rules.length})`));
          const list = make('ul', 'route-list');
          rules.forEach(rule => list.append(make('li', '', `${rule.destination} → ${rule.target || '미확인'} [${rule.status}]`)));
          details.append(list);
        }
      }
      details.append(make('div', 'detail-label', '그래프 노드 메타데이터'));
      details.append(make('pre', '', JSON.stringify(node, null, 2)));
    }
    function positionNetwork(graph) {
      const nodes = graph.nodes;
      const vpcs = nodes.filter(n => n.resource_type === 'vpc').sort((a,b) => a.id.localeCompare(b.id));
      const index = new Map(nodes.map(n => [n.id, n]));
      const assigned = new Set();
      const positions = new Map();
      const regions = [];
      const parent = new Map();
      for (const edge of graph.edges) {
        if ((edge.relation === 'contains' || edge.relation === 'attached_to') && index.get(edge.source)?.resource_type === 'vpc') {
          if (!parent.has(edge.target)) parent.set(edge.target, edge.source);
        }
      }
      const priority = ['subnet', 'instance', 'network_interface', 'route_table', 'default_route_table', 'internet_gateway', 'nat_gateway', 'security_group', 'network_acl'];
      let cursorY = 45;
      for (const vpc of vpcs) {
        assigned.add(vpc.id);
        const members = nodes.filter(n => parent.get(n.id) === vpc.id && n.id !== vpc.id);
        members.forEach(n => assigned.add(n.id));
        members.sort((a,b) => (priority.indexOf(a.resource_type) === -1 ? 100 : priority.indexOf(a.resource_type)) - (priority.indexOf(b.resource_type) === -1 ? 100 : priority.indexOf(b.resource_type)) || a.id.localeCompare(b.id));
        const groups = [];
        for (const item of members) {
          const kind = item.resource_type;
          let group = groups.find(g => g.kind === kind);
          if (!group) { group = {kind, items: []}; groups.push(group); }
          group.items.push(item);
        }
        const regionTop = cursorY, left = 35;
        positions.set(vpc.id, {x:left+25,y:regionTop+37,w:POS_W,h:POS_H});
        let y = regionTop + 128;
        for (const group of groups) {
          for (let i=0; i<group.items.length; i++) {
            if (i>0 && i%3===0) y += 95;
            positions.set(group.items[i].id, {x:left+28+(i%3)*272, y, w:POS_W,h:POS_H});
          }
          y += 111;
        }
        const height = Math.max(270, y-regionTop+15);
        regions.push({x:left,y:regionTop,w:865,h:height,name:`VPC · ${vpc.name || vpc.id}`});
        cursorY += height + 35;
      }
      const loose = nodes.filter(n => !assigned.has(n.id)).sort((a,b) => a.id.localeCompare(b.id));
      if (loose.length) {
        regions.push({x:35,y:cursorY,w:865,h:100+Math.ceil(loose.length/3)*98,name:'연결 관계가 확인되지 않은 리소스'});
        loose.forEach((n,i) => positions.set(n.id, {x:63+(i%3)*272,y:cursorY+55+Math.floor(i/3)*98,w:POS_W,h:POS_H}));
        cursorY += 130 + Math.ceil(loose.length/3)*98;
      }
      return {positions,regions,width:935,height:Math.max(450,cursorY+35)};
    }
    function positionReference(graph) {
      const positions = new Map(), nodes = [...graph.nodes].sort((a,b) => a.id.localeCompare(b.id));
      nodes.forEach((n,i) => positions.set(n.id,{x:55+(i%3)*285,y:54+Math.floor(i/3)*118,w:POS_W,h:POS_H}));
      return {positions,regions:[],width:950,height:Math.max(450,110+Math.ceil(nodes.length/3)*118)};
    }
    function lineBetween(from,to,color,dash,relation) {
      const x1=from.x+from.w/2, y1=from.y+from.h/2;
      const x2=to.x+to.w/2, y2=to.y+to.h/2;
      const dx=x2-x1, dy=y2-y1;
      const path = svgEl('path',{
        d: `M${x1},${y1} C${x1+dx*.2},${y1+dy*.48} ${x2-dx*.2},${y2-dy*.48} ${x2},${y2}`,
        fill:'none',stroke:color,'stroke-width':'2','stroke-opacity':'.85','stroke-dasharray':dash || 'none'
      });
      const title=svgEl('title',{}); title.textContent=relation;
      path.append(title); linkLayer.append(path);
    }
    function render() {
      const graph = GRAPHS[mode];
      if (!graph) return;
      document.querySelectorAll('.tab').forEach(btn => btn.setAttribute('aria-pressed',String(btn.dataset.mode===mode)));
      document.getElementById('view-title').textContent = mode==='network_graph'?'가상 네트워크 토폴로지':'Terraform 리소스 참조 관계';
      document.getElementById('node-count').textContent = graph.nodes.length;
      document.getElementById('edge-count').textContent = graph.edges.length;
      document.getElementById('route-count').textContent = (graph.route_rules || []).length;
      document.getElementById('issue-count').textContent = (graph.issues || []).length;
      const layout = mode==='network_graph'?positionNetwork(graph):positionReference(graph);
      topology.style.width=layout.width+'px'; topology.style.height=layout.height+'px';
      linkLayer.setAttribute('width',String(layout.width)); linkLayer.setAttribute('height',String(layout.height));
      linkLayer.setAttribute('viewBox',`0 0 ${layout.width} ${layout.height}`);
      nodeLayer.replaceChildren(); regionLayer.replaceChildren(); linkLayer.replaceChildren();
      layout.regions.forEach(r => {
        const el=make('div','region'); Object.assign(el.style,{left:r.x+'px',top:r.y+'px',width:r.w+'px',height:r.h+'px'});
        el.append(make('div','region-label',r.name)); regionLayer.append(el);
      });
      const idx=new Map(graph.nodes.map(node=>[node.id,node]));
      graph.edges.forEach(edge => {
        if (mode==='network_graph' && edge.relation==='contains') return; // represented by nesting, not a packet connection
        const from=layout.positions.get(edge.source),to=layout.positions.get(edge.target);
        if(!from||!to) return;
        const col=mode==='reference_graph'?'#9eacbb':edge.relation==='uses_route_table'?'#d58e24':'#7897c5';
        lineBetween(from,to,col,mode==='reference_graph'?'3 5':'6 5',edge.relation);
      });
      if(mode==='network_graph') (graph.route_rules || []).forEach(rule => {
        const from=layout.positions.get(rule.route_table),to=layout.positions.get(rule.target);
        if(from && to) lineBetween(from,to,'#24a184','3 6',`라우팅 규칙 ${rule.destination} (패킷 경로 아님)`);
      });
      graph.nodes.forEach(node => {
        const p=layout.positions.get(node.id); if(!p)return;
        const type=node.resource_type || node.type || 'resource';
        const el=make('button','node '+type+(node.synthetic?' synthetic':''));
        el.type='button'; el.dataset.id=node.id; el.title=node.id;
        Object.assign(el.style,{left:p.x+'px',top:p.y+'px',width:p.w+'px'});
        el.append(make('div','type',type.replaceAll('_',' ')));
        el.append(make('div','name',node.name || node.id));
        el.append(make('div','id',node.id));
        el.addEventListener('click',()=>selectNode(node.id));
        nodeLayer.append(el);
      });
      if(selectedId && idx.has(selectedId)) selectNode(selectedId);
      else if(graph.nodes.length) selectNode(graph.nodes[0].id);
      else { selectedId=null; details.replaceChildren(make('p','','표시할 인프라 리소스가 없습니다.')); }
      if((graph.issues || []).length) {
        const issueBox=make('div','issue-box');
        issueBox.append(make('strong','',`그래프 문제: ${graph.issues.length}건`));
        (graph.issues || []).slice(0,10).forEach(issue => issueBox.append(make('p','',JSON.stringify(issue))));
        details.append(issueBox);
      }
    }
    document.querySelectorAll('.tab').forEach(button=>button.addEventListener('click',()=>{mode=button.dataset.mode;selectedId=null;render();}));
    render();
  </script>
</body>
</html>
__CP_PHASE31_2_FILE_END__
mkdir -p "$(dirname "scripts/export_topology.py")"
if [[ -f "scripts/export_topology.py" ]]; then cp -p "scripts/export_topology.py" "scripts/export_topology.py.bak.$STAMP"; fi
cat > 'scripts/export_topology.py' <<'__CP_PHASE31_3_FILE_END__'
"""Generate a browser-viewable topology from Terraform without deploying AWS."""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.iac.terraform_parser import parse_terraform
from backend.analyzer.graph_analyzer import analyze_graphs
from backend.output.topology_html import render_topology_html


def main():
    parser = argparse.ArgumentParser(description="CloudPath Analyzer Phase 3-1 HTML exporter")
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
    result = render_topology_html(graphs, target)
    print(f"[OK] HTML topology generated: {result}")
    for name, graph in graphs.items():
        print(f"  {name}: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges, {len(graph.get('issues', []))} issues")
    print("Note: diagram links represent configuration relationships, NOT traversed packet paths.")


if __name__ == "__main__":
    main()
__CP_PHASE31_3_FILE_END__
mkdir -p "$(dirname "tests/test_topology_html.py")"
if [[ -f "tests/test_topology_html.py" ]]; then cp -p "tests/test_topology_html.py" "tests/test_topology_html.py.bak.$STAMP"; fi
cat > 'tests/test_topology_html.py' <<'__CP_PHASE31_4_FILE_END__'
"""Phase 3-1: offline graph visualization export tests."""
import json
from pathlib import Path

import pytest

from backend.analyzer.graph_analyzer import analyze_graphs
from backend.iac.terraform_parser import parse_terraform
from backend.output.topology_html import render_topology_html


def sample_graphs():
    resources = parse_terraform("samples/terraform/main.tf")
    return analyze_graphs(resources)


def test_html_generated_with_both_graphs(tmp_path):
    target = render_topology_html(sample_graphs(), tmp_path / "out" / "topology.html")
    html = target.read_text(encoding="utf-8")
    assert target.is_file()
    assert 'id="graph-data"' in html
    assert '"network_graph"' in html
    assert '"reference_graph"' in html
    assert "aws_vpc.main" in html
    assert "aws_subnet.public" in html


def test_html_does_not_claim_forwarding(tmp_path):
    html = render_topology_html(sample_graphs(), tmp_path / "topology.html").read_text(encoding="utf-8")
    assert "패킷 이동 경로가 아닙니다" in html
    assert "packet_traversable" in html
    assert '"packet_path_available":false' in html


def test_html_contains_interactive_controls(tmp_path):
    html = render_topology_html(sample_graphs(), tmp_path / "topology.html").read_text(encoding="utf-8")
    assert 'id="graph-mode"' in html
    assert 'id="details"' in html
    assert 'id="topology"' in html
    assert 'id="graph-data"' in html


def test_untrusted_labels_cannot_break_json_script(tmp_path):
    graph = sample_graphs()
    graph["network_graph"]["nodes"][0]["name"] = '</script><script>alert("x")</script>'
    html = render_topology_html(graph, tmp_path / "topology.html").read_text(encoding="utf-8")
    assert "</script><script>alert" not in html
    assert "\\u003c/script\\u003e" in html


def test_reject_missing_graphs(tmp_path):
    with pytest.raises(ValueError, match="Missing graph"):
        render_topology_html({"network_graph": {"nodes": [], "edges": []}}, tmp_path / "broken.html")


def test_reject_invalid_graph_shapes(tmp_path):
    with pytest.raises(ValueError, match="Invalid nodes/edges"):
        render_topology_html({"network_graph": {"nodes": {}}, "reference_graph": {"nodes": [], "edges": []}}, tmp_path / "broken.html")
__CP_PHASE31_4_FILE_END__
mkdir -p "$(dirname "docs/PHASE_3_1_DESIGN.md")"
if [[ -f "docs/PHASE_3_1_DESIGN.md" ]]; then cp -p "docs/PHASE_3_1_DESIGN.md" "docs/PHASE_3_1_DESIGN.md.bak.$STAMP"; fi
cat > 'docs/PHASE_3_1_DESIGN.md' <<'__CP_PHASE31_5_FILE_END__'
# Phase 3-1 — 오프라인 인프라 토폴로지 뷰어

## 목적

- Phase 2-5 `analyze_graphs()` 결과를 이용해 실제 **브라우저 시각화**를 제공한다.
- Terraform만 입력하고 AWS에 리소스를 생성하거나 AWS API를 호출하지 않는다.
- **Network Graph**와 **Reference Graph**를 탭으로 구분한다.
- `contains`, `uses_route_table`, `attached_to`, `applies_to` 등은 구성 관계이고, **패킷이 실제 통과하는 선이 아니다**.
- 노드 클릭 시 리소스 ID, 유형, 관련 관계 및 라우팅 규칙을 표시한다.

## 파일

- `backend/output/topology_html.py`: JSON 안전 임베딩 및 오프라인 HTML 출력
- `frontend/static/topology_viewer.html`: HTML, CSS, JS로 구현한 인터랙티브 뷰어
- `scripts/export_topology.py`: Terraform 입력 → 그래프 분석 → HTML 생성
- `tests/test_topology_html.py`: HTML 렌더러 테스트 6건
- `outputs/topology.html`: 실행 결과 (생성 파일, Git에 기본 포함하지 않음)

## 사용 방법

```bash
cd /home/soldesk/cloudpath-analyzer
source .venv/bin/activate
python scripts/export_topology.py
python -m http.server 8000 --bind 127.0.0.1
```

Windows 브라우저에서 `http://localhost:8000/outputs/topology.html` 접속.

별도 Terraform 파일은 `python scripts/export_topology.py --terraform samples/terraform/standalone_route.tf` 형태로 지정한다.

## 한계

- 그래프 선은 구조/참조/정책 관계이지 패킷 홉이 아니다.
- Phase 3-1은 소규모 네트워크의 기본 레이아웃을 자동 배치한다. 대규모 리소스 시 최적화된 그래프 레이아웃이나 드래그 기능은 미구현이다.
- 다중 장애(`findings`)를 네트워크 위에 표시하는 기능은 후속 Phase 3 개발에 포함한다.
- SG/NACL/IAM/CORS 실제 정책 평가, 종단 간 통신 시뮬레이션은 아직 미구현이다.
- UI는 오프라인 단일 HTML로 동작하며 CDN, Node/npm, 외부 이미지가 필요하지 않다.
__CP_PHASE31_5_FILE_END__
if ! grep -qxF "outputs/topology.html" .gitignore 2>/dev/null; then
  printf "\n# Generated Phase 3-1 HTML viewer\noutputs/topology.html\n" >> .gitignore
fi
echo "[1/3] Checking Python syntax"
python -m py_compile backend/output/topology_html.py scripts/export_topology.py tests/test_topology_html.py
echo "[2/3] Running full pytest suite"
python -m pytest -q
echo "[3/3] Exporting HTML viewer"
python scripts/export_topology.py
echo "[OK] Open http://localhost:8000/outputs/topology.html after running: python -m http.server 8000 --bind 127.0.0.1"
echo "[INFO] Git status:"
git status --short || true
