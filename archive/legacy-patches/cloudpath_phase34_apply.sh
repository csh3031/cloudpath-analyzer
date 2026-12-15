#!/usr/bin/env bash
# CloudPath Analyzer Phase 3-4. Generated against user's Phase 3-3 source snapshot.
set -euo pipefail
ROOT="${1:-/home/soldesk/cloudpath-analyzer}"
cd "$ROOT"
ROOT="$PWD"
VIEW=frontend/static/topology_viewer.html
TEST=tests/test_topology_edge_routing.py
CASES=tests/topology_router_cases.cjs
OUT=outputs/topology.html
if [[ ! -f "$VIEW" || ! -f scripts/export_topology.py || ! -d tests ]]; then
  echo '[ERROR] CloudPath project not found.' >&2; exit 1
fi
if [[ -f .venv/bin/activate ]]; then source .venv/bin/activate; fi
OLD_HASH='08c45bd2808bb5fba22e51fc258f5d3eb259477fad15844ca4c3f9489f6ab67c'
NEW_HASH='a528895d0997bb59e9ab4ef55f7ab8a476ad1cc1dc5b1cf825ac771bcabfc9b4'
CURRENT="$(sha256sum "$VIEW" | cut -d ' ' -f1)"
if [[ "$CURRENT" == "$NEW_HASH" ]]; then
  echo '[INFO] Phase 3-4 viewer already installed. Check regression tests and export again.'
  [[ -f "$TEST" && -f "$CASES" ]] || { echo '[ERROR] Phase 3-4 test files missing.' >&2; exit 1; }
  python -m pytest -q
  python scripts/export_topology.py
  exit 0
fi
if [[ "$CURRENT" != "$OLD_HASH" ]]; then
  echo '[ERROR] Current HTML differs from uploaded Phase 3-3 snapshot. No files changed.' >&2
  echo "Current hash: $CURRENT" >&2
  exit 1
fi
if [[ -e "$TEST" || -e "$CASES" ]]; then
  echo '[ERROR] New test filenames already exist. No files changed.' >&2; exit 1
fi
printf '[1/5] Verify existing Python tests before changes\n'
python -m pytest -q
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
BACKUP="$(mktemp -d "$(dirname "$ROOT")/cloudpath-phase34-backup-$(date +%Y%m%d_%H%M%S)-XXXXXX")"
cp -p "$VIEW" "$BACKUP/topology_viewer.html"
if [[ -f "$OUT" ]]; then cp -p "$OUT" "$BACKUP/topology.html"; fi
printf '[INFO] Backup: %s\n' "$BACKUP"
rollback() {
  local rc=$?
  trap - ERR
  echo '[ERROR] Phase 3-4 application failed. Restoring original files.' >&2
  cp -p "$BACKUP/topology_viewer.html" "$VIEW"
  rm -f -- "$TEST" "$CASES"
  if [[ -f "$BACKUP/topology.html" ]]; then cp -p "$BACKUP/topology.html" "$OUT"; else rm -f -- "$OUT"; fi
  exit "$rc"
}
trap rollback ERR
printf '[2/5] Prepare embedded HTML and regression tests\n'
cat > "$STAGE/topology_viewer.html" <<'__CLOUDPATH_PHASE34_PAYLOAD_0__'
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
    /* Phase 3-4: fixed layout footprint, measured before routing. */
    .node { height:112px; overflow:hidden; }
    .node:hover { transform:none; }
    .node-note { display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }
    .routing-status { padding:8px 17px; font-size:12px; color:#526780; border-bottom:1px solid #eef1f5; }
    .routing-status ul { margin:6px 0; max-height:150px; overflow:auto; overflow-wrap:anywhere; }
    .routing-status summary { cursor:pointer; }
  </style>
</head>
<body>
  <script type="application/json" id="graph-data">__CLOUDPATH_GRAPH_DATA__</script>
  <header class="header">
    <div><div class="brand">CloudPath <span>Analyzer</span></div><div class="subtitle">Phase 3-4 · 장애물 회피 구성도</div></div>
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
        <div id="routing-status" class="routing-status" aria-live="polite"></div>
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
/* CloudPath Phase 3-4: pure, renderer-independent orthogonal routing.
 * Rectangles: {x,y,w,h}, all in the same unscaled layout coordinate system.
 * Supports solid obstacles; group portals and renderer integration are separate.
 */
(function(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.CloudPathOrthogonalRouter = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function() {
  'use strict';
  const rect = r => r && [r.x,r.y,r.w,r.h].every(Number.isFinite) && r.w>0 && r.h>0 && Number.isFinite(r.x+r.w) && Number.isFinite(r.y+r.h);
  const inflate = (r,c) => ({l:r.x-c,t:r.y-c,r:r.x+r.w+c,b:r.y+r.h+c});
  const eq = (a,b) => a.x===b.x && a.y===b.y;
  const interior = (p,r) => p.x>r.l && p.x<r.r && p.y>r.t && p.y<r.b;
  function clear(a,b,boxes) {
    if (a.x===b.x) return !boxes.some(r=>a.x>r.l && a.x<r.r && Math.max(a.y,b.y)>r.t && Math.min(a.y,b.y)<r.b);
    if (a.y===b.y) return !boxes.some(r=>a.y>r.t && a.y<r.b && Math.max(a.x,b.x)>r.l && Math.min(a.x,b.x)<r.r);
    return false;
  }
  function ports(r,c) {
    const x=r.x+r.w/2,y=r.y+r.h/2;
    return [
      {a:{x:r.x,y},s:{x:r.x-c,y},dir:0,side:'left'},
      {a:{x:r.x+r.w,y},s:{x:r.x+r.w+c,y},dir:0,side:'right'},
      {a:{x,y:r.y},s:{x,y:r.y-c},dir:1,side:'top'},
      {a:{x,y:r.y+r.h},s:{x,y:r.y+r.h+c},dir:1,side:'bottom'}
    ];
  }
  class Heap {
    constructor(){this.a=[];}
    push(v){const a=this.a;let i=a.length;a.push(v);while(i){let p=(i-1)>>1;if(a[p][0]<=v[0])break;a[i]=a[p];i=p;}a[i]=v;}
    pop(){const a=this.a,top=a[0],v=a.pop();if(a.length){let i=0;while(i*2+1<a.length){let j=i*2+1;if(j+1<a.length&&a[j+1][0]<a[j][0])j++;if(a[j][0]>=v[0])break;a[i]=a[j];i=j;}a[i]=v;}return top;}
    get size(){return this.a.length;}
  }
  const unique = a => [...new Set(a)].sort((a,b)=>a-b);
  function simplify(points){const out=[];for(const p of points){if(out.length&&eq(out[out.length-1],p))continue;while(out.length>=2){const a=out[out.length-2],b=out[out.length-1];if((a.x===b.x&&b.x===p.x&&(b.y-a.y)*(p.y-b.y)>=0)||(a.y===b.y&&b.y===p.y&&(b.x-a.x)*(p.x-b.x)>=0))out.pop();else break;}out.push(p);}return out;}
  function routeOrthogonal({source,target,obstacles=[],clearance=12,bendPenalty=20,maxGridPoints=20000,bounds=null}={}) {
    const fail=reason=>({status:'unrouted',reason,points:[]});
    if(!rect(source)||!rect(target)||!Array.isArray(obstacles)||!obstacles.every(rect)||!Number.isFinite(clearance)||clearance<=0||!Number.isFinite(bendPenalty)||bendPenalty<0||!Number.isInteger(maxGridPoints)||maxGridPoints<1||(bounds!==null&&!rect(bounds)))return fail('invalid_geometry');
    const limits=bounds&&inflate(bounds,0), inside=p=>!limits||(p.x>=limits.l&&p.x<=limits.r&&p.y>=limits.t&&p.y<=limits.b);
    const ext=obstacles.map(r=>inflate(r,clearance)), src=inflate(source,clearance), dst=inflate(target,clearance), boxes=[src,dst,...ext];
    const starts=ports(source,clearance).filter(p=>inside(p.a)&&inside(p.s)&&clear(p.a,p.s,[dst,...ext])&&!boxes.some(b=>interior(p.s,b)));
    const ends=ports(target,clearance).filter(p=>inside(p.a)&&inside(p.s)&&clear(p.a,p.s,[src,...ext])&&!boxes.some(b=>interior(p.s,b)));
    if(!starts.length||!ends.length)return fail('no_clear_port');
    let xs=boxes.flatMap(b=>[b.l,b.r]),ys=boxes.flatMap(b=>[b.t,b.b]);
    for(const p of [...starts,...ends]){xs.push(p.s.x);ys.push(p.s.y);}
    if(limits){xs.push(limits.l,limits.r);ys.push(limits.t,limits.b);xs=xs.filter(x=>x>=limits.l&&x<=limits.r);ys=ys.filter(y=>y>=limits.t&&y<=limits.b);}else{xs.push(Math.min(...xs)-clearance,Math.max(...xs)+clearance);ys.push(Math.min(...ys)-clearance,Math.max(...ys)+clearance);}
    xs=unique(xs);ys=unique(ys);const nx=xs.length,ny=ys.length,n=nx*ny;
    if(n>maxGridPoints)return fail('grid_limit');
    const xidx=new Map(xs.map((v,i)=>[v,i])),yidx=new Map(ys.map((v,i)=>[v,i]));
    const key=p=>yidx.get(p.y)*nx+xidx.get(p.x), point=k=>({x:xs[k%nx],y:ys[Math.floor(k/nx)]});
    const valid=new Uint8Array(n);for(let k=0;k<n;k++)valid[k]=!boxes.some(b=>interior(point(k),b));
    const d=new Float64Array(n*2);d.fill(Infinity);const prev=new Int32Array(n*2);prev.fill(-1);const startPort=new Map(),endPorts=new Map(),q=new Heap();
    for(const p of starts){let s=key(p.s)*2+p.dir;d[s]=clearance;startPort.set(s,p);q.push([d[s],s]);}
    for(const p of ends){let k=key(p.s);if(!endPorts.has(k))endPorts.set(k,[]);endPorts.get(k).push(p);}
    let best=Infinity,finish=-1,finishPort=null;
    while(q.size){const [cost,s]=q.pop();if(cost!==d[s])continue;if(cost>=best)break;const k=s>>1,dir=s%2,p=point(k);
      for(const e of endPorts.get(k)||[]){const total=cost+clearance+(dir!==e.dir?bendPenalty:0);if(total<best){best=total;finish=s;finishPort=e;}}
      const ix=k%nx,iy=Math.floor(k/nx),ns=[];if(ix>0)ns.push([k-1,0]);if(ix+1<nx)ns.push([k+1,0]);if(iy>0)ns.push([k-nx,1]);if(iy+1<ny)ns.push([k+nx,1]);
      for(const [j,nd] of ns){if(!valid[j])continue;const t=point(j);if(!clear(p,t,boxes))continue;const next=j*2+nd,c=cost+Math.abs(p.x-t.x)+Math.abs(p.y-t.y)+(dir!==nd?bendPenalty:0);if(c<d[next]){d[next]=c;prev[next]=s;q.push([c,next]);}}
    }
    if(finish<0)return fail('no_path');
    const rev=[];let s=finish;while(s>=0){rev.push(point(s>>1));if(prev[s]<0)break;s=prev[s];}const sp=startPort.get(s);
    if(!sp)return fail('internal_path_error');
    const points=simplify([sp.a,...rev.reverse(),finishPort.a]);
    // Validate against actual rectangles expanded to the requested clearance,
    // excluding the endpoint stub's intentional approach to its own box.
    // The graph already checks all intermediate segments against both endpoints.
    for(let i=1;i<points.length;i++)if(!clear(points[i-1],points[i],ext))return fail('internal_collision');
    return {status:'routed',points,sourceSide:sp.side,targetSide:finishPort.side,cost:best};
  }
  function svgPath(result){return result&&result.status==='routed'?result.points.map((p,i)=>`${i?'L':'M'} ${p.x} ${p.y}`).join(' '):'';}
  return {routeOrthogonal,svgPath};
});

  </script>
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
const POS_W = 218, POS_H = 112, STEP_X = 263;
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
    const internetGateways=nodes.filter(n=>n.resource_type==='internet_gateway' && parent.get(n.id)===vpc.id).sort((a,b)=>a.id.localeCompare(b.id));
    const laneY=cursorY+225+Math.max(0,Math.ceil(internetGateways.length/2)-1)*152;
    const childRows=Math.max(0,...allSubnets.map(s=>Math.ceil(nodes.filter(n=>parent.get(n.id)===s.id).length/2)));
    const pairStep=152*(1+childRows);
    const height=Math.max(460,laneY-cursorY+maxLane*pairStep+45);
    const vpcRegion={x:baseX,y:cursorY,w:width,h:height,name:`VPC 구성 영역 · ${vpc.name||vpc.id}`,kind:'vpc-region'};
    regions.push(vpcRegion);
    if (internetGateways.length) {
      regions.push({x:baseX+680,y:cursorY-94,w:380,h:66,name:'외부 인터넷 (설명용 영역 · 실제 AWS 리소스 아님)',kind:'external-region'});
    }
    regions.push({x:leftX-15,y:laneY-57,w:laneW,h:height-(laneY-cursorY)+35,name:'기본 출구 경로가 정의된 서브넷 (직접 IGW 또는 NAT)',kind:'egress-region'});
    regions.push({x:rightX-15,y:laneY-57,w:laneW,h:height-(laneY-cursorY)+35,name:'IGW 기본경로 미설정·기타·미확인 서브넷',kind:'internal-region'});
    positions.set(vpc.id,{x:baseX+26,y:cursorY+42,w:POS_W,h:POS_H});assigned.add(vpc.id);
    internetGateways.forEach((igw,i)=>{
      positions.set(igw.id,{x:baseX+width-252-(i%2)*248,y:cursorY+42+Math.floor(i/2)*152,w:POS_W,h:POS_H});assigned.add(igw.id);
    });
    const placedTables=new Set();
    function positionLane(subnets,x) {
      subnets.forEach((subnet,i)=>{
        const y=laneY+i*pairStep;
        positions.set(subnet.id,{x,y,w:POS_W,h:POS_H});assigned.add(subnet.id);
        const tableId=subnetTable.get(subnet.id);
        if (tableId && index.has(tableId) && !placedTables.has(tableId)) {
          positions.set(tableId,{x:x+248,y:y+2,w:POS_W,h:POS_H});
          assigned.add(tableId);placedTables.add(tableId);
          labels.set(tableId,'서브넷에 적용된 라우팅 정책 (패킷 홉 아님)');
        }
        // Children of the subnet appear beneath it only when a real contains relation exists.
        const children=nodes.filter(n=>parent.get(n.id)===subnet.id && !assigned.has(n.id))
          .sort((a,b)=>a.id.localeCompare(b.id));
        children.forEach((n,j)=>{
          positions.set(n.id,{x:x+(j%2)*248,y:y+152+Math.floor(j/2)*152,w:POS_W,h:POS_H});assigned.add(n.id);
        });
      });
    }
    positionLane(outbound,leftX); positionLane(internal,rightX);
    const loose=nodes.filter(n=>!assigned.has(n.id) && rootVpc(n.id)===vpc.id && n.resource_type!=='subnet');
    const remainingTables=loose.filter(n=>n.resource_type==='route_table');
    const remainingOther=loose.filter(n=>n.resource_type!=='route_table');
    const remaining=[...remainingTables,...remainingOther].sort((a,b)=>a.id.localeCompare(b.id));
    if (remaining.length) {
      const otherY=cursorY+height+12;
      const otherH=56+Math.ceil(remaining.length/4)*152;
      vpcRegion.h=otherY-cursorY+otherH+24;
      regions.push({x:leftX-15,y:otherY,w:1075,h:otherH,name:'기타 VPC 정책·리소스 (적용 관계 또는 속성 미확인)',kind:'other-region'});
      remaining.forEach((n,i)=>{
        positions.set(n.id,{x:leftX+(i%4)*256,y:otherY+40+Math.floor(i/4)*152,w:POS_W,h:POS_H});assigned.add(n.id);
      });
      cursorY+=vpcRegion.h+135;
    } else cursorY+=height+135;
  }
  const loose = nodes.filter(n=>!assigned.has(n.id)).sort((a,b)=>a.id.localeCompare(b.id));
  if (loose.length) {
    const rows=Math.ceil(loose.length/4);
    regions.push({x:38,y:cursorY,w:1140,h:75+rows*152,name:'연결 관계 미확인·VPC 외부 리소스 (임의 연결 없음)',kind:'unresolved-region'});
    loose.forEach((node,i)=>positions.set(node.id,{x:72+(i%4)*265,y:cursorY+45+Math.floor(i/4)*152,w:POS_W,h:POS_H}));
    cursorY+=75+rows*152+40;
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
  const x=40,w=275,gap=40,y=78;
  let maxH=380;
  groupsWithNodes.forEach((group,i)=>{
    const colX=x+i*(w+gap);
    const regionHeight=80+group.nodes.length*152;
    maxH=Math.max(maxH,regionHeight);
    regions.push({x:colX,y:25,w,h:regionHeight,name:group.name,kind:'reference-column'});
    group.nodes.forEach((node,j)=>{
      positions.set(node.id,{x:colX+24,y:y+j*152,w:POS_W,h:POS_H});
      if (node.resource_type==='route_table_association') labels.set(node.id,'서브넷 ↔ Route Table 연결 정의');
    });
  });
  return {positions,regions,labels,width:Math.max(690,55+groupsWithNodes.length*(w+gap)),height:maxH+70};
}
// Coordinates are unscaled DOM layout geometry. Group fills are semantic zones:
// endpoint groups may be entered/exited; unrelated groups and all labels are obstacles.
function overlaps(a,b) {
  return a.x<b.x+b.w && a.x+a.w>b.x && a.y<b.y+b.h && a.y+a.h>b.y;
}
function domBox(el) {
  return {x:el.offsetLeft,y:el.offsetTop,w:el.offsetWidth,h:el.offsetHeight};
}
function lineBetween(from,to,color,dash,relation,source,target,directed,geometry) {
  const fail=reason=>({source,target,relation,reason});
  if (!from || !to) return fail('missing_endpoint');
  if (source===target) return fail('self_link');
  const obstacles=[...geometry.nodes].filter(([id])=>id!==source&&id!==target).map(([,box])=>box);
  obstacles.push(...geometry.regions.filter(box=>!overlaps(from,box)&&!overlaps(to,box)));
  obstacles.push(...geometry.labels);
  const result=CloudPathOrthogonalRouter.routeOrthogonal({source:from,target:to,obstacles,clearance:12,bounds:geometry.bounds});
  if (result.status!=='routed') return fail(result.reason);
  const path=svgEl('path',{d:CloudPathOrthogonalRouter.svgPath(result),fill:'none',stroke:color,'stroke-width':'2','stroke-opacity':'.85','stroke-dasharray':dash||'none',class:'link-path',...(directed?{'marker-end':'url(#reference-arrow)'}:{})});
  path.dataset.source=source;path.dataset.target=target;
  const title=svgEl('title',{});title.textContent=relation;
  path.append(title);linkLayer.append(path);
  return null;
}
function renderLinks(graph,layout) {
  // Render after nodes are attached; never use the estimated POS_H as obstacle height.
  const nodes=new Map([...nodeLayer.querySelectorAll('.node')].map(el=>[el.dataset.id,domBox(el)]));
  const labels=[...regionLayer.querySelectorAll('.region-label')].map(el=>{
    const r=el.parentElement;
    return {x:r.offsetLeft+r.clientLeft+el.offsetLeft,y:r.offsetTop+r.clientTop+el.offsetTop,w:el.offsetWidth,h:el.offsetHeight};
  }).filter(r=>r.w>0&&r.h>0);
  const geometry={nodes,labels,regions:[...regionLayer.children].map(domBox),bounds:{x:0,y:0,w:layout.width,h:layout.height}};
  let count=0;const failures=[];
  const draw=(source,target,color,dash,relation,directed=false)=>{
    const failure=lineBetween(nodes.get(source),nodes.get(target),color,dash,relation,source,target,directed,geometry);
    if(failure) failures.push(failure);else count++;
  };
  graph.edges.forEach(edge=>{
    if(mode==='network_graph'&&edge.relation==='contains')return;
    draw(edge.source,edge.target,mode==='reference_graph'?'#7D91A8':edge.relation==='uses_route_table'?'#d58e24':'#7897c5',mode==='reference_graph'?'3 5':'6 5',edge.relation,mode==='reference_graph');
  });
  if(mode==='network_graph') (graph.route_rules||[]).forEach(rule=>draw(rule.route_table,rule.target,'#24a184','3 6',`라우팅 규칙 ${rule.destination} (패킷 경로 아님)`));
  const status=document.getElementById('routing-status');
  status.replaceChildren(make('span','',`연결선 표시 ${count} / ${count+failures.length} · 미표시 ${failures.length} · 표시 실패는 통신 차단 판정이 아닙니다.`));
  if(failures.length){
    const disclosure=make('details','');const list=make('ul','');
    disclosure.append(make('summary','','미표시 연결 및 사유'));
    failures.forEach(f=>list.append(make('li','',`${f.source||'미확인'} → ${f.target||'미확인'} · ${f.relation} [${f.reason}]`)));
    disclosure.append(list);status.append(disclosure);
  }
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
  renderLinks(graph,layout);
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
__CLOUDPATH_PHASE34_PAYLOAD_0__
cat > "$STAGE/test_topology_edge_routing.py" <<'__CLOUDPATH_PHASE34_PAYLOAD_1__'
"""Phase 3-4: offline viewer integration contract; geometry is tested separately in JS."""
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from backend.output.topology_html import TEMPLATE, render_topology_html


def test_router_embedded_in_self_contained_viewer(tmp_path):
    empty = {"nodes": [], "edges": []}
    result = render_topology_html({"network_graph": empty, "reference_graph": empty}, tmp_path / "view.html")
    html = result.read_text(encoding="utf-8")
    assert "root.CloudPathOrthogonalRouter = api" in html
    assert "CloudPathOrthogonalRouter.routeOrthogonal" in html
    assert not re.search(r'<script\b[^>]*\bsrc\s*=', html, re.I)
    assert 'id="routing-status"' in html


def test_edges_render_after_actual_node_geometry():
    html = TEMPLATE.read_text(encoding="utf-8")
    assert html.index("nodeLayer.append(element);") < html.index("renderLinks(graph,layout);", html.index("function render()"))
    assert "el.offsetHeight" in html
    assert "el.offsetWidth" in html
    assert "geometry.labels" in html
    assert "clearance:12" in html


def test_group_obstacles_are_distinct_from_endpoint_groups():
    html = TEMPLATE.read_text(encoding="utf-8")
    assert "geometry.regions.filter(box=>!overlaps(from,box)&&!overlaps(to,box))" in html
    assert "edge.relation==='contains'" in html
    assert "marker-end':'url(#reference-arrow)" in html


def test_unrouted_edges_do_not_fall_back_to_curves():
    html = TEMPLATE.read_text(encoding="utf-8")
    assert "if (result.status!=='routed') return fail(result.reason);" in html
    assert "미표시 연결 및 사유" in html
    assert "표시 실패는 통신 차단 판정이 아닙니다." in html
    assert "const pathDef =" not in html


def test_embedded_router_geometry_with_node_if_available(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js optional; browser runs embedded JavaScript without Node.js")
    html = TEMPLATE.read_text(encoding="utf-8")
    scripts = re.findall(r'<script>(.*?)</script>', html, re.S)
    router = tmp_path / "orthogonal_router.js"
    router.write_text(scripts[0], encoding="utf-8")
    tests = Path(__file__).with_name("topology_router_cases.cjs")
    case_file = tmp_path / tests.name
    case_file.write_text(tests.read_text(encoding="utf-8"), encoding="utf-8")
    completed = subprocess.run([node, "--test", str(case_file)], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stdout + completed.stderr
__CLOUDPATH_PHASE34_PAYLOAD_1__
cat > "$STAGE/topology_router_cases.cjs" <<'__CLOUDPATH_PHASE34_PAYLOAD_2__'
const test=require('node:test');const assert=require('node:assert/strict');
const {routeOrthogonal,svgPath}=require('./orthogonal_router.js');
const box=(x,y,w=40,h=40)=>({x,y,w,h});
const r=(source,target,obstacles=[],extra={})=>routeOrthogonal({source,target,obstacles,...extra});
function check(result,obstacles=[],gap=12){assert.equal(result.status,'routed');assert.ok(result.points.length>=2);for(let i=1;i<result.points.length;i++){const a=result.points[i-1],b=result.points[i];assert.ok(a.x===b.x||a.y===b.y);for(const q of obstacles){const l=q.x-gap,t=q.y-gap,rr=q.x+q.w+gap,bb=q.y+q.h+gap;if(a.x===b.x)assert.ok(!(a.x>l&&a.x<rr&&Math.max(a.y,b.y)>t&&Math.min(a.y,b.y)<bb));else assert.ok(!(a.y>t&&a.y<bb&&Math.max(a.x,b.x)>l&&Math.min(a.x,b.x)<rr));}}}
function on(p,b){return ((p.x===b.x||p.x===b.x+b.w)&&p.y>=b.y&&p.y<=b.y+b.h)||((p.y===b.y||p.y===b.y+b.h)&&p.x>=b.x&&p.x<=b.x+b.w);}
test('straight horizontal and boundary anchors',()=>{let a=box(0,0),b=box(150,0),p=r(a,b);check(p);assert.equal(p.points.length,2);assert.ok(on(p.points[0],a));assert.ok(on(p.points.at(-1),b));});
test('straight vertical',()=>{let p=r(box(0,0),box(0,150));check(p);assert.equal(p.points.length,2);});
test('diagonal uses orthogonal segments',()=>check(r(box(0,0),box(150,150))));
test('solid resource in direct path',()=>{let o=[box(80,-10,50,60)],p=r(box(0,0),box(190,0),o);check(p,o);assert.ok(p.points.length>=4);});
test('unrelated large group is solid obstacle',()=>{let o=[box(90,-80,100,200)];check(r(box(0,0),box(240,0),o),o);});
test('multiple obstacles',()=>{let o=[box(80,-30,40,100),box(150,30,40,100),box(220,-60,40,120)];check(r(box(0,0),box(330,70),o),o);});
test('no clear source port fails closed',()=>{let p=r(box(0,0),box(150,0),[box(-30,-30,100,100)]);assert.equal(p.status,'unrouted');assert.equal(svgPath(p),'');});
test('bounded canvas separated by wall fails closed',()=>{let p=r(box(10,40),box(250,40),[box(130,0,30,150)],{bounds:box(0,0,300,150)});assert.equal(p.status,'unrouted');assert.equal(p.reason,'no_path');});
test('bounded route stays inside canvas',()=>{let p=r(box(20,20),box(180,20),[box(90,0,40,60)],{bounds:box(0,0,250,150)});check(p,[box(90,0,40,60)]);assert.ok(p.points.every(q=>q.x>=0&&q.x<=250&&q.y>=0&&q.y<=150));});
test('overlapping endpoints fail closed',()=>assert.equal(r(box(0,0),box(0,0)).status,'unrouted'));
test('invalid geometry and grid cap',()=>{assert.equal(r(box(0,0,-1,20),box(100,0)).reason,'invalid_geometry');assert.equal(r(box(0,0),box(100,0),[],{maxGridPoints:1}).reason,'grid_limit');});
test('SVG output and deterministic repeat',()=>{const p=r(box(0,0),box(160,100));assert.equal(svgPath(p),svgPath(r(box(0,0),box(160,100))));assert.match(svgPath(p),/^M /);});
test('custom clearance and fractional geometry',()=>{const o=[box(80.5,-10.5,50,60)],p=r(box(0.5,0.5),box(190.5,0.5),o,{clearance:8});check(p,o,8);});
test('drag: recalculates for changed obstacle coordinates',()=>{let a=box(0,0),b=box(200,0),before=r(a,b,[box(90,100)]),after=r(a,b,[box(90,0)]);assert.notEqual(svgPath(before),svgPath(after));check(after,[box(90,0)]);});
__CLOUDPATH_PHASE34_PAYLOAD_2__
printf '%s  %s\n' "$NEW_HASH" "$STAGE/topology_viewer.html" | sha256sum -c -
cp "$STAGE/topology_viewer.html" "$VIEW"
cp "$STAGE/test_topology_edge_routing.py" "$TEST"
cp "$STAGE/topology_router_cases.cjs" "$CASES"
printf '[3/5] Run full regression suite\n'
python -m pytest -q
printf '[4/5] Generate standalone HTML\n'
python scripts/export_topology.py
printf '[5/5] Git status (review before committing)\n'
git status --short || true
trap - ERR
printf '[OK] Phase 3-4 applied. Backup: %s\n' "$BACKUP"
echo '[INFO] Open http://localhost:8000/outputs/topology.html'
echo '[INFO] Node.js is optional; no runtime dependency.'
