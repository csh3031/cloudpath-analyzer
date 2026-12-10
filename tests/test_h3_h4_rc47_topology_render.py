"""Check dense topology indexing and explicit stop diagnostics in the viewer."""

from pathlib import Path

import pytest

from test_h3_h4_topology_plan_layout import run_js
from test_h3_h4_trace_korean_summary import SUMMARY


HTML = Path('frontend/static/topology_viewer.html').read_text(encoding='utf-8')
CARD_INDEX = HTML[HTML.index('function indexTopologyCards('):HTML.index('function render() {')]
POLICIES = HTML[HTML.index('const graphNodeTypes='):HTML.index('let currentPolicySegments=')]


def test_layout_indexes_preserve_primary_and_shared_attachment_order():
    actual = run_js(CARD_INDEX + """
const nodes=Array.from({length:300},(_,i)=>({id:'node'+i,name:'Resource '+i}));
const layout={
  edgeServices:[{id:'node0',kind:'first'},{id:'node0',kind:'second'}],
  gates:[{id:'node1',primary:false,target:'node2'},{id:'node1',primary:true,target:'node3'},
         {id:'node1',primary:true,target:'node4'}],
  aliases:new Map([['eni2','node299'],['eni1','node299'],['eni3','node298']]),
};
const cards=indexTopologyCards({nodes},layout);
console.log(JSON.stringify([cards.nodes.size,cards.nodes.get('node299').name,
   cards.services.get('node0').kind,cards.primaryGates.get('node1').target,cards.attachments.get('node299')]));
""")
    assert actual == [300, 'Resource 299', 'first', 'node3', ['eni2', 'eni1']]


def test_dense_policy_overlay_uses_one_type_lookup_per_node():
    actual = run_js(POLICIES + """
let reads=0;
const nodes=Array.from({length:300},(_,i)=>({
  id:'node'+i,get resource_type(){reads++;return i===0?'security_group':'instance';}
}));
const graph={nodes,edges:nodes.slice(1).map(node=>({source:'node0',target:node.id,relation:'applies_to'}))};
const GRAPHS={network_graph:graph};
const first=policyLines(graph), second=policyLines(graph);
console.log(JSON.stringify([reads,first.length,first[0].label,second[298].target,
   JSON.stringify(first)===JSON.stringify(second)]));
""")
    assert actual == [300, 299, 'SG 적용 (ENI/Instance)', 'node299', True]


@pytest.mark.parametrize('reason,expected', [
    ('SG_RULE_UNRESOLVED', '보안 그룹 규칙의 참조 또는 조건을 확인하지 못했습니다.'),
    ('MATCHING_ACL_RULE', '서브넷 ACL의 첫 일치 규칙 120번이 이 결과를 결정했습니다.'),
])
def test_summary_explains_the_failing_rule_without_mutating_original(reason, expected):
    result = run_js(SUMMARY + """
function make(tag,className,text){
  return {tag,textContent:text??'',children:[],setAttribute(){},
          append(...children){this.children.push(...children);}};
}
""" + f'const reason={reason!r};' + """
const row={id:'stop',stage:'SOURCE_NACL_EGRESS',status:'BLOCKED',reason,rule_number:120};
const report={analysis_type:'STATIC_AWS_INVENTORY_PREDICTION',findings:[row],
              request:{status:'BLOCKED',stopped_at:'stop'},response:{status:'NOT_EVALUATED'}};
const before=JSON.stringify(report);
const view=renderTraceDiagnosticSummary(report);
const raw=view.children.find(node=>node.tag==='details').children[1];
const note=view.children.find(node=>node.tag==='div');
console.log(JSON.stringify([note.textContent,JSON.parse(raw.textContent).reason,before===JSON.stringify(report)]));
""")
    assert result == [expected, reason, True]
