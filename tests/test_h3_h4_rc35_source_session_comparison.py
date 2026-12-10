"""Three-source static comparison through the existing declaration upload."""

from base64 import b64decode
from copy import deepcopy
import json
from pathlib import Path

import pytest

from backend.iac.declaration_comparison_web import compare_declaration_upload
from backend.iac.session_projection import FLAGS
from test_h3_h4_inventory_relationship_comparison import (
    ALIAS, DST_ADDR, SRC_ADDR, change, file_entry, fixture, fixture_data, raw, request_data,
)
from test_h3_h4_topology_plan_layout import run_js

PATH_MAP = {logical: ALIAS[logical] for logical in
            ('aws_vpc.main', 'aws_subnet.a', 'aws_subnet.b', SRC_ADDR, DST_ADDR)}


def data_and_request():
    _, inventory = fixture_data()
    values = inventory['inventory']
    allow = [dict(IpProtocol='-1', IpRanges=[dict(CidrIp='10.0.0.0/16')])]
    for group in values['SecurityGroups']:
        group.update(IpPermissions=deepcopy(allow), IpPermissionsEgress=deepcopy(allow))
    for acl in values['NetworkAcls']:
        acl['Entries'] = [dict(RuleNumber=100, Protocol='-1', RuleAction='allow',
                               Egress=direction, CidrBlock='10.0.0.0/16') for direction in (True, False)]
    scenario = dict(source_resource=SRC_ADDR, destination_resource=DST_ADDR, protocol='tcp',
                    source_port=49152, destination_port=443, **dict.fromkeys(FLAGS, True))
    scenario['assume_unmodified_default_nacl'] = False
    return inventory, scenario


def make_body(inventory, session, **kwargs):
    body = request_data(plan=kwargs.pop('plan', fixture()), inventory=inventory,
                        hcl=Path('samples/terraform/session_demo.tf').read_bytes(),
                        mapping=kwargs.pop('mapping', PATH_MAP), **kwargs)
    return dict(body, session=session)


def evaluate(body):
    original = deepcopy(body)
    result = compare_declaration_upload(body, 'base')
    assert original == body and result['inventory_registration'] == 'NOT_PERFORMED'
    comparison = result['comparison']
    assert comparison['connectivity'] == comparison['effective_policy_equivalence'] == 'NOT_EVALUATED'
    report = comparison['inventory_session']
    assert report['source_identities'] == comparison['inventory_relationships']['source_identities']
    assert not report['live_observation'] and report['deployment_identity'] == 'NOT_VERIFIED'
    data = json.dumps(report)
    assert all(value not in data for value in (*ALIAS.values(), '10.0.1.10', '10.0.2.20'))
    return report


@pytest.mark.parametrize('scenario, status, request_status, response_status, stop', [
    ('match', 'SAME_DIRECTIONAL_CANDIDATES', 'REACHABLE', 'REACHABLE', None),
    ('request_block', 'DIFFERENT_DIRECTIONAL_CANDIDATES', 'BLOCKED', 'NOT_EVALUATED', 'SOURCE_SG_EGRESS'),
    ('response_block', 'DIFFERENT_DIRECTIONAL_CANDIDATES', 'REACHABLE', 'BLOCKED', 'SOURCE_NACL_EGRESS'),
    ('missing_acl', 'INCONCLUSIVE', 'UNKNOWN', 'NOT_EVALUATED', 'SOURCE_NACL_EGRESS'),
])
def test_three_sources_preserve_directional_evidence(scenario, status, request_status, response_status, stop):
    inventory, session = data_and_request()
    if scenario == 'request_block':
        inventory['inventory']['SecurityGroups'][0]['IpPermissionsEgress'] = []
    if scenario == 'response_block':
        inventory['inventory']['NetworkAcls'][1]['Entries'].insert(0,
            dict(RuleNumber=50, Protocol='6', RuleAction='deny', Egress=True,
                 CidrBlock='10.0.0.0/16', PortRange=dict(From=49152, To=49152)))
    if scenario == 'missing_acl':
        inventory['inventory']['NetworkAcls'][0]['Associations'] = []
    result = evaluate(make_body(inventory, session))
    assert result['status'] == status and result['response_conditional']
    assert result['sources']['hcl']['request']['status'] == result['sources']['plan']['request']['status'] == 'PASS'
    evidence = result['sources']['inventory']
    assert (evidence['request']['status'], evidence['response']['status']) == (request_status, response_status)
    assert evidence['response' if scenario == 'response_block' else 'request']['first_stop'] == stop
    if scenario in ('request_block', 'missing_acl'):
        assert evidence['response']['first_stop'] is None
        assert all(step[2] == 'INDEPENDENT_CHECK' for step in evidence['response']['steps'])
    if scenario == 'response_block':
        assert result['pairwise']['hcl_inventory'] == {
            'request': 'SAME_DIRECTIONAL_CANDIDATE', 'response': 'DIFFERENT_DIRECTIONAL_CANDIDATES'}


@pytest.mark.parametrize('case, reason', [
    ('missing_subnet', 'INVENTORY_ENDPOINT_SCOPE_NOT_ALIGNED'),
    ('missing_endpoint', 'INVENTORY_ENDPOINT_IPV4_NOT_ALIGNED'),
    ('restricted', 'INPUT_RESTRICTED'),
    ('udp', 'INVENTORY_COMPARISON_TCP_ONLY'),
    ('assumptions', 'COMPARISON_ASSUMPTIONS_NOT_ALIGNED'),
])
def test_incomplete_comparison_inputs_do_not_guess_pairings(case, reason):
    inventory, session = data_and_request()
    mapping = dict(PATH_MAP)
    plan = fixture()
    if case == 'missing_subnet':
        del mapping['aws_subnet.a']
    if case == 'missing_endpoint':
        del mapping[SRC_ADDR]
    if case == 'restricted':
        change(plan, SRC_ADDR)['after_unknown'] = {'private_ip': True}
    if case == 'udp':
        session['protocol'] = 'udp'
    if case == 'assumptions':
        session['assume_tracked_response'] = False
    result = evaluate(make_body(inventory, session, plan=plan, mapping=mapping))
    assert (result['status'], result['reason']) == ('NOT_COMPARABLE', reason)
    assert result['sources'] == result['pairwise'] == {}


@pytest.mark.parametrize('case', ['stale', 'incomplete', 'without_inventory'])
def test_rejects_stale_map_and_malformed_requests(case):
    inventory, session = data_and_request()
    body = make_body(inventory, session)
    if case == 'stale':
        mapping = json.loads(b64decode(body['relationship_map_file']['content_base64']))
        mapping['files']['inventory'] = '0'*64
        body['relationship_map_file'] = file_entry('map.json', raw(mapping))
    if case == 'incomplete':
        del body['session']['source_port']
    if case == 'without_inventory':
        del body['inventory_file'], body['relationship_map_file']
    with pytest.raises(ValueError):
        compare_declaration_upload(body, 'base')


def test_page_displays_translated_candidates_and_clears_on_edit():
    inventory, session = data_and_request()
    report = evaluate(make_body(inventory, session))
    html = Path('frontend/static/iac_comparison_viewer.html').read_text()
    script = html.split('<script>', 1)[1].split('</script>', 1)[0]
    stubs = '''
const nodes=new Map();
function element(){return {value:'',checked:false,hidden:true,children:[],textContent:'',
 addEventListener(name,callback){this[name]=callback;},
 append(child){this.children.push(child);},replaceChildren(){this.children=[];}};}
const document={createElement:element,getElementById(id){
 if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);
}};
'''
    result = run_js(stubs + script + f'''
const report={json.dumps(report)};renderSession(report);
const section=$('session-summary'), displayed=section.children.map(node=>node.textContent);
$('session-source').input();
console.log(JSON.stringify({{displayed,cleared:section.hidden&&!section.children.length}}));
''')
    assert result['cleared']
    assert '제공 Inventory · 요청 허용 후보 / 조건부 응답 허용 후보' in result['displayed']
