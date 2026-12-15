from hashlib import sha256
import json
from pathlib import Path

import pytest

from backend.aws.peering_evidence import _load
from backend.iac.path_workspace import analyze_workspace, workspace_context
from scripts.serve_cloudpath import load_web_app
from test_aws_peering_session_evidence import reference_case as peering_reference
from test_aws_tgw_session_evidence import reference_case as tgw_reference
from test_h3_h4_joint_policy import HCL
from test_h3_h4_workspace import file_entry, input_body


def _scenario(mode):
    names = (f'{mode}_source_policy_candidate', f'{mode}_destination_policy_candidate',
             'peering_connections' if mode == 'peering' else 'tgw_evidence')
    root = Path('samples/aws/phase7_demo')
    documents = [json.loads((root/(name+'.json')).read_bytes()) for name in names]
    params = dict(source_ip='10.0.1.10',destination_ip='10.1.2.10',source_port=50000,
                  destination_port=443,protocol='tcp')
    return documents,params


def _files(mode,raws):
    return {name:file_entry(name+'.json',raw) for name,raw in zip(
        ('source_file','destination_file',mode+'_file'),raws)}


@pytest.fixture
def app():
    return load_web_app([file_entry('pair.tf',HCL)])


@pytest.mark.parametrize('mode', ['peering','tgw'])
@pytest.mark.parametrize('binding', ['valid','missing','wrong_snapshot'])
def test_cross_vpc_sg_evidence_and_replay(app,mode,binding):
    docs,params = _scenario(mode)
    if mode == 'peering':
        raws,witness = peering_reference(docs)
    else:
        witness = tgw_reference(docs)
        raws = [json.dumps(item).encode() for item in docs]
    files = _files(mode,raws)
    if binding == 'wrong_snapshot':
        witness['source_input_identity'] = 'sha256-aws-v2:'+'0'*64
    raw = json.dumps(witness).encode()
    if binding != 'missing':
        files['sg_reference'] = file_entry('sg-reference.json',raw)
    ctx = workspace_context(app)
    assert 'sg_reference' in ctx['modes'][mode]['optional_files']
    body = input_body(app,mode,params,files)
    result = analyze_workspace(app,body)
    expected = 'CONDITIONAL_CANDIDATE' if binding == 'valid' else 'UNKNOWN'
    assert result['view']['request']['status'] == expected and result['view']['live_observation'] is False
    if binding != 'missing':
        assert result['scenario']['evidence_sha256']['sg_reference'] == sha256(raw).hexdigest()
        reference = result['result']['sg_reference_evidence']
        if binding == 'valid':
            assert reference['matched_records'] > 0
        else:
            assert reference['status'] == 'UNRESOLVED'
        other = {**files,'sg_reference':file_entry('sg-reference.json',raw+b'\n')}
        with pytest.raises(ValueError,match='지문'):
            analyze_workspace(app,{**body,'files':other,
                                   'replay_evidence':result['scenario']['evidence_sha256']})
    else:
        assert 'sg_reference_evidence' not in result['result']


def _prefix(raw,network):
    identity,meta,_ = _load(raw)
    return json.dumps(dict(format='cloudpath-aws-prefix-lists-v1',inventory_identity=identity,
                           region=meta['region'],collected_at=meta['collected_at'],prefix_lists=[
           dict(id='pl-12345678',kind='CUSTOMER_MANAGED',address_family='IPv4',state='create-complete',
                version_before=1,version_after=1,entries_version=1,complete=True,entries=[network])])).encode()


@pytest.mark.parametrize('mode', ['peering','tgw'])
def test_cross_vpc_two_prefix_lists_are_bound_to_separate_inputs(app,mode):
    docs,params = _scenario(mode)
    rule = dict(IpProtocol='tcp',FromPort=443,ToPort=443,PrefixListIds=[{'PrefixListId':'pl-12345678'}])
    docs[0]['inventory']['SecurityGroups'][0]['IpPermissionsEgress'] = [rule]
    docs[1]['inventory']['SecurityGroups'][0]['IpPermissions'] = [rule]
    raws = [json.dumps(doc).encode() for doc in docs]
    files = _files(mode,raws)
    source = file_entry('source-list.json',_prefix(raws[0],'10.1.2.0/24'))
    dest = file_entry('destination-list.json',_prefix(raws[1],'10.0.1.0/24'))
    sides = {'source_prefix_list':source,'destination_prefix_list':dest}
    body = input_body(app,mode,params,{**files,**sides})
    answer = analyze_workspace(app,body)
    assert answer['view']['request']['status']=='CONDITIONAL_CANDIDATE'
    assert sum(row['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE' for row in answer['view']['request']['checks'])==2
    wrong = {**files,'source_prefix_list':dest,'destination_prefix_list':source}
    assert analyze_workspace(app,{**body,'files':wrong})['view']['request']['status']=='UNKNOWN'
