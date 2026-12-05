from collections import Counter
from copy import deepcopy
import json
from pathlib import Path

import pytest

from backend.iac.path_workspace import analyze_workspace, workspace_context
from backend.iac.plan_adapter import load_plan
from backend.iac.prediction_plan_policy import evaluate_hcl_joint_policy
from backend.iac.prediction_session import evaluate_hypothetical_session
from backend.iac.upload_snapshot import load_snapshot
from scripts.serve_cloudpath import load_web_app
from test_h2g_prediction_session import request as hypothesis
from test_h3_h4_plan_joint_policy import query, ready
from test_h3_h4_workspace import file_entry, input_body
from test_plan_session import raw


SAMPLE = Path('samples/terraform/session_demo.tf')
SG_B = '''resource "aws_security_group" "b" {
  vpc_id = aws_vpc.main.id
  ingress {
    protocol = "tcp"
    from_port = 0
    to_port = 65535
    cidr_blocks = ["10.0.1.0/24"]
  }
}'''
MODERN = '''resource "aws_security_group" "b" {
  vpc_id = aws_vpc.main.id
}
resource "aws_vpc_security_group_ingress_rule" "b" {
  security_group_id = aws_security_group.b.id
  ip_protocol = "tcp"
  from_port = 443
  to_port = 443
  cidr_ipv4 = "10.0.1.8/30"
}'''
LEGACY = '''resource "aws_security_group" "b" {
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group_rule" "b" {
  security_group_id = aws_security_group.b.id
  type = "ingress"
  protocol = "tcp"
  from_port = 443
  to_port = 443
  cidr_blocks = ["10.0.1.8/30"]
}'''


def hcl():
    return SAMPLE.read_text().replace('  private_ip = "10.0.1.10"\n','').replace('  private_ip = "10.0.2.20"\n','')


def entry(text):
    return file_entry('joint.tf',text.encode())


def analyze(text=None, **overrides):
    loaded = load_snapshot([entry(hcl() if text is None else text)])
    return evaluate_hcl_joint_policy(loaded,query(loaded[1],**overrides))


def test_hcl_with_inline_and_separate_acls():
    result = analyze()
    assert result['policy_source']=='TERRAFORM_HCL_ATTACHED_POLICIES'
    assert result['attachment_status']=='HCL_DECLARATION_RELATIONSHIPS'
    assert result['candidate_pairs']==251**2 and result['round_trip']['counts']['ALLOW']==251**2
    assert result['connectivity_status']=='NOT_EVALUATED' and result['feasible_predicate']=='UNKNOWN'
    assert '10.0.' not in json.dumps(result)


@pytest.mark.parametrize('rules',[MODERN,LEGACY])
def test_standalone_sg_rule_and_range(rules):
    result = analyze(hcl().replace(SG_B,rules))
    assert result['round_trip']['counts']==dict(ALLOW=4*251,DENY=247*251,UNKNOWN=0)


@pytest.mark.parametrize('matching',[True,False])
def test_exact_group_reference(matching):
    group = 'a' if matching else 'b'
    rules = MODERN.replace('cidr_ipv4 = "10.0.1.8/30"',f'referenced_security_group_id = aws_security_group.{group}.id')
    result = analyze(hcl().replace(SG_B,rules))
    assert result['round_trip']['coverage']==('ALL' if matching else 'NONE')


def test_hcl_reply_uses_source_port():
    result = analyze(source_port=49153)
    assert result['request']['coverage']=='ALL'
    assert result['conditional_response']['counts']['DENY']==251**2


def test_hcl_untracked_response():
    result = analyze(assume_tracked_response=False)
    assert result['request']['coverage']=='ALL'
    assert result['round_trip']['counts']['UNKNOWN']==251**2


@pytest.mark.parametrize('fault',['mixed_group','unsupported_ipv6','route_override','duplicate_acl','unresolved_ref','overlap',
                                  'invalid_attachment','opaque_address'])
def test_hcl_policy_not_certifiable(fault):
    text=hcl()
    if fault=='mixed_group':
        text+=MODERN[MODERN.index('resource "aws_vpc_security_group_ingress_rule"'):]
    elif fault=='unsupported_ipv6':
        text=text.replace(SG_B,MODERN.replace('cidr_ipv4 = "10.0.1.8/30"','cidr_ipv6 = "::/0"'))
    elif fault=='route_override':
        text=text.replace('resource "aws_route_table" "main" {\n  vpc_id = aws_vpc.main.id',
            'resource "aws_route_table" "main" {\n  vpc_id = aws_vpc.main.id\n  route {\n    cidr_block = "10.0.0.0/16"\n    gateway_id = "local"\n  }')
    elif fault=='duplicate_acl':
        text+=text[text.index('resource "aws_network_acl_rule" "allow_https"'):text.index('resource "aws_security_group" "a"')].replace('allow_https','allow_https_duplicate')
    elif fault=='unresolved_ref':
        text=text.replace('vpc_security_group_ids = [aws_security_group.b.id]','vpc_security_group_ids = [aws_security_group.missing.id]')
    elif fault=='overlap':
        text=text.replace('cidr_block = "10.0.2.0/24"','cidr_block = "10.0.1.0/24"',1)
    elif fault=='invalid_attachment':
        text=text.replace('subnet_id = aws_subnet.a.id\n  route_table_id','subnet_id = "subnet-not-correlated"\n  route_table_id',1)
    else:
        text+='\nresource "aws_instance" "extra" {\n  subnet_id = aws_subnet.a.id\n  private_ip = "10.0.9.8"\n}\n'
    result=analyze(text)
    assert result['reason']=='HCL_POLICY_NOT_CERTIFIED'
    assert result['round_trip'] is None


def test_same_subnet_skips_acl_boundary_and_collision():
    text=hcl().replace('subnet_id = aws_subnet.b.id\n  vpc_security_group_ids','subnet_id = aws_subnet.a.id\n  vpc_security_group_ids')
    result=analyze(text)
    assert result['nacl_boundary']=='NOT_APPLICABLE'
    assert result['same_address_pairs_excluded']==251
    assert result['round_trip']['counts']['ALLOW']==251*250


def test_equivalent_hcl_eval_for_all_small_pairs():
    text=hcl().replace(SG_B,MODERN)
    text=text.replace('cidr_block = "10.0.1.0/24"','cidr_block = "10.0.1.0/28"',1)
    text=text.replace('cidr_block = "10.0.2.0/24"','cidr_block = "10.0.2.0/28"',1)
    loaded=load_snapshot([entry(text)])
    original=deepcopy(loaded)
    actual=Counter()
    for left in range(4,15):
        for right in range(4,15):
            src=hypothesis(loaded,'a',ip=f'10.0.1.{left}')
            dst=hypothesis(loaded,'b',ip=f'10.0.2.{right}')
            evaluated=evaluate_hypothetical_session(loaded,{'domains':[src['domain'],dst['domain']],'session':src['session']})
            actual[{'REACHABLE':'ALLOW','BLOCKED':'DENY','UNKNOWN':'UNKNOWN'}[evaluated['hypothetical_session']['prediction']]]+=1
    result=evaluate_hcl_joint_policy(loaded,query(loaded[1]))
    assert result['candidate_pairs']==121
    assert result['round_trip']['counts']=={k:actual[k] for k in ('ALLOW','DENY','UNKNOWN')}
    assert loaded==original


def test_workspace_source_and_preset():
    app=load_web_app([entry(hcl())])
    context=workspace_context(app)
    assert 'joint_hcl_policy' in context['modes'] and 'joint_plan_policy' not in context['modes']
    body=input_body(app,'joint_hcl_policy',dict(source_resource='aws_instance.a',destination_resource='aws_instance.b',
        protocol='TCP',source_port=49152,destination_port=443,standard_aws_reservations=True,
        assume_tracked_response=True,approved=True,source_excluded_ipv4=['10.0.1.8'],destination_excluded_ipv4=[]))
    result=analyze_workspace(app,body)
    assert result['result']['round_trip']['candidate_pairs']==250*251
    assert '10.0.1.8' not in json.dumps(result)
    assert result['scenario']['params']['approved'] is False
    assert result['scenario']['evidence_sha256']=={}
    other=load_web_app([entry(hcl()+'\n')])
    with pytest.raises(ValueError):
        analyze_workspace(other,body)


def test_plan_and_hcl_sources_do_not_mix():
    plan=load_plan(raw(ready()))
    with pytest.raises(ValueError,match='HCL'):
        evaluate_hcl_joint_policy(plan,query(plan[1]))
    assert 'joint_hcl_policy' not in workspace_context(load_web_app([file_entry('plan.json',raw(ready()))]))['modes']


def test_cli_uses_same_hcl_evaluator(tmp_path,capsys):
    from scripts.predict_ipv4_domain import main
    config=tmp_path/'joint.tf'
    config.write_text(hcl())
    req=tmp_path/'request.json'
    req.write_text(json.dumps(query(load_snapshot([entry(hcl())])[1])))
    assert main(['--input',str(config),'--request',str(req),'--hcl-joint-policy'])==0
    assert json.loads(capsys.readouterr().out)['round_trip']['coverage']=='ALL'
