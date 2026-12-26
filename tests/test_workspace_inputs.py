"""Offline examples. Run python3 -I -B tests/test_workspace_inputs.py."""
import base64
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.aws.local_exports import entry, encode
from backend.aws.snapshot import load_aws_snapshot
from backend.aws import eks_service_session_evidence as translation
from backend.aws import private_nat_evidence as private
from backend.aws import egress_session_evidence as public
from backend.iac.workspace_declarations import bind_declaration, content
from backend.iac.path_workspace import analyze_workspace, workspace_context
from scripts.serve_cloudpath import load_web_app

ACCOUNT = '0' * 12
ARN = f'arn:aws:iam::{ACCOUNT}:role/example'
AT = '2025-01-01T00:00:00+00:00'
INV = (ROOT/'samples/aws/phase7_demo/vpc_endpoint_inventory.json').read_bytes()


def upload(obj):
    return entry('document.json', encode(obj))


class WorkspaceInputs(unittest.TestCase):
    def setUp(self):
        self.app = SimpleNamespace(identity='synthetic', snapshot={
            'input_type':'AWS_INVENTORY_JSON', 'analysis_restricted':True}, token='', endpoints=[])
        self.ctx = workspace_context(self.app)
        self.params = dict(principal_arn=ARN, bucket_account=ACCOUNT,
            action='s3:ListBucket', resource='arn:aws:s3:::example-bucket',
            endpoint_id='vpce-12345678', endpoint_type='Gateway',
            vpc_id='vpc-12345678', secure_transport=None)
        self.docs = dict(identity=[], bucket=[], endpoint=[])
        self.body = dict(input_identity='synthetic', mode='s3_policy', params={}, files={},
                         declaration=dict(request=self.params, documents=self.docs))

    def test_unknown(self):
        answer = analyze_workspace(self.app, self.body)
        self.assertEqual(answer['result']['authorization_status'], 'UNKNOWN')
        self.assertIn('사용자 가정', answer['evidence_source_label'])

    def test_explicit_deny(self):
        statement = dict(Effect='Deny', Action='s3:ListBucket', Resource=self.params['resource'])
        self.docs['identity'].append(upload(dict(Version='2012-10-17', Statement=[statement])))
        result = analyze_workspace(self.app,self.body)['result']
        self.assertIn('EXPLICIT_DENY', str(result))

    def test_bucket_response(self):
        doc = dict(Version='2012-10-17', Statement=[dict(Effect='Allow', Principal='*',
                   Action='s3:ListBucket', Resource=self.params['resource'])])
        self.docs['bucket'].append(upload(dict(Policy=json.dumps(doc))))
        bound = bind_declaration(self.ctx, self.body, self.body['declaration'])
        raw = json.loads(content(bound['files']['authorization']))
        self.assertEqual(raw['policies']['bucket'],[doc])
        self.assertFalse(any(raw['complete'].values()) or any(raw['assertions'].values()))

    def test_reject_claims(self):
        for name in ('complete','assertions','observed','verified','source','input_identity'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                analyze_workspace(self.app,dict(self.body,declaration=dict(self.body['declaration'],**{name:True})))

    def test_duplicate_roles(self):
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,dict(self.body,files=dict(authorization=upload({}))))

    def test_permission_error(self):
        self.docs['identity'].append(upload(dict(Error='AccessDenied')))
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,self.body)

    def test_invalid_request(self):
        self.params['secure_transport']=1
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,self.body)

    def test_replay(self):
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,dict(self.body,replay_evidence={}))

    def test_iam(self):
        body = dict(input_identity='synthetic', mode='local_iam', files={},
                    params=dict(account=ACCOUNT, at=AT, arns=[ARN]))
        result = analyze_workspace(self.app,body)['result']
        self.assertEqual((result['base_layer'],result['base_source'],result['authorization_status']),
                         ('HYPOTHETICAL','MANUAL','NOT_EVALUATED'))
        for change in [dict(layer='OBSERVED'),dict(account='1' * 12),dict(arns=[ARN,ARN])]:
            with self.assertRaises(ValueError):
                analyze_workspace(self.app,dict(body,params=dict(body['params'],**change)))

    def test_public_nat(self):
        ctx = dict(modes={'aws_egress':{}},input_identity='example',endpoints=[dict(ip='10.0.0.1')])
        params = dict(source=0,destination_ip='203.0.113.1',source_port=40000,destination_port=443,protocol='tcp')
        b = dict(mode='aws_egress',params=params,files={},input_identity='example')
        d = dict(nat_gateway_id='nat-12345678',nat_private_ip='10.0.0.2',nat_public_ip='192.0.2.1',
                 translated_source_port=50000,assumptions=dict.fromkeys(public.NAT_RETURN_ASSUMPTIONS,False))
        raw=content(bind_declaration(ctx,b,d)['files']['nat_return'])
        scenario=dict(params,source_ip='10.0.0.1')
        del scenario['source']
        self.assertEqual(public._nat_return_hypothesis(raw,dict(input_identity='example'),scenario)['status'],'UNKNOWN')
        for change in [dict(translated_source_port=1),dict(assumptions={}),dict(input_identity='spoof')]:
            with self.assertRaises(ValueError):
                bind_declaration(ctx,b,dict(d,**change))

    def test_private_nat_binding_only(self):
        b=dict(mode='tgw',input_identity='synthetic',params=dict(source_ip='10.0.0.1',
               destination_ip='10.1.0.1', source_port=40000,destination_port=443),
               files=dict(source_file=entry('source.json',INV),destination_file=entry('dest.json',INV),
                          tgw_file=upload(dict(format='cloudpath-tgw-evidence-v1'))))
        d=dict(nat_gateway_id='nat-12345678',nat_private_ip='10.0.0.2',translated_source_port=50000,
               assumptions=dict.fromkeys(private.ASSUMPTIONS,False))
        raw=content(bind_declaration(self.ctx,b,d)['files']['private_nat'])
        doc,_,match=private.read_private_nat_hypothesis(raw,(40000,443))
        self.assertTrue(match)
        self.assertEqual(doc['source_input_identity'],load_aws_snapshot(INV)[1])
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,dict(b,declaration=d))

    def test_eks_unconfirmed(self):
        uid='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        pod=dict(metadata=dict(namespace='demo',name='example',uid=uid))
        files=dict(inventory=entry('inventory.json',INV),
            eks=upload(dict(format='cloudpath-eks-pod-evidence-v1',collected_at=AT,
                inventory_identity=load_aws_snapshot(INV)[1],complete=False,
                cluster=dict(resourcesVpcConfig={}),cni={},namespaces=[],nodes=[],pods=[pod])),
            service=upload(dict(format='cloudpath-eks-service-evidence-v1',collected_at=AT,
                eks_input_identity='unconfirmed',complete=False,services=[],endpointSlices=[])),
            policy=upload(dict(format='cloudpath-eks-network-policy-v1',collected_at=AT,
                eks_input_identity='unconfirmed',complete=False,profile={},networkPolicies=[])))
        body=dict(mode='eks_service_session',input_identity='synthetic',files=files,
                  params=dict(source_namespace='demo',source_pod='example',service_namespace='demo',
                              service_name='backend',source_port=40000,service_port=443))
        d=dict(at=AT,profile=dict(translation.PROFILE,reverse_conntrack_assumed=False))
        doc=json.loads(content(bind_declaration(self.ctx,body,d)['files']['translation']))
        self.assertFalse(doc['complete'])
        self.assertEqual(doc['source_pod_uid'],uid)
        self.assertEqual(analyze_workspace(self.app,dict(body,declaration=d))['result']['status'],'UNKNOWN')
        with self.assertRaises(ValueError):
            analyze_workspace(self.app,dict(body,declaration=dict(d,complete=True)))

    def test_joint(self):
        tf=(ROOT/'samples/terraform/session_demo.tf').read_bytes()
        app=load_web_app([entry('demo.tf',b'\n'.join(l for l in tf.splitlines() if b'private_ip =' not in l))])
        layers=workspace_context(app)['directional_policy_template']
        body=dict(input_identity=app.identity,mode='joint_policy',files={},declaration=layers,params=dict(
            source_resource='aws_instance.a',destination_resource='aws_instance.b',protocol='TCP',
            source_port=45000,destination_port=443,standard_aws_reservations=True,assume_tracked_response=False))
        self.assertEqual(analyze_workspace(app,body)['result']['status'],'CONDITIONAL_PAIR_ENVELOPE')
        del layers['request_layers']['source_route']
        with self.assertRaises(ValueError):
            analyze_workspace(app,body)


if __name__=='__main__':
    unittest.main(verbosity=2)
