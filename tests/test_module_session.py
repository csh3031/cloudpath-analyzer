"""H2d.2: exact hierarchical identity, policies and local HTTP boundary."""
import base64
import copy
import io
import json
import sys
import threading
import zipfile
from types import SimpleNamespace
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest
from backend.iac.upload_snapshot import load_snapshot
from backend.iac.resource_address import resource_kind
from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
from scripts.serve_cloudpath import AnalysisApp, create_server
from test_web_analysis import payload
from test_local_modules import resource, mod, output, var


def ref(t,n='x',attr='id'): return '${'+t+'.'+n+'.'+attr+'}'
def out(m,n): return '${module.'+m+'.'+n+'}'
def v(n): return '${var.'+n+'}'
def arow(port=0, action='allow'):
    return dict(rule_no=100, protocol='-1' if port==0 else 'tcp', action=action,
                cidr_block='10.0.0.0/16', from_port=port,to_port=port)


def project(nested=False):
    child={'variable':[var(x,type='${string}') for x in ('vpc','cidr','ip')], 'resource':[
        resource('aws_subnet','x',vpc_id=v('vpc'),cidr_block=v('cidr')),
        resource('aws_security_group','x',vpc_id=v('vpc')),
        resource('aws_instance','x',subnet_id=ref('aws_subnet'),private_ip=v('ip'),vpc_security_group_ids=[ref('aws_security_group')]),
        resource('aws_route_table','x',vpc_id=v('vpc')),
        resource('aws_route_table_association','x',subnet_id=ref('aws_subnet'),route_table_id=ref('aws_route_table')),
        resource('aws_network_acl','x',vpc_id=v('vpc'),ingress=[arow()],egress=[arow()]),
        resource('aws_network_acl_association','x',subnet_id=ref('aws_subnet'),network_acl_id=ref('aws_network_acl'))],
        'output':[output('sg',ref('aws_security_group')),output('subnet',ref('aws_subnet')),output('rt',ref('aws_route_table'))]}
    root={'module':[mod('a','./node',vpc=ref('aws_vpc'),cidr='10.0.1.0/24',ip='10.0.1.10'),mod('b','./node',vpc=ref('aws_vpc'),cidr='10.0.2.0/24',ip='10.0.2.20')],
          'resource':[resource('aws_vpc','x',cidr_block='10.0.0.0/16'),
                      resource('aws_vpc_security_group_egress_rule','send',security_group_id=out('a','sg'),ip_protocol='-1',cidr_ipv4='10.0.0.0/16'),
                      resource('aws_vpc_security_group_ingress_rule','receive',security_group_id=out('b','sg'),referenced_security_group_id=out('a','sg'),ip_protocol='tcp',from_port=443,to_port=443)]}
    if not nested: return {'main.tf':root,'node/main.tf':child}
    wrapper={'variable':copy.deepcopy(child['variable']),'module':[mod('inner','../leaf',**{k:v(k) for k in ('vpc','cidr','ip')})],
             'output':[output(k,out('inner',k)) for k in ('sg','subnet','rt')]}
    return {'main.tf':root,'node/main.tf':wrapper,'leaf/main.tf':child}


def zip_bytes(files):
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w') as z:
        for name,data in files.items(): z.writestr(name,data)
    return {'name':'project.zip','content_base64':base64.b64encode(f.getvalue()).decode()}


def setup(d,monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    return load_snapshot([zip_bytes({k:json.dumps(x) for k,x in d.items()})],root='.')


def run(r,i,s,**kw):
    a=AnalysisApp(r,i,s)
    return a,a.analyze(payload(a,**kw))


@pytest.mark.parametrize('nested',[False,True])
def test_module_session_exact_scope(nested,monkeypatch):
    r,i,s=setup(project(nested),monkeypatch)
    assert not s['analysis_restricted'],s
    assert s['project']['module_expansion']=='LOCAL_DIRECT_H2D2'
    a,o=run(r,i,s); assert o['predicted_connectivity']=='REACHABLE',o
    prefix=lambda name:'module.'+name+('.module.inner' if nested else '')
    assert [e['resource'] for e in a.endpoints]==[prefix(k)+'.aws_instance.x' for k in ('a','b')]
    req=o['session_trace']['request']; ret=o['session_trace']['response']
    assert req['status']==ret['status']=='PASS'
    assert o['forwarding']['route_lookups'][0]['route_table']==prefix('a')+'.aws_route_table.x'
    assert ret['forwarding']['route_lookups'][0]['route_table']==prefix('b')+'.aws_route_table.x'
    evidence=json.dumps(o['findings'])
    for k in ('a','b'):
        for t in ('aws_security_group','aws_network_acl'): assert prefix(k)+'.'+t+'.x' in evidence
    assert all(not e['packet_traversable'] for e in analyze_reference_graph(r)['edges'])


@pytest.mark.parametrize('stage,side,direction,leg',[
    ('SG_EGRESS','a','egress','REQ'),('SG_INGRESS','b','ingress','REQ'),
    ('NACL_EGRESS','a','egress','REQ'),('NACL_INGRESS','b','ingress','REQ'),
    ('NACL_EGRESS','b','egress','RET'),('NACL_INGRESS','a','ingress','RET')])
def test_module_policy_isolation(stage,side,direction,leg,monkeypatch):
    r,i,s=setup(project(True),monkeypatch); assert not s['analysis_restricted'],s
    if stage.startswith('SG'):
        # Remove exactly the rule for the requested module, not a same-name SG.
        r=[x for x in r if x.id!='aws_vpc_security_group_'+direction+'_rule.'+('send' if side=='a' else 'receive')]
    else:
        target=next(x for x in r if x.id=='module.'+side+'.module.inner.aws_network_acl.x')
        target.attributes[direction]=[arow(443 if leg=='RET' else 49152)]
    _,o=run(r,i,s); assert o['predicted_connectivity']=='BLOCKED',o
    step=next(x for k in ('request','response') for x in o['session_trace'][k]['steps'] if x['id']==o['first_blocker_step'])
    assert step['stage']==stage and step['id'].startswith(leg)
    assert step['resource'].startswith('module.'+side+'.module.inner.')


def test_module_sg_wrong_same_name(monkeypatch):
    d=project();d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out('b','sg')
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='BLOCKED' and o['first_blocker_step']=='REQ05'


@pytest.mark.parametrize('case',['unknown_target','blackhole','duplicate_route'])
def test_module_route_unknown(case,monkeypatch):
    d=project(); row={'cidr_block':'10.0.2.0/24','gateway_id':'local'}
    if case=='unknown_target':row['gateway_id']='igw-not-proven'
    if case=='blackhole':row['state']='blackhole'
    if case=='duplicate_route':row['cidr_block']='10.0.0.0/16'
    d['node/main.tf']['resource'][3]['aws_route_table']['x']['route']=[row]
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='UNKNOWN' and o['first_blocker'] is None


@pytest.mark.parametrize('case',['duplicate_ip','missing','wrong_type','wrong_attribute','cycle','remote','data','count_module','provider_alias','child_provider','unsupported_resource','unknown_dynamic','missing_membership','overlap','region','unknown_input','wrong_acl','auto_tfvars','wrong_provider_source'])
def test_module_restriction(case,monkeypatch):
    d=project();root=d['main.tf'];child=d['node/main.tf'];a=root['module'][0]['a'];b=root['module'][1]['b'];res=child['resource']
    if case=='duplicate_ip': b.update(cidr=a['cidr'],ip=a['ip'])
    if case=='missing':res[2]['aws_instance']['x']['subnet_id']=ref('aws_subnet','missing')
    if case=='wrong_type':res[2]['aws_instance']['x']['subnet_id']=ref('aws_security_group')
    if case=='wrong_attribute':res[2]['aws_instance']['x']['subnet_id']=ref('aws_subnet',attr='arn')
    if case=='cycle':child['module']=[mod('loop','../')]
    if case=='remote':b['source']='git::https://example.invalid/module'
    if case=='data':child['data']=[{'aws_vpc':{'other':{}}}]
    if case=='count_module':b['count']=2
    if case=='provider_alias':root['provider']=[{'aws':{'alias':'alternate'}}]
    if case=='child_provider':child['provider']=[{'aws':{'region':'us-east-1'}}]
    if case=='unsupported_resource':res.append(resource('aws_lb','lb'))
    if case=='unknown_dynamic':res[5]['aws_network_acl']['x']['dynamic']=[{'ingress':{'for_each':'${var.missing}'}}]
    if case=='missing_membership':del res[2]['aws_instance']['x']['vpc_security_group_ids']
    if case=='overlap':b['cidr']='10.0.1.0/24';b['ip']='10.0.1.20'
    if case=='region':res[2]['aws_instance']['x']['region']='us-west-2'
    if case=='unknown_input':b['ip']='${var.missing}'
    if case=='wrong_acl':res[6]['aws_network_acl_association']['x']['network_acl_id']=ref('aws_security_group')
    if case=='auto_tfvars':d['terraform.tfvars']={}
    if case=='wrong_provider_source':root['terraform']=[{'required_providers':[{'aws':{'source':'example/aws'}}]}]
    r,i,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert s['project']['module_expansion']=='LOCAL_TOPOLOGY_H2D1'
    with pytest.raises(ValueError,match='restricted'): AnalysisApp(r,i,s).analyze({})


@pytest.mark.parametrize('addr,kind',[('aws_vpc.a','aws_vpc'),('module.a.module.b.aws_instance.x[1]','aws_instance'),('module.a[0].module.b["k"].aws_security_group.x["dev"]','aws_security_group'),('module.a',None),('module.a.aws_vpc.x[*]',None),('module.a.aws_vpc.x.extra',None)])
def test_resource_kind(addr,kind):assert resource_kind(addr)==kind


def test_fixed_module_internal_count(monkeypatch):
    d=project();child=d['node/main.tf'];r=child['resource'];r[2]['aws_instance']['x']['count']=1
    rs,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    a,o=run(rs,i,s);assert all(x['resource'].endswith('aws_instance.x[0]') for x in a.endpoints) and o['predicted_connectivity']=='REACHABLE'


# Actual HCL is generated from the deliberately small fixture grammar, NOT a
# replacement for hcl2; these tests require the installed production parser.
def hcl_literal(x):
    if isinstance(x,str) and x.startswith('${') and x.endswith('}'):return x[2:-1]
    if isinstance(x,list):return '['+', '.join(hcl_literal(y) for y in x)+']'
    return json.dumps(x)
def hcl_body(spec):
    lines=[]
    for k,v in spec.items():
        if isinstance(v,list) and v and isinstance(v[0],dict):
            lines.extend(k+' {\n'+hcl_body(y)+'\n}' for y in v)
        else:lines.append(k+' = '+hcl_literal(v))
    return '\n'.join(lines)
def hcl_file(doc):
    blocks=[]
    for kind,entries in doc.items():
        for entry in entries:
            for name,spec in entry.items():
                if kind=='resource':
                    for rn,attrs in spec.items():blocks.append('resource '+json.dumps(name)+' '+json.dumps(rn)+' {\n'+hcl_body(attrs)+'\n}')
                else:blocks.append(kind+' '+json.dumps(name)+' {\n'+hcl_body(spec)+'\n}')
    return '\n'.join(blocks)


@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('sport,dport,expected',[(49152,443,'REACHABLE'),(49152,5432,'BLOCKED'),(49153,443,'BLOCKED')])
@pytest.mark.parametrize('real_hcl',[False,True],ids=['synthetic','real_hcl'])
def test_module_http(nested,sport,dport,expected,real_hcl,monkeypatch):
    d=project(nested)
    if sport==49153:
        child=d['leaf/main.tf' if nested else 'node/main.tf']
        child['resource'][5]['aws_network_acl']['x']['egress']=[arow(443),dict(arow(49152),rule_no=110)]
    if real_hcl:
        import hcl2  # require actual parser; never silently skip missing dependency
        entry=zip_bytes({k:hcl_file(x) for k,x in d.items()})
    else:
        from rc41_spawned_parser import prepare_with_synthetic_parser
        from scripts import serve_cloudpath

        monkeypatch.setattr(serve_cloudpath, 'prepare_upload', prepare_with_synthetic_parser)
        entry=zip_bytes({k:json.dumps(x) for k,x in d.items()})
    app=AnalysisApp([],'initial');
    with create_server(app,0) as server:
        th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        try:
            base='http://127.0.0.1:'+str(server.server_port)
            def post(path,data,token):
                req=Request(base+path,json.dumps(data).encode(),{'Content-Type':'application/json','Origin':base,'X-CloudPath-Token':token})
                with urlopen(req,timeout=5) as response:return json.load(response)
            c=post('/api/upload',{'input_identity':'initial','files':[entry],'root':'.'},app.token)
            assert not c['snapshot']['analysis_restricted'],c
            data=payload(app,input_identity=c['input_identity'],source_port=sport,destination_port=dport)
            with pytest.raises(HTTPError) as e:post('/api/analyze',data,app.token)
            assert e.value.code==403
            o=post('/api/analyze',data,c['token']);assert o['predicted_connectivity']==expected,o
            if sport==49153: assert o['first_blocker_step'].startswith('RET')
        finally:server.shutdown();th.join(timeout=3)


def test_root_endpoint_and_child_vpc(monkeypatch):
    d=project(); root=d['main.tf']; child=d['node/main.tf']
    root['resource'].pop(0)
    root['module'].append(mod('network','./network'))
    d['network/main.tf']={'resource':[resource('aws_vpc','x',cidr_block='10.0.0.0/16')],'output':[output('vpc',ref('aws_vpc'))]}
    for k in ('a','b'): next(m[k] for m in root['module'] if k in m)['vpc']=out('network','vpc')
    child['resource'].pop(2)
    for k,ip in [('a','10.0.1.10'),('b','10.0.2.20')]:
        root['resource'].append(resource('aws_instance',k,subnet_id=out(k,'subnet'),private_ip=ip,vpc_security_group_ids=[out(k,'sg')]))
    r,i,s=setup(d,monkeypatch); assert not s['analysis_restricted'],s
    a,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE'
    assert all(e['vpc']=='module.network.aws_vpc.x' for e in a.endpoints)
    assert a.endpoints[0]['resource']=='aws_instance.a'


def test_standalone_acl_rules_from_root(monkeypatch):
    d=project(); child=d['node/main.tf'];root=d['main.tf']
    acl=child['resource'][5]['aws_network_acl']['x'];del acl['ingress'];del acl['egress']
    child['output'].append(output('acl',ref('aws_network_acl')))
    for side in ('a','b'):
        for direction,port in [('ingress',49152 if side=='a' else 443),('egress',443 if side=='a' else 49152)]:
            root['resource'].append(resource('aws_network_acl_rule',side+'_'+direction,network_acl_id=out(side,'acl'),rule_number=100,egress=direction=='egress',protocol='tcp',rule_action='allow',cidr_block='10.0.0.0/16',from_port=port,to_port=port))
    r,i,s=setup(d,monkeypatch); assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE'
    _,o=run(r,i,s,source_port=49153);assert o['predicted_connectivity']=='BLOCKED' and o['first_blocker_step'].startswith('RET')
