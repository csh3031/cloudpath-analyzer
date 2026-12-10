import base64
import json
import threading
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest
from backend.iac.upload_snapshot import validate_files, inspect_document, load_snapshot, MAX_BYTES
from scripts import serve_cloudpath as web
from test_web_analysis import payload
from test_session_analyzer import fixture


def entry(name='main.tf', raw=b'example'):
    return {'name':name,'content_base64':base64.b64encode(raw).decode('ascii')}


def test_file_bytes_unchanged():
    raw='resource {}\r\n# 한글\n'.encode()
    assert validate_files([entry(raw=raw)]) == [('main.tf',raw)]

@pytest.mark.parametrize('files', [[],[entry('../x.tf')],[entry('x.tfvars')], [entry('x.tf'),entry('X.tf')], [entry('override.tf')], [entry('x_override.tf')], [entry('x.tf',b'\xff')], [{'name':'x.tf','content_base64':'!'}], [entry(str(i)+'.tf') for i in range(51)], [entry(raw=b'x'*(MAX_BYTES+1))]])
def test_invalid_files(files):
    with pytest.raises(ValueError):validate_files(files)

@pytest.mark.parametrize('doc',[{'module':[{}]}, {'data':[{}]}, {'resource':[{'aws_instance':{'a':{'count':2}}}]}, {'resource':[{'aws_instance':{'a':{'subnet_id':'${var.subnet}'}}}]}, {'resource':[{'aws_instance':{'a':{'subnet_id':'${aws_subnet.a[0].id}'}}}]}])
def test_restricted_constructs(doc):
    assert inspect_document(doc)


def test_plain_reference_not_restricted():
    assert not inspect_document({'variable':[{'unused':{}}], 'resource':[{'aws_instance':{'a':{'subnet_id':'${aws_subnet.a.id}'}}}]})


def test_restricted_analysis_server_side():
    app=web.AnalysisApp(fixture(),'id',{'analysis_restricted':True})
    with pytest.raises(ValueError,match='restricted'):app.analyze(payload(app))


def fake_transaction_snapshot(files):
    if files != [entry('new.tf')]:
        raise ValueError('Invalid upload')
    snapshot = {'files': [{'name': 'new.tf', 'bytes': 7}], 'resource_count': len(fixture()),
                'warnings': [], 'analysis_restricted': False}
    return fixture(), 'new', snapshot


prepare_upload = web.prepare_upload


def prepare_transaction_upload(app, body):
    from unittest.mock import patch

    with patch.object(web, 'load_snapshot', fake_transaction_snapshot):
        return prepare_upload(app, body)


def test_upload_http_transaction_and_queries(monkeypatch):
    app=web.AnalysisApp(fixture(),'initial')
    _, _, snap = fake_transaction_snapshot([entry('new.tf')])
    monkeypatch.setattr(web, 'prepare_upload', prepare_transaction_upload)
    with web.create_server(app,0) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            base=f'http://127.0.0.1:{server.server_port}'
            def get(path):
                with urlopen(base+path,timeout=5) as r:return r.read()
            def context():return json.loads(get('/api/context?utm_source=chatgpt.com'))
            def post(path, body, token, origin=base):
                headers={'Content-Type':'application/json','Origin':origin,'X-CloudPath-Token':token}
                with urlopen(Request(base+path,json.dumps(body).encode(),headers),timeout=5) as r:return json.load(r)
            assert b'id="upload-form"' in get('/?utm_source=chatgpt.com')
            old=context();body={'input_identity':'initial','files':[entry('new.tf')]}
            for bad,token,origin,code in [(body,'bad',base,403),(body,old['token'],'http://example.com',403),({**body,'files':[entry('bad.tf')]},old['token'],base,400),({**body,'input_identity':'stale'},old['token'],base,400)]:
                with pytest.raises(HTTPError) as e:post('/api/upload',bad,token,origin)
                assert e.value.code==code and context()['input_identity']=='initial'
            new=post('/api/upload?x=1',body,old['token']);assert new['input_identity']=='new' and new['snapshot']==snap and new['token']!=old['token']
            assert context()==new and b'"input_identity":"new"' in get('/')
            with pytest.raises(HTTPError) as e:post('/api/analyze',payload(app),old['token'])
            assert e.value.code==403
            with pytest.raises(HTTPError) as e:post('/api/analyze',payload(app),new['token'])
            assert e.value.code==400
            assert post('/api/analyze?x=1',payload(app,input_identity='new'),new['token'])['predicted_connectivity']=='REACHABLE'
        finally:server.shutdown();thread.join(timeout=3)


def test_hcl_split_snapshot():
    sample=Path('samples/terraform/session_demo.tf').read_bytes()
    # Split at a top-level resource boundary, preserving the input bytes.
    i=sample.index(b'resource "aws_network_acl" "a"')
    r,identity,snapshot=load_snapshot([entry('network.tf',sample[:i]),entry('security.tf',sample[i:])])
    assert snapshot['resource_count']==15 and not snapshot['analysis_restricted']
    app=web.AnalysisApp(r,identity,snapshot)
    assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'
    assert load_snapshot([entry('security.tf',sample[i:]),entry('network.tf',sample[:i])])[1]==identity


def test_hcl_invalid_and_duplicate():
    with pytest.raises(ValueError,match='HCL parsing failed'):load_snapshot([entry(raw=b'resource {')])
    raw=b'resource "aws_vpc" "x" { cidr_block = "10.0.0.0/16" }'
    with pytest.raises(ValueError,match='Duplicate Terraform resource IDs'):load_snapshot([entry('a.tf',raw),entry('b.tf',raw)])


def test_hcl_module_partial_graph():
    raw=b'resource "aws_vpc" "x" { cidr_block = "10.0.0.0/16" }\nmodule "remote" { source = "./not-read" }'
    r,identity,snapshot=load_snapshot([entry(raw=raw)])
    assert len(r)==1 and snapshot['analysis_restricted']
    assert web.AnalysisApp(r,identity,snapshot).context()['snapshot']['warnings']


# H2a parsed-document contracts are independent of the HCL parser dependency.
def _h2a_doc(spec, value='${var.net}', field='cidr_block'):
    return [{'variable': [{'net': spec}]}, {'resource': [{'aws_vpc': {'a': {field: value}}}]}]


def test_h2a_root_default_order_and_immutability():
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    from copy import deepcopy
    docs = _h2a_doc({'default': '"10.0.0.0/16"', 'type': '${string}'})
    before = deepcopy(docs)
    out, count = resolve_root_documents(docs[::-1])
    assert count == 1 and docs == before
    assert resources_from_document(out[0])[0].attributes['cidr_block'] == '10.0.0.0/16'
    assert not inspect_document(out[0])


def test_h2a_explicit_override_wins():
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    docs = _h2a_doc({'default': '"10.0.0.0/16"', 'type': '${string}'})
    out, count = resolve_root_documents(docs, {'net': '"10.1.0.0/16"'})
    assert count == 1 and resources_from_document(out[1])[0].attributes['cidr_block'] == '10.1.0.0/16'


@pytest.mark.parametrize('spec,overrides', [
    ({}, None),
    ({'default': '"10.0.0.0/16"', 'sensitive': True}, None),
    ({'default': '"10.0.0.0/16"', 'ephemeral': True}, None),
    ({'default': '"10.0.0.0/16"', 'validation': [{}]}, None),
    ({'default': '"10.0.0.0/16"', 'type': '${list(string)}'}, None),
    ({'default': '"10.0.0.0/16"', 'type': '${string}'}, {'net': 42}),
    ({'default': '"10.0.0.0/16"'}, {'net': None}),
    ({'default': '${file("/not-read")}'}, None),
    ({'default': '"10.0.1.1/16"'}, None),
    ({'default': '"not-a-network"'}, None),
])
def test_h2a_unresolved_never_fallback(spec, overrides):
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    out, count = resolve_root_documents(_h2a_doc(spec), overrides)
    assert count == 0 and inspect_document(out[1])
    assert resources_from_document(out[1])[0].attributes['cidr_block'] == '${var.net}'


@pytest.mark.parametrize('value,field', [('"${var.net}"','cidr_block'), ('${var.net}','password'),
                                        ('${var.net}','tags'), ('${var.net}','vpc_id'),
                                        ('${local.net}','cidr_block'), ('${var.net[0]}','cidr_block')])
def test_h2a_only_direct_safe_slots(value, field):
    from backend.iac.terraform_parser import resolve_root_documents
    docs = _h2a_doc({'default': '"10.0.0.0/16"'}, value, field)
    out, count = resolve_root_documents(docs)
    assert count == 0 and out == docs and inspect_document(out[1])


def test_h2a_nested_rule_and_type_identity():
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    docs = [{'variable': [{'p': {'default': 443, 'type': '${number}'}},
                           {'net': {'default': '"10.0.0.0/16"'}},
                           {'flag': {'default': False, 'type': '${bool}'}}]},
            {'resource': [{'aws_security_group': {'a': {'ingress': [{'from_port': '${var.p}', 'cidr_blocks': ['${var.net}']}]}}},
                          {'aws_network_acl_rule': {'a': {'egress': '${var.flag}'}}}]}]
    out, count = resolve_root_documents(docs)
    sg, acl = resources_from_document(out[1])
    assert count == 3 and sg.attributes['ingress'][0] == {'from_port': 443, 'cidr_blocks': ['10.0.0.0/16']}
    assert acl.attributes['egress'] is False


def test_h2a_duplicate_variables_rejected():
    from backend.iac.terraform_parser import resolve_root_documents
    docs = _h2a_doc({'default': '"10.0.0.0/16"'})
    with pytest.raises(ValueError, match='Duplicate Terraform variable'):
        resolve_root_documents([*docs, docs[0]])


def test_h2a_undeclared_override_rejected():
    from backend.iac.terraform_parser import resolve_root_documents
    with pytest.raises(ValueError, match='undeclared variables'):
        resolve_root_documents(_h2a_doc({}), {'other': 'value'})


@pytest.mark.parametrize('names', [('a.tfvars',), ('a.tf','a.tfvars','b.tfvars'), ('a.tfvars','plan.json'), ('a.tf','../a.tfvars')])
def test_h2a_tfvars_input_limits(names):
    with pytest.raises(ValueError):
        validate_files([entry(n) for n in names], allow_plan=True, allow_tfvars=True)


def test_h2a_real_hcl_default_override_and_packet_trace():
    sample = Path('samples/terraform/session_demo.tf').read_text()
    # Exact two endpoint values and CIDR use variables from a separate root file.
    sample = sample.replace('private_ip = "10.0.1.10"','private_ip = var.source_ip').replace('cidr_block = "10.0.0.0/16"','cidr_block = var.network')
    variables = b'''variable "source_ip" {\n  type = string\n  default = "10.0.1.10"\n}\nvariable "network" {\n  type = string\n  default = "10.0.0.0/16"\n}\n'''
    files = [entry('network.tf',sample.encode()),entry('variables.tf',variables)]
    r, identity, snap = load_snapshot(files)
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references'] == 2
    assert identity.startswith('sha256-hcl-root-v2:') and load_snapshot(files[::-1])[1] == identity
    app = web.AnalysisApp(r,identity,snap)
    assert app.analyze(payload(app))['predicted_connectivity'] == 'REACHABLE'
    changed = [*files,entry('chosen.tfvars',b'source_ip = "10.0.1.11"\n')]
    r2, id2, snap2 = load_snapshot(changed)
    assert id2 != identity and load_snapshot(changed[::-1])[1] == id2
    assert not snap2['analysis_restricted'] and snap2['hcl_resolution']['explicit_tfvars']
    assert web.AnalysisApp(r2,id2,snap2).endpoints[0]['ip'] == '10.0.1.11'


def test_h2a_real_hcl_secret_and_complex_expression_restricted():
    raw = b'''variable "network" {\n  sensitive = true\n  default = "10.0.0.0/16"\n}\nresource "aws_vpc" "a" {\n  cidr_block = var.network\n}\nresource "aws_subnet" "b" {\n  vpc_id = aws_vpc.a.id\n  cidr_block = cidrsubnet(var.network, 8, 1)\n}\n'''
    resources, identity, snapshot = load_snapshot([entry('main.tf',raw)])
    assert snapshot['analysis_restricted'] and snapshot['hcl_resolution']['resolved_references'] == 0
    assert '10.0.0.0/16' not in repr(resources)
    assert b'10.0.0.0/16' not in web.AnalysisApp(resources,identity,snapshot).html
    with pytest.raises(ValueError, match='restricted'):
        web.AnalysisApp(resources,identity,snapshot).analyze({})


def test_h2a_parsed_integration_role_digest_and_web_trace(monkeypatch):
    """Synthetic parsed documents, not a test of HCL serialization."""
    import sys
    from types import SimpleNamespace
    from copy import deepcopy
    # Existing independent session fixture, converted to parser-shaped input.
    resources = fixture()
    resource_blocks = []
    for r in resources:
        typ, name = r.id.split('.', 1)
        attrs = deepcopy(r.attributes)
        if r.id == 'aws_instance.a':
            attrs['private_ip'] = '${var.source_ip}'
        resource_blocks.append({typ: {name: attrs}})
    docs = {'root': {'resource': resource_blocks},
            'vars': {'variable': [{'source_ip': {'default':'"10.0.1.10"'}}]},
            'over': {'source_ip':'"10.0.1.11"'}}
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=lambda raw:deepcopy(docs[raw])))
    files = [entry('root.tf', b'root'),entry('vars.tf', b'vars')]
    r, identity, snap = load_snapshot(files)
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references'] == 1
    assert identity.startswith('sha256-hcl-root-v2:')
    assert web.AnalysisApp(r,identity,snap).analyze(payload(web.AnalysisApp(r,identity,snap)))['predicted_connectivity']=='REACHABLE'
    changed = files+[entry('values.tfvars',b'over')]
    r2, id2, snap2 = load_snapshot(changed)
    assert id2 != identity and load_snapshot(changed[::-1])[1] == id2
    assert web.AnalysisApp(r2,id2,snap2).endpoints[0]['ip'] == '10.0.1.11'


def test_h2a_nested_map_or_list_not_expanded():
    from backend.iac.terraform_parser import resolve_root_documents
    docs = _h2a_doc({'default':'"10.0.0.0/16"'}, {'nested':'${var.net}'}, 'tags')
    docs[1]['resource'].append({'aws_security_group':{'b':{'ingress':[{'cidr_blocks':[['${var.net}']]}]}}})
    out,count=resolve_root_documents(docs)
    assert count==0 and out==docs and inspect_document(out[1])


def test_h2a_real_hcl_required_override_and_legacy_reference():
    raw=b'''variable "net" {\n type = string\n}\nresource "aws_vpc" "a" {\n cidr_block = var.net\n}\nresource "aws_subnet" "b" {\n vpc_id = aws_vpc.a.id\n cidr_block = "10.0.1.0/24"\n}\n'''
    files=[entry('main.tf',raw)]
    r,_,snap=load_snapshot(files)
    assert snap['analysis_restricted']
    r,_,snap=load_snapshot(files+[entry('inputs.tfvars',b'net="10.0.0.0/16"\n')])
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references']==1
    from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
    assert any(e['source']=='aws_subnet.b' and e['target']=='aws_vpc.a' and e['packet_traversable'] is False for e in analyze_reference_graph(r)['edges'])


def test_h2a_invalid_default_not_legitimized_by_override():
    from backend.iac.terraform_parser import resolve_root_documents
    docs=_h2a_doc({'type':'${string}','default':42})
    out,count=resolve_root_documents(docs,{'net':'"10.0.0.0/16"'})
    assert count==0 and inspect_document(out[1])

# H2a.1 project archive contract (no Terraform or filesystem extraction).
def _zip_entry(members):
    import io, zipfile
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, raw in members:
            z.writestr(name, raw)
    return entry('project.zip', out.getvalue())


def test_project_paths_preserved_and_non_sources_ignored():
    from backend.iac.upload_snapshot import read_project_zip
    sources, ignored = read_project_zip(_zip_entry([('project/main.tf', b'a'), ('project/modules/net/main.tf', b'b'),
        ('project/.terraform/modules/downloaded/main.tf', b'no'), ('project/.git/config', b'no'), ('project/setup.sh', b'no')]))
    assert sources == {'project/main.tf': b'a', 'project/modules/net/main.tf': b'b'} and ignored == 3


@pytest.mark.parametrize('name', ['../outside.tf', '/outside.tf', 'C:/x.tf', 'a\\x.tf', 'a//x.tf', 'a/./x.tf', 'a/../x.tf',
                                 'a./x.tf', 'a/terraform.tfstate', '.env', 'a/.aws/credentials', 'x.pem', 'a/x.tf.json',
                                 'a/x.tfvars.json', 'a/override.tf', 'a/x_override.tf'])
def test_project_reject_unsafe_or_unsupported_members(name):
    from backend.iac.upload_snapshot import read_project_zip
    with pytest.raises(ValueError):
        read_project_zip(_zip_entry([('main.tf',b'a'),(name,b'b')]))


@pytest.mark.parametrize('members', [[('main.tf',b'a'),('MAIN.tf',b'b')], [('A/main.tf',b'a'),('a/other.tf',b'b')],
                                    [('main.tf',b'a'),('main.tf/x.tf',b'b')], [('main.tf',b'\xff')], [('readme.md',b'a')]])
def test_project_reject_conflicts_or_missing_source(members):
    from backend.iac.upload_snapshot import read_project_zip
    with pytest.raises(ValueError): read_project_zip(_zip_entry(members))


def test_project_reject_symlink():
    import zipfile, stat
    from backend.iac.upload_snapshot import read_project_zip
    link=zipfile.ZipInfo('link.tf');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
    with pytest.raises(ValueError,match='links'): read_project_zip(_zip_entry([('main.tf',b'a'),(link,b'/never-read')]))


def test_project_reject_expanded_limit():
    from backend.iac.upload_snapshot import read_project_zip, MAX_ZIP_EXPANDED
    with pytest.raises(ValueError,match='expanded'): read_project_zip(_zip_entry([('main.tf',b'a'),('readme',b'x'*(MAX_ZIP_EXPANDED+1))]))


def test_project_reject_source_limit():
    from backend.iac.upload_snapshot import read_project_zip, MAX_PROJECT_FILES
    with pytest.raises(ValueError,match='source limit'): read_project_zip(_zip_entry([(f'{i}.tf',b'a') for i in range(MAX_PROJECT_FILES+1)]))


def test_project_root_ancestor_and_explicit_variables():
    from backend.iac.upload_snapshot import select_project_root
    s={'project/main.tf':b'a','project/modules/net/main.tf':b'b','project/terraform.tfvars':b'c'}
    root,dirs,items=select_project_root(s,root='project',tfvars='project/terraform.tfvars')
    assert root=='project' and dirs==['project','project/modules/net'] and items==[('main.tf',b'a'),('terraform.tfvars',b'c')]
    assert select_project_root(s,root='project')[2]==[('main.tf',b'a')]


def test_project_ambiguous_root_requires_selection():
    from backend.iac.upload_snapshot import select_project_root
    s={'env/dev/main.tf':b'a','env/prod/main.tf':b'b','modules/net/main.tf':b'c'}
    with pytest.raises(ValueError,match='env/dev'): select_project_root(s)
    assert select_project_root(s,'env/prod')[2]==[('main.tf',b'b')]
    with pytest.raises(ValueError): select_project_root(s,'../outside')
    with pytest.raises(ValueError): select_project_root(s,'env/dev','env/prod/main.tf')


def test_project_binding_and_no_auto_tfvars(monkeypatch):
    from backend.iac import upload_snapshot as u
    def stub(items, **kwargs):
        return fixture(), 'legacy', {'warnings':[], 'analysis_restricted':False}
    monkeypatch.setattr(u,'_load_items',stub)
    members=[('main.tf',b'a'),('modules/net/main.tf',b'b'),('terraform.tfvars',b'c')]
    _, a, snap=u.load_snapshot([_zip_entry(members)],root='.')
    assert snap['analysis_restricted'] and snap['project']['remote_modules']=='UNSUPPORTED_V1'
    assert a==u.load_snapshot([_zip_entry(members[::-1])],root='.')[1]
    _, b, snap=u.load_snapshot([_zip_entry(members)],root='.',tfvars='terraform.tfvars')
    assert a!=b and not snap['analysis_restricted']
    assert a!=u.load_snapshot([_zip_entry([members[0],('modules/other/main.tf',b'b'),members[2]])],root='.')[1]


@pytest.mark.parametrize('source', ['"terraform-aws-modules/vpc/aws"','"git::https://example.invalid/module"','"https://example.invalid/x"','"/host/path"'])
def test_project_remote_module_never_supported(source):
    assert 'Remote or non-local Module is unsupported in V1; no download' in inspect_document({'module':[{'net':{'source':source}}]})


def test_project_local_module_not_misclassified():
    assert 'Remote or non-local Module is unsupported in V1; no download' not in inspect_document({'module':[{'net':{'source':'"../modules/net"'}}]})


def test_project_mixed_and_non_zip_options_rejected():
    with pytest.raises(ValueError): load_snapshot([_zip_entry([('main.tf',b'a')]),entry()])
    with pytest.raises(ValueError): load_snapshot([entry()],root='.')


def test_project_real_hcl_module_only_root():
    raw=b'module "net" { source = "./modules/net" }'
    r,identity,snap=load_snapshot([_zip_entry([('main.tf',raw),('modules/net/main.tf',b'resource "aws_vpc" "x" { cidr_block = "10.0.0.0/16" }')])],root='.')
    assert [x.id for x in r]==['module.net.aws_vpc.x'] and snap['analysis_restricted'] and snap['project']['module_expansion']=='LOCAL_TOPOLOGY_H2D1'
    assert web.AnalysisApp(r,identity,snap).endpoints==[]


def test_project_real_hcl_selected_root_tfvars():
    raw=b'variable "cidr" { default = "10.0.0.0/16" }\nresource "aws_vpc" "x" { cidr_block = var.cidr }'
    r,_,snap=load_snapshot([_zip_entry([('dev/main.tf',raw),('prod/main.tf',raw),('dev/terraform.tfvars',b'cidr = "10.1.0.0/16"')])],root='dev',tfvars='dev/terraform.tfvars')
    assert len(r)==1 and r[0].attributes['cidr_block']=='10.1.0.0/16' and not snap['analysis_restricted']


def test_project_real_hcl_remote_warning():
    raw=b'module "net" { source = "terraform-aws-modules/vpc/aws" }'
    _,_,snap=load_snapshot([_zip_entry([('main.tf',raw)])])
    assert snap['analysis_restricted'] and any('Remote or non-local' in x for x in snap['warnings'])


def test_project_ui_contract():
    html=Path('frontend/static/topology_viewer.html').read_text()
    assert 'accept=".zip,.tf,.tfvars,.json"' in html and 'id="project-root"' in html and 'id="project-tfvars"' in html
    assert 'V1.0은 원격 Module' in html and '자동 다운로드하지 않습니다' in html

# H2b bounded expression contracts (parser-shaped documents).
def _h2b_resolve(expression, *, variables=None, locals_=None, field='cidr_block', typ='aws_subnet', overrides=None):
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    from copy import deepcopy
    docs = [{'locals': [locals_ or {}]}, {'variable': [{k:v} for k,v in (variables or {}).items()]},
            {'resource': [{typ: {'x': {field: expression}}}]}]
    original = deepcopy(docs)
    out, n = resolve_root_documents(docs, overrides)
    assert docs == original
    return resources_from_document(out[-1])[0].attributes[field], n, inspect_document(out[-1])

@pytest.mark.parametrize('expr,variables,locals_,expected', [
    ('${cidrsubnet(var.base, 8, 2)}', {'base':{'default':'"10.0.0.0/16"'}}, {}, '10.0.2.0/24'),
    ('${local.subnet}', {}, {'subnet':'${cidrsubnet(local.base, 8, 3)}','base':'"10.0.0.0/16"'}, '10.0.3.0/24'),
    ('${local.subnet}', {}, {'subnet':'${local.other}', 'other':'${local.base}', 'base':'"10.0.0.0/16"'}, '10.0.0.0/16'),
    ('${var.networks["dev"]}', {'networks':{'type':'${map(string)}','default':{'dev':'"10.1.0.0/16"'}}}, {}, '10.1.0.0/16'),
    ('${var.networks[1]}', {'networks':{'type':'${list(string)}','default':['"10.0.0.0/16"','"10.1.0.0/16"']}}, {}, '10.1.0.0/16'),
    ('${local.networks.dev}', {}, {'networks':{'dev':'"10.2.0.0/16"'}}, '10.2.0.0/16'),
    ('${local.networks[0].dev}', {}, {'networks':[{'dev':'"10.2.0.0/16"'}]}, '10.2.0.0/16'),
    ('${lookup(local.networks, "dev", "10.3.0.0/16")}', {}, {'networks':{'dev':'"10.2.0.0/16"'}}, '10.2.0.0/16'),
    ('${lookup(local.networks, "prod", "10.3.0.0/16")}', {}, {'networks':{'dev':'"10.2.0.0/16"'}}, '10.3.0.0/16'),
    ('${merge(local.a, local.b).dev}', {}, {'a':{'dev':'"10.2.0.0/16"'},'b':{'dev':'"10.3.0.0/16"'}}, '10.3.0.0/16'),
    ('${cidrsubnet(local.base, 8, length(local.items))}', {}, {'base':'"10.0.0.0/16"','items':[1,2]}, '10.0.2.0/24'),
    ('${cidrsubnet("10.0.0.0/16", 8, 1 + 2 * 3)}', {}, {}, '10.0.7.0/24'),
    ('${cidrsubnet("10.0.0.0/16", 8, (1 + 2) * 3)}', {}, {}, '10.0.9.0/24'),
    ('${cidrsubnet("10.0.0.0/16", 8, 4 - 1)}', {}, {}, '10.0.3.0/24'),
    ('${cidrsubnet("10.0.0.0/16", 8, -1 + 3)}', {}, {}, '10.0.2.0/24'),
    ('${cidrsubnet("10.0.0.0/16", 0, 0)}', {}, {}, '10.0.0.0/16'),
    ('${cidrsubnet("10.0.0.0/16", 16, 65535)}', {}, {}, '10.0.255.255/32'),
])
def test_h2b_supported_expression(expr, variables, locals_, expected):
    value,n,reasons = _h2b_resolve(expr, variables=variables, locals_=locals_)
    assert value == expected and n == 1 and not reasons

@pytest.mark.parametrize('expr,variables,locals_', [
    ('${local.a}',{}, {'a':'${local.b}','b':'${local.a}'}),
    ('${local.a}',{}, {'a':'${local.a}'}),
    ('${local.missing}',{}, {}),
    ('${cidrsubnet(var.base,8,1)}',{'base':{'default':'"10.0.0.0/16"','sensitive':True}},{}),
    ('${lookup(var.map,"a","10.0.0.0/16")}',{'map':{'sensitive':True,'default':{}}},{}),
    ('${lookup(local.map,"a","10.0.0.0/16")}',{}, {'map':{'b':'${var.missing}'}}),
    ('${local.map.a}',{}, {'map':{'a':'"10.0.0.0/16"','b':'${var.missing}'}}),
    ('${var.map.a}',{'map':{'type':'${map(string)}','default':{'a':1}}},{}),
    ('${var.map[0]}',{'map':{'default':{'0':'"10.0.0.0/16"'}}},{}),
    ('${var.list[-1]}',{'list':{'default':['"10.0.0.0/16"']}},{}),
    ('${var.list[1]}',{'list':{'default':['"10.0.0.0/16"']}},{}),
    ('${cidrsubnet("10.0.0.0/16",8,256)}',{},{}),
    ('${cidrsubnet("10.0.0.0/16",17,0)}',{},{}),
    ('${cidrsubnet("10.0.0.0/16",-1,0)}',{},{}),
    ('${cidrsubnet("10.0.0.0/16",true,0)}',{},{}),
    ('${cidrsubnet("10.0.0.0/16",8,1.5)}',{},{}),
    ('${cidrsubnet("10.0.0.1/16",8,1)}',{},{}),
    ('${cidrsubnet("fd00::/56",8,1)}',{},{}),
    ('${file("/not-read")}',{},{}),
    ('${env("AWS_SECRET_ACCESS_KEY")}',{},{}),
    ('${data.aws_vpc.example.cidr_block}',{},{}),
    ('${local.a}',{}, {'a':'${file("/not-read")}'}),
    ('${lookup(local.map,"a","10.0.0.0/16")}',{}, {'map':{'a':1}}),
    ('${local.map.a}',{}, {'map':{'a':'"10.0.0.0/16"','"a"':'"10.1.0.0/16"'}}),
    ('${cidrsubnet("10.0.0.0/16",8,9007199254740991 + 1)}',{},{}),
    ('${cidrsubnet("10.0.0.0/16",8,1 / 1)}',{},{}),
    ('${local.a}',{}, {**{f'a{i}':f'${{local.a{i+1}}}' for i in range(40)},'a':'${local.a0}','a40':'"10.0.0.0/16"'}),
    ('${local.a[0]}',{}, {'a':['"10.0.0.0/16"']*129}),
    ('${'+'('*40+'local.a'+')'*40+'}',{}, {'a':'"10.0.0.0/16"'}),
])
def test_h2b_unsupported_expression_remains_restricted(expr, variables, locals_):
    value,n,reasons = _h2b_resolve(expr, variables=variables, locals_=locals_)
    assert value == expr and n == 0 and reasons


def test_h2b_whole_cidr_list_and_nested_port():
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    docs=[{'locals':[{'nets':['"10.0.0.0/16"','"10.1.0.0/16"'],'port':'${440 + 3}'}]},
          {'resource':[{'aws_security_group':{'a':{'ingress':[{'cidr_blocks':'${local.nets}','from_port':'${local.port}'}]}}}]}]
    out,n=resolve_root_documents(docs)
    assert n == 2 and not inspect_document(out[1])
    assert resources_from_document(out[1])[0].attributes['ingress'][0] == {'cidr_blocks':['10.0.0.0/16','10.1.0.0/16'],'from_port':443}

@pytest.mark.parametrize('field', ['password','tags','vpc_id'])
def test_h2b_does_not_expand_other_fields(field):
    v,n,reasons=_h2b_resolve('${local.a}',locals_={'a':'"10.0.0.0/16"'},field=field)
    assert v=='${local.a}' and n==0 and reasons


def test_h2b_invalid_list_does_not_partially_expand():
    v,n,reasons=_h2b_resolve('${local.a}',locals_={'a':['"10.0.0.0/16"','"invalid"']},typ='aws_security_group',field='cidr_blocks')
    assert v=='${local.a}' and n==0 and reasons


def test_h2b_collection_override_and_invalid_default():
    var={'map':{'type':'${map(string)}','default':{'a':'"10.0.0.0/16"'}}}
    v,n,reasons=_h2b_resolve('${var.map.a}',variables=var,overrides={'map':{'a':'"10.1.0.0/16"'}})
    assert v=='10.1.0.0/16' and n==1 and not reasons
    var['map']['default']={'a':123}
    v,n,reasons=_h2b_resolve('${var.map.a}',variables=var,overrides={'map':{'a':'"10.1.0.0/16"'}})
    assert n==0 and reasons


def test_h2b_duplicate_locals_rejected():
    from backend.iac.terraform_parser import resolve_root_documents
    with pytest.raises(ValueError,match='Duplicate Terraform local'):
        resolve_root_documents([{'locals':[{'x':1}]},{'locals':[{'x':2}]}])


def test_h2b_parsed_packet_trace(monkeypatch):
    import sys
    from types import SimpleNamespace
    from copy import deepcopy
    blocks=[]
    for r in fixture():
        typ,name=r.id.split('.',1);attrs=deepcopy(r.attributes)
        if r.id=='aws_vpc.main' or typ=='aws_vpc': attrs['cidr_block']='${local.base}'
        if typ=='aws_subnet' and attrs.get('cidr_block')=='10.0.1.0/24': attrs['cidr_block']='${cidrsubnet(local.base, 8, 1)}'
        blocks.append({typ:{name:attrs}})
    docs={'root':{'resource':blocks},'locals':{'locals':[{'base':'"10.0.0.0/16"'}]}}
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=lambda raw:deepcopy(docs[raw])))
    r,identity,snap=load_snapshot([entry('root.tf',b'root'),entry('locals.tf',b'locals')])
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['mode']=='ROOT_BOUNDED_EXPRESSIONS_H2B'
    app=web.AnalysisApp(r,identity,snap)
    assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'


def test_h2b_real_hcl_locals_functions_and_packet_trace():
    raw=Path('samples/terraform/session_demo.tf').read_text().replace('cidr_block = "10.0.0.0/16"','cidr_block = local.base').replace('cidr_block = "10.0.1.0/24"','cidr_block = cidrsubnet(local.base, 8, 1)')
    other=b'variable "base" { default = "10.0.0.0/16" }\nlocals { base = var.base }\n'
    r,identity,snap=load_snapshot([entry('main.tf',raw.encode()),entry('locals.tf',other)])
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references']>=2
    app=web.AnalysisApp(r,identity,snap)
    assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'


def test_h2b_real_hcl_map_list_and_zip():
    raw=b'''variable "nets" {\n type = map(string)\n default = { dev = "10.0.0.0/16" }\n}\nlocals {\n net = lookup(var.nets, "dev", "10.1.0.0/16")\n ports = [443, 80]\n}\nresource "aws_vpc" "a" { cidr_block = local.net }\nresource "aws_security_group" "a" {\n vpc_id = aws_vpc.a.id\n ingress {\n from_port = local.ports[0]\n to_port = local.ports[0]\n protocol = "tcp"\n cidr_blocks = [local.net]\n }\n}\n'''
    r,_,snap=load_snapshot([_zip_entry([('main.tf',raw)])])
    assert not snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references']==4
    by_id={x.id:x for x in r}
    assert by_id['aws_vpc.a'].attributes['cidr_block']=='10.0.0.0/16'
    assert by_id['aws_security_group.a'].attributes['ingress'][0]['from_port']==443


def test_h2b_real_hcl_sensitive_local_restricted():
    raw=b'''variable "secret" {\n sensitive = true\n default = "10.0.0.0/16"\n}\nlocals { net = var.secret }\nresource "aws_vpc" "x" { cidr_block = local.net }\n'''
    r,_,snap=load_snapshot([entry('main.tf',raw)])
    assert snap['analysis_restricted'] and snap['hcl_resolution']['resolved_references']==0
    assert '10.0.0.0/16' not in repr(r)

# H2c: bounded root repetition, exact instance addresses, topology-only gate.
def _h2c_snapshot(doc, monkeypatch):
    import sys
    from types import SimpleNamespace
    from copy import deepcopy
    before=deepcopy(doc)
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=lambda _:deepcopy(doc)))
    out=load_snapshot([entry(raw=b'h2c')]);assert doc==before
    return out


def test_h2c_count_topology_and_server_gate(monkeypatch):
    from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
    from backend.analyzer.network_graph_analyzer import analyze_network_graph
    doc={'resource':[{'aws_vpc':{'a':{'cidr_block':'10.0.0.0/16'}}},
                     {'aws_subnet':{'s':{'count':2,'vpc_id':'${aws_vpc.a.id}','cidr_block':'${cidrsubnet("10.0.0.0/16",8,count.index)}'}}},
                     {'aws_instance':{'i':{'count':2,'subnet_id':'${aws_subnet.s[count.index].id}'}}}]}
    r,identity,snap=_h2c_snapshot(doc,monkeypatch); by={x.id:x for x in r}
    assert len(r)==5 and by['aws_subnet.s[1]'].attributes['cidr_block']=='10.0.1.0/24'
    assert by['aws_instance.i[1]'].attributes['subnet_id']=='${aws_subnet.s[1].id}'
    assert not any('count' in x.attributes for x in r)
    refs=analyze_reference_graph(r);assert not refs['issues']
    assert any(e['source']=='aws_instance.i[1]' and e['target']=='aws_subnet.s[1]' and not e['packet_traversable'] for e in refs['edges'])
    net=analyze_network_graph(r);assert any(e['source']=='aws_subnet.s[1]' and e['target']=='aws_instance.i[1]' and not e['packet_traversable'] for e in net['edges'])
    assert snap['analysis_restricted'] and snap['hcl_resolution']['mode']=='ROOT_REPETITION_TOPOLOGY_H2C'
    app=web.AnalysisApp(r,identity,snap)
    with pytest.raises(ValueError,match='restricted'): app.analyze(payload(app))


def test_h2c_map_each_value_and_key(monkeypatch):
    doc={'locals':[{'nets':{'b':{'cidr':'10.0.2.0/24'},'a':{'cidr':'10.0.1.0/24'}}}],
         'resource':[{'aws_subnet':{'s':{'for_each':'${local.nets}','cidr_block':'${each.value.cidr}'}}},
                     {'aws_instance':{'i':{'for_each':'${local.nets}','subnet_id':'${aws_subnet.s[each.key].id}'}}}]}
    r,_,snap=_h2c_snapshot(doc,monkeypatch);by={x.id:x for x in r}
    assert [x.id for x in r]==['aws_subnet.s["a"]','aws_subnet.s["b"]','aws_instance.i["a"]','aws_instance.i["b"]']
    assert by['aws_subnet.s["b"]'].attributes['cidr_block']=='10.0.2.0/24'
    assert by['aws_instance.i["a"]'].attributes['subnet_id']=='${aws_subnet.s["a"].id}' and snap['analysis_restricted']

@pytest.mark.parametrize('count',[0,1,3,128,'${var.n}','${local.n}'])
def test_h2c_count_values(count,monkeypatch):
    doc={'variable':[{'n':{'default':2}}],'locals':[{'n':2}], 'resource':[{'aws_vpc':{'a':{}}},{'aws_subnet':{'s':{'count':count}}}]}
    r,_,snap=_h2c_snapshot(doc,monkeypatch);n=count if type(count) is int else 2
    assert len(r)==n+1 and snap['analysis_restricted']
    assert {x.id for x in r}=={'aws_vpc.a'}|{f'aws_subnet.s[{i}]' for i in range(n)}

@pytest.mark.parametrize('attrs',[{'count':True},{'count':-1},{'count':129},{'count':1.5},{'count':'${var.secret}'},{'count':'${local.cycle}'},{'count':'${count.index}'},{'count':1,'for_each':{}},{'for_each':['a','b']},{'for_each':'${toset([1, "a"])}'},{'for_each':{'a.b':1}},{'for_each':{'${var.key}':1}},{'dynamic':[{'ingress':{}}]}])
def test_h2c_unsupported_keeps_declaration(attrs,monkeypatch):
    doc={'variable':[{'secret':{'sensitive':True,'default':2}}],'locals':[{'cycle':'${local.cycle}','a':['a','b']}], 'resource':[{'aws_subnet':{'s':attrs}}]}
    r,_,snap=_h2c_snapshot(doc,monkeypatch);assert [x.id for x in r]==['aws_subnet.s'] and snap['analysis_restricted']
    assert set(attrs)<=set(r[0].attributes)


def test_h2c_iterator_scope_does_not_leak_to_local_or_other_resource(monkeypatch):
    doc={'locals':[{'bad':'${count.index}'}],'resource':[{'aws_subnet':{'s':{'count':2,'cidr_block':'${cidrsubnet("10.0.0.0/16",8,local.bad)}'}}},{'aws_instance':{'i':{'subnet_id':'${aws_subnet.s[count.index].id}'}}}]}
    r,_,snap=_h2c_snapshot(doc,monkeypatch);assert r[0].attributes['cidr_block'].startswith('${') and r[-1].attributes['subnet_id']=='${aws_subnet.s[count.index].id}' and snap['analysis_restricted']


def test_h2c_missing_index_not_linked(monkeypatch):
    from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
    r,_,snap=_h2c_snapshot({'resource':[{'aws_subnet':{'s':{'count':1}}},{'aws_instance':{'i':{'subnet_id':'${aws_subnet.s[1].id}'}}}]},monkeypatch)
    g=analyze_reference_graph(r);assert not g['edges'] and any(x.get('target')=='aws_subnet.s[1]' for x in g['issues']) and snap['analysis_restricted']


def test_h2c_duplicate_even_when_zero(monkeypatch):
    with pytest.raises(ValueError,match='Duplicate Terraform resource IDs'):_h2c_snapshot({'resource':[{'aws_subnet':{'s':{'count':0}}},{'aws_subnet':{'s':{}}}]},monkeypatch)


def test_h2c_total_expansion_limit(monkeypatch):
    with pytest.raises(ValueError,match='resource limit'):_h2c_snapshot({'resource':[{'aws_subnet':{f's{i}':{'count':128}}} for i in range(3)]},monkeypatch)


def test_h2c_attribute_expansion_limit(monkeypatch):
    with pytest.raises(ValueError,match='attributes exceed'):_h2c_snapshot({'resource':[{'aws_subnet':{'s':{'count':128,'tags':{'large':'x'*50000}}}}]},monkeypatch)


def test_h2c_non_network_repeat_not_expanded(monkeypatch):
    r,_,snap=_h2c_snapshot({'resource':[{'aws_iam_role':{'r':{'count':2}}}]},monkeypatch)
    assert r[0].id=='aws_iam_role.r' and snap['analysis_restricted']


def test_h2c_real_hcl_count():
    r,_,snap=load_snapshot([entry(raw=b'''resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "s" {
 count = 2
 vpc_id = aws_vpc.a.id
 cidr_block = cidrsubnet("10.0.0.0/16", 8, count.index)
}
resource "aws_instance" "i" {
 count = 2
 subnet_id = aws_subnet.s[count.index].id
}
''')]);by={x.id:x for x in r}
    assert by['aws_subnet.s[1]'].attributes['cidr_block']=='10.0.1.0/24' and by['aws_instance.i[1]'].attributes['subnet_id']=='${aws_subnet.s[1].id}' and snap['analysis_restricted']


def test_h2c_real_hcl_map_zip():
    r,_,snap=load_snapshot([_zip_entry([('main.tf',b'''locals { nets = { a = "10.0.1.0/24", b = "10.0.2.0/24" } }
resource "aws_subnet" "s" {
 for_each = local.nets
 cidr_block = each.value
}
resource "aws_instance" "i" {
 for_each = local.nets
 subnet_id = aws_subnet.s[each.key].id
}
''')])]);by={x.id:x for x in r}
    assert by['aws_subnet.s["b"]'].attributes['cidr_block']=='10.0.2.0/24' and by['aws_instance.i["a"]'].attributes['subnet_id']=='${aws_subnet.s["a"].id}' and snap['analysis_restricted']

# H2c.2a: real server path, distinct indexed policy and route associations.
def _indexed_doc(mode='count'):
    keys = ['a','b']
    loop = {'count':2} if mode=='count' else {'for_each':{'a':0,'b':1}}
    idx = 'count.index' if mode=='count' else 'each.key'
    offset = 'count.index' if mode=='count' else 'each.value'
    def ir(typ, name='x'): return '${'+typ+'.'+name+'['+idx+'].id}'
    def repeated(typ, attrs): return {typ:{'x':{**loop,**attrs}}}
    v='${aws_vpc.a.id}'
    cidr='${cidrsubnet("10.0.0.0/16",8,'+offset+'+1)}'
    rule=dict(protocol='-1',from_port=0,to_port=0,cidr_blocks=['10.0.0.0/16'])
    acl=dict(rule_no=100,action='allow',protocol='-1',cidr_block='10.0.0.0/16',from_port=0,to_port=0)
    return {'locals':[{'ips':['10.0.1.10','10.0.2.20']}], 'resource':[
        {'aws_vpc':{'a':{'cidr_block':'10.0.0.0/16'}}},
        repeated('aws_subnet',{'vpc_id':v,'cidr_block':cidr}),
        repeated('aws_instance',{'subnet_id':ir('aws_subnet'),'private_ip':'${local.ips['+offset+']}','vpc_security_group_ids':[ir('aws_security_group')]}),
        repeated('aws_security_group',{'vpc_id':v,'ingress':[rule.copy()],'egress':[rule.copy()]}),
        repeated('aws_route_table',{'vpc_id':v}),
        repeated('aws_route_table_association',{'subnet_id':ir('aws_subnet'),'route_table_id':ir('aws_route_table')}),
        repeated('aws_network_acl',{'vpc_id':v,'ingress':[acl.copy()],'egress':[acl.copy()]}),
        repeated('aws_network_acl_association',{'subnet_id':ir('aws_subnet'),'network_acl_id':ir('aws_network_acl')})]}

@pytest.mark.parametrize('mode',['count','map'])
def test_h2c2a_indexed_session_and_exact_evidence(mode,monkeypatch):
    r,identity,snap=_h2c_snapshot(_indexed_doc(mode),monkeypatch)
    assert not snap['analysis_restricted'], snap
    assert snap['hcl_resolution']['mode']=='ROOT_INDEXED_DIRECT_H2C2A'
    app=web.AnalysisApp(r,identity,snap)
    o=app.analyze(payload(app))
    assert o['predicted_connectivity']=='REACHABLE',o
    req=o['session_trace']['request'];ret=o['session_trace']['response']
    assert req['status']==ret['status']=='PASS'
    a,b=('[0]','[1]') if mode=='count' else ('["a"]','["b"]')
    assert o['forwarding']['route_lookups'][0]['route_table']=='aws_route_table.x'+a
    assert ret['forwarding']['route_lookups'][0]['route_table']=='aws_route_table.x'+b
    assert app.endpoints[0]['subnet']=='aws_subnet.x'+a and app.endpoints[1]['subnet']=='aws_subnet.x'+b
    evidence=json.dumps(o['findings'])
    for typ in ('aws_security_group','aws_network_acl'):
        for suffix in (a,b): assert typ+'.x'+suffix in evidence.replace('\\"','"')

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('stage,side,direction,expected',[
    ('SG_EGRESS',0,'egress','REQ'),('SG_INGRESS',1,'ingress','REQ'),
    ('NACL_EGRESS',0,'egress','REQ'),('NACL_INGRESS',1,'ingress','REQ'),
    ('NACL_EGRESS',1,'egress','RET'),('NACL_INGRESS',0,'ingress','RET')])
def test_h2c2a_indexed_policy_isolation(mode,stage,side,direction,expected,monkeypatch):
    r,identity,snap=_h2c_snapshot(_indexed_doc(mode),monkeypatch)
    suffix=(f'[{side}]' if mode=='count' else ('["a"]','["b"]')[side])
    typ='aws_security_group' if stage.startswith('SG') else 'aws_network_acl'
    target=next(x for x in r if x.id==typ+'.x'+suffix)
    # Restrict to the opposite request/return port for NACL, so only the selected leg is denied.
    if stage.startswith('NACL'):
        port=443 if expected=='RET' else 49152
        target.attributes[direction]=[dict(rule_no=100,action='allow',protocol='tcp',cidr_block='10.0.0.0/16',from_port=port,to_port=port)]
    else: target.attributes[direction]=[]
    app=web.AnalysisApp(r,identity,snap);o=app.analyze(payload(app))
    assert o['predicted_connectivity']=='BLOCKED',o
    step=next(s for leg in ('request','response') for s in o['session_trace'][leg]['steps'] if s['id']==o['first_blocker_step'])
    assert step['stage']==stage and step['id'].startswith(expected)
    if stage.startswith('SG'): assert step['resource']=='aws_instance.x'+suffix
    else: assert step['resource']=='aws_subnet.x'+suffix

@pytest.mark.parametrize('mode',['count','map'])
def test_h2c2a_indexed_sg_reference(mode,monkeypatch):
    r,identity,snap=_h2c_snapshot(_indexed_doc(mode),monkeypatch)
    a,b=('[0]','[1]') if mode=='count' else ('["a"]','["b"]')
    dst=next(x for x in r if x.id=='aws_security_group.x'+b)
    dst.attributes['ingress']=[dict(protocol='tcp',from_port=443,to_port=443,security_groups=['${aws_security_group.x'+a+'.id}'])]
    app=web.AnalysisApp(r,identity,snap); assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'
    dst.attributes['ingress'][0]['security_groups']=['${aws_security_group.x'+b+'.id}']
    app=web.AnalysisApp(r,identity,snap); assert app.analyze(payload(app))['predicted_connectivity']=='BLOCKED'

@pytest.mark.parametrize('case',['missing','zero','unexpanded','wrong_attribute','duplicate_ip','unsupported','unknown_ip','module','dynamic'])
def test_h2c2a_unqualified_repetition_stays_restricted(case,monkeypatch):
    d=_indexed_doc(); blocks=d['resource']; instance=blocks[2]['aws_instance']['x']
    if case=='missing': instance['subnet_id']='${aws_subnet.x[9].id}'
    if case=='zero': blocks[1]['aws_subnet']['x']['count']=0
    if case=='unexpanded': instance['count']='${var.unknown}'
    if case=='wrong_attribute': instance['subnet_id']='${aws_subnet.x[count.index].arn}'
    if case=='duplicate_ip': instance.update(private_ip='10.0.1.10',subnet_id='${aws_subnet.x[0].id}')
    if case=='unsupported': blocks.append({'aws_lb':{'lb':{}}})
    if case=='unknown_ip': del instance['private_ip']
    if case=='module': d['module']=[{'m':{'source':'./modules/m'}}]
    if case=='dynamic': blocks[3]['aws_security_group']['x']['dynamic']=[{'ingress':{}}]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert snap['analysis_restricted']
    app=web.AnalysisApp(r,identity,snap)
    with pytest.raises(ValueError,match='restricted'):app.analyze(payload(app))

@pytest.mark.parametrize('raw,expected',[
    ('${aws_subnet.x[0].id}','aws_subnet.x[0]'),('${aws_subnet.x["dev"].id}','aws_subnet.x["dev"]'),
    ('${aws_subnet.x.id}','aws_subnet.x'),('${aws_subnet.x[01].id}',None),('${aws_subnet.x[*].id}',None),
    ('${aws_subnet.x[count.index].id}',None),('${aws_subnet.x[0].arn}',None),
    ('${module.m.aws_subnet.x.id}','module.m.aws_subnet.x'),('${aws_subnet.x[0].id + 1}',None),('${var.a.id}',None)])
def test_h2c2a_shared_exact_reference(raw,expected):
    from backend.analyzer.security_group_analyzer import ref as sg
    from backend.analyzer.network_acl_analyzer import ref as acl
    from backend.analyzer.routing_analyzer import get_reference
    assert sg(raw)==acl(raw)==get_reference(raw,'id')==expected


def test_h2c2a_real_hcl_indexed_direct():
    raw=b'''resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "x" {
 count = 2
 vpc_id = aws_vpc.a.id
 cidr_block = cidrsubnet("10.0.0.0/16",8,count.index+1)
}
locals { ips = ["10.0.1.10","10.0.2.20"] }
resource "aws_security_group" "x" {
 count = 2
 vpc_id = aws_vpc.a.id
 ingress { protocol = "-1"\n from_port = 0\n to_port = 0\n cidr_blocks = ["10.0.0.0/16"] }
 egress { protocol = "-1"\n from_port = 0\n to_port = 0\n cidr_blocks = ["10.0.0.0/16"] }
}
resource "aws_instance" "x" {
 count = 2
 subnet_id = aws_subnet.x[count.index].id
 private_ip = local.ips[count.index]
 vpc_security_group_ids = [aws_security_group.x[count.index].id]
}
'''
    r,identity,snap=load_snapshot([entry(raw=raw)])
    assert not snap['analysis_restricted'],snap
    app=web.AnalysisApp(r,identity,snap)
    assert app.analyze(payload(app,assume_unmodified_default_nacl=True))['predicted_connectivity']=='REACHABLE'

# H2c.2b: bounded dynamic network policy blocks through the real snapshot gate.
def _dynamic_policy(label, collection, content, iterator=None):
    spec={'for_each':collection,'content':[content]}
    if iterator is not None: spec['iterator']=iterator
    return {label:spec}

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('kind,label,expected',[
    ('sg','ingress','REACHABLE'),('sg','egress','REACHABLE'),
    ('acl','ingress','REACHABLE'),('acl','egress','REACHABLE'),
    ('route','route','UNKNOWN')])
def test_h2c2b_dynamic_network_session(mode,kind,label,expected,monkeypatch):
    d=_indexed_doc(mode); blocks=d['resource']; typ,attrs=({'sg':('aws_security_group',blocks[3]),'acl':('aws_network_acl',blocks[6]),'route':('aws_route_table',blocks[4])}[kind]); a=attrs[typ]['x']
    if kind=='sg':
        a.pop(label); content=dict(protocol='"-1"',from_port=0,to_port=0,cidr_blocks=['${item.value}']); collection={'one':'10.0.0.0/16'}
    elif kind=='acl':
        a.pop(label); content=dict(rule_no='${item.key+100}',action='"allow"',protocol='"-1"',from_port=0,to_port=0,cidr_block='${item.value}'); collection=['10.0.0.0/16']
    else:
        content={'cidr_block':'${item.value}','gateway_id':'"local"'}; collection=['10.0.0.0/16']
    a['dynamic']=[_dynamic_policy(label,collection,content,'${item}')]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    for x in r:
        if x.id.startswith(typ+'.x'):
            assert 'dynamic' not in x.attributes and len(x.attributes[label])==1
    app=web.AnalysisApp(r,identity,snap); o=app.analyze(payload(app)); assert o['predicted_connectivity']==expected,o

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('kind,label,port,stage,leg',[
 ('sg','ingress',49152,'SG_INGRESS','REQ'),('sg','egress',49152,'SG_EGRESS','REQ'),
 ('acl','ingress',443,'NACL_INGRESS','RET'),('acl','egress',443,'NACL_EGRESS','RET')])
def test_h2c2b_dynamic_policy_block(mode,kind,label,port,stage,leg,monkeypatch):
    d=_indexed_doc(mode); typ,idx=('aws_security_group',3) if kind=='sg' else ('aws_network_acl',6)
    a=d['resource'][idx][typ]['x']; a.pop(label)
    c=dict(protocol='tcp',from_port='${'+label+'.value}',to_port='${'+label+'.value}')
    if kind=='sg': c['cidr_blocks']=['10.0.0.0/16']
    else: c.update(rule_no=100,action='allow',cidr_block='10.0.0.0/16')
    a['dynamic']=[_dynamic_policy(label,[port],c)]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    app=web.AnalysisApp(r,identity,snap);o=app.analyze(payload(app));assert o['predicted_connectivity']=='BLOCKED',o
    step=next(s for direction in ('request','response') for s in o['session_trace'][direction]['steps'] if s['id']==o['first_blocker_step'])
    assert step['stage']==stage and step['id'].startswith(leg)

@pytest.mark.parametrize('case',['unknown','nested','empty','invalid_field','missing_field','secret','labels','duplicate','non_collection','bad_iterator','invalid_value','unknown_target','unsupported_resource'])
def test_h2c2b_dynamic_restriction_atomic(case,monkeypatch):
    d=_indexed_doc(); a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress');a.pop('egress')
    good=dict(protocol='tcp',from_port=443,to_port=443,cidr_blocks=['${ingress.value}'])
    a['dynamic']=[_dynamic_policy('ingress',['10.0.0.0/16'],good)]
    spec=a['dynamic'][0]['ingress']
    if case=='unknown':spec['for_each']='${local.missing}'
    if case=='nested':good['dynamic']=[{}]
    if case=='empty':spec['for_each']=[]
    if case=='invalid_field':good['bad_field']='x'
    if case=='missing_field':del good['protocol']
    if case=='secret':
        d['variable']=[{'secret':{'default':['10.0.0.0/16'],'sensitive':True}}];spec['for_each']='${var.secret}'
    if case=='labels':spec['labels']=[]
    if case=='duplicate':a['dynamic']*=2
    if case=='non_collection':spec['for_each']=2
    if case=='bad_iterator':spec['iterator']='${local}'
    if case=='invalid_value':spec['for_each']=['invalid']
    if case=='unknown_target':good.update(security_groups=['${aws_security_group.nope.id}'])
    if case=='unsupported_resource':d['resource'][2]['aws_instance']['x']['dynamic']=a.pop('dynamic')
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert snap['analysis_restricted'],snap
    if case not in ('unknown_target','unsupported_resource'):
        assert all('dynamic' in x.attributes and 'ingress' not in x.attributes for x in r if x.id.startswith('aws_security_group.x'))
    app=web.AnalysisApp(r,identity,snap)
    with pytest.raises(ValueError,match='restricted'):app.analyze(payload(app))


def test_h2c2b_dynamic_outer_scope_and_static_merge(monkeypatch):
    d=_indexed_doc();a=d['resource'][3]['aws_security_group']['x'];a['ingress']=[dict(protocol='tcp',from_port=22,to_port=22,cidr_blocks=['10.0.0.0/16'])]
    a['dynamic']=[_dynamic_policy('ingress',[443],dict(protocol='tcp',from_port='${ingress.value}',to_port='${ingress.value}',cidr_blocks=['10.0.0.0/16'],security_groups=['${aws_security_group.x[count.index].id}']))]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    for i in range(2):
        x=next(x for x in r if x.id==f'aws_security_group.x[{i}]')
        assert [v['from_port'] for v in x.attributes['ingress']]==[22,443]
        assert x.attributes['ingress'][1]['security_groups']==['${aws_security_group.x['+str(i)+'].id}']


def test_h2c2b_dynamic_local_isolation(monkeypatch):
    d=_indexed_doc();d['locals'].append({'bad':'${ingress.value}'})
    a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress');a['dynamic']=[_dynamic_policy('ingress',[443],dict(protocol='tcp',from_port='${local.bad}',to_port=443,cidr_blocks=['10.0.0.0/16']))]
    r,_,snap=_h2c_snapshot(d,monkeypatch);assert snap['analysis_restricted'] and all('dynamic' in x.attributes for x in r if x.id.startswith('aws_security_group.x'))


def test_h2c2b_real_hcl_dynamic():
    raw=b'''resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "x" {
 count = 2
 vpc_id = aws_vpc.a.id
 cidr_block = cidrsubnet("10.0.0.0/16",8,count.index+1)
}
locals { ips = ["10.0.1.10","10.0.2.20"] }
resource "aws_security_group" "x" {
 count = 2
 vpc_id = aws_vpc.a.id
 dynamic "ingress" {
  for_each = [443]
  content {
   protocol = "tcp"
   from_port = ingress.value
   to_port = ingress.value
   cidr_blocks = ["10.0.0.0/16"]
  }
 }
 dynamic "egress" {
  for_each = { all = "10.0.0.0/16" }
  iterator = rule
  content {
   protocol = "-1"
   from_port = 0
   to_port = 0
   cidr_blocks = [rule.value]
  }
 }
}
resource "aws_instance" "x" {
 count = 2
 subnet_id = aws_subnet.x[count.index].id
 private_ip = local.ips[count.index]
 vpc_security_group_ids = [aws_security_group.x[count.index].id]
}
'''
    r,identity,snap=load_snapshot([entry(raw=raw)]);assert not snap['analysis_restricted'],snap
    app=web.AnalysisApp(r,identity,snap);assert app.analyze(payload(app,assume_unmodified_default_nacl=True))['predicted_connectivity']=='REACHABLE'


def test_h2c2b_dynamic_per_instance_ports(monkeypatch):
    d=_indexed_doc(); d['locals'].append({'ports':[[443],[8443]]})
    a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress')
    a['dynamic']=[_dynamic_policy('ingress','${local.ports[count.index]}',dict(protocol='tcp',from_port='${ingress.value}',to_port='${ingress.value}',cidr_blocks=['10.0.0.0/16']))]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    app=web.AnalysisApp(r,identity,snap)
    assert app.analyze(payload(app))['predicted_connectivity']=='BLOCKED'
    assert app.analyze(payload(app,destination_port=8443))['predicted_connectivity']=='REACHABLE'
    assert app.analyze(payload(app,source=1,destination=0))['predicted_connectivity']=='REACHABLE'


def test_h2c2b_dynamic_all_or_nothing(monkeypatch):
    d=_indexed_doc();a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress');a.pop('egress')
    c=lambda label:dict(protocol='tcp',from_port='${'+label+'.value}',to_port='${'+label+'.value}',cidr_blocks=['10.0.0.0/16'])
    a['dynamic']=[_dynamic_policy('ingress',[443],c('ingress')),_dynamic_policy('egress','${var.missing}',c('egress'))]
    r,_,snap=_h2c_snapshot(d,monkeypatch);assert snap['analysis_restricted']
    assert all('dynamic' in x.attributes and 'ingress' not in x.attributes and 'egress' not in x.attributes for x in r if x.id.startswith('aws_security_group.x'))

# H2c.3: bounded string sets and single-level collection comprehensions.
@pytest.mark.parametrize('expr,expected', [
    ('toset(["b", "a", "b"])', frozenset({'a','b'})),
    ('toset([])', frozenset()),
    ('length(toset(["b","a","b"]))', 2),
    ('[for i, x in [2,3]: x+i]', [2,4]),
    ('[for x in toset(["b","a","b"]): x]', ['a','b']),
    ('[for k,v in local.map: k]', ['a','b']),
    ('{for i,v in ["a","b"]: v => i}', {'a':0,'b':1}),
    ('{for k,v in local.map: k => v.n if v.enabled}', {'b':2}),
    ('[for v in local.map: v.n if v.enabled]', [2]),
    ('[for x in [1,2]: cidrsubnet("10.0.0.0/16",8,x)]', ['10.0.1.0/24','10.0.2.0/24']),
    ('[for k,v in toset(["b","a"]): k]', ['a','b']),
])
def test_h2c3_collection_expression(expr,expected):
    from backend.iac.terraform_parser import _Expression, _MISSING
    lookup=lambda scope,name: {'b':{'n':2,'enabled':True},'a':{'n':1,'enabled':False}} if (scope,name)==('local','map') else _MISSING
    value=_Expression(expr,lookup).parse()
    assert type(value) is type(expected) and value==expected

@pytest.mark.parametrize('expr', [
    'toset(["a",1])','toset([1,2])','toset(["a"])[0]',
    '{for v in ["a","a"]: v => v}',
    '[for v in [1]: [for x in [2]: x]]',
    '[for v in [1]: v if 1]', '[for v in []: file("/not-read")]',
    '[for v in [1]: file("/not-read") if false]',
    '[for var in [1]: var]', '[for a,a in [1]: a]',
    '[for v in [1]: local.missing]', '[for v in [1]: v] + 1',
    '[for v in [1]: v][1]',
])
def test_h2c3_collection_unresolved(expr):
    from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved
    if expr == '[for v in [1]: [for x in [2]: x]]':
        # H2g.1k: bounded nesting now supported; preserve the original test ID.
        assert _Expression(expr,lambda *_:_MISSING).parse() == [[2]]
    else:
        with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('mode',['set_function','set_variable','for_map'])
def test_h2c3_collection_network_session(mode,monkeypatch):
    d=_indexed_doc('map')
    d['locals'][0]['offsets']={'a':0,'b':1}
    if mode=='set_function': collection='${toset(["b","a","a"])}'
    elif mode=='set_variable':
        d['variable']=[{'names':{'type':'${set(string)}','default':['"b"','"a"','"a"']}}]
        collection='${var.names}'
    else: collection='${{for k,v in local.offsets: k => v}}'
    for block in d['resource'][1:]:
        for instances in block.values():
            for a in instances.values(): a['for_each']=collection
    if mode.startswith('set'):
        d['resource'][1]['aws_subnet']['x']['cidr_block']='${cidrsubnet("10.0.0.0/16",8,local.offsets[each.value]+1)}'
        d['resource'][2]['aws_instance']['x']['private_ip']='${local.ips[local.offsets[each.key]]}'
    r,identity,snap=_h2c_snapshot(d,monkeypatch)
    assert not snap['analysis_restricted'],snap
    app=web.AnalysisApp(r,identity,snap); o=app.analyze(payload(app))
    assert o['predicted_connectivity']=='REACHABLE',o
    assert o['session_trace']['request']['status']==o['session_trace']['response']['status']=='PASS'
    assert o['forwarding']['route_lookups'][0]['route_table']=='aws_route_table.x["a"]'
    assert o['session_trace']['response']['forwarding']['route_lookups'][0]['route_table']=='aws_route_table.x["b"]'

@pytest.mark.parametrize('port,expected',[(443,'REACHABLE'),(8443,'BLOCKED')])
def test_h2c3_for_dynamic_session(port,expected,monkeypatch):
    d=_indexed_doc();d['locals'][0]['ports']=[port]
    a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress')
    a['dynamic']=[_dynamic_policy('ingress','${[for p in local.ports: p]}',dict(protocol='tcp',from_port='${ingress.value}',to_port='${ingress.value}',cidr_blocks=['10.0.0.0/16']))]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    assert web.AnalysisApp(r,identity,snap).analyze(payload(web.AnalysisApp(r,identity,snap)))['predicted_connectivity']==expected


def test_h2c3_set_dynamic_keys(monkeypatch):
    d=_indexed_doc();a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress')
    a['dynamic']=[_dynamic_policy('ingress','${toset(["10.0.0.0/16","10.0.0.0/16"])}',dict(protocol='tcp',from_port=443,to_port=443,cidr_blocks=['${ingress.key}']))]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    assert all(len(x.attributes['ingress'])==1 for x in r if x.id.startswith('aws_security_group.'))
    app=web.AnalysisApp(r,identity,snap);assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'


def test_h2c3_sensitive_set_and_scope(monkeypatch):
    d={'variable':[{'secret':{'type':'${set(string)}','sensitive':True,'default':['a']}}],
       'locals':[{'bad':'${v}'}], 'resource':[{'aws_subnet':{'x':{'for_each':'${var.secret}'}}},
       {'aws_vpc':{'a':{'cidr_block':'${[for v in ["10.0.0.0/16"]: local.bad][0]}'}}}]}
    r,_,snap=_h2c_snapshot(d,monkeypatch);assert snap['analysis_restricted']
    assert r[0].id=='aws_subnet.x' and r[1].attributes['cidr_block'].startswith('${')


def test_h2c3_work_budget():
    from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved
    with pytest.raises(_Unresolved): _Expression('[for v in [1,2,3]: v]',lambda *_:_MISSING,[2]).parse()


def test_h2c3_real_hcl_set_and_for_zip():
    raw=b'''locals {
 names = toset(["b", "a", "a"])
 offsets = {for i, name in ["a", "b"] : name => i}
}
resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "x" {
 for_each = local.names
 vpc_id = aws_vpc.a.id
 cidr_block = cidrsubnet("10.0.0.0/16", 8, local.offsets[each.value] + 1)
}
'''
    r,_,snap=load_snapshot([_zip_entry([('main.tf',raw)])]);by={x.id:x for x in r}
    assert len(by)==3 and by['aws_subnet.x["a"]'].attributes['cidr_block']=='10.0.1.0/24'
    assert by['aws_subnet.x["b"]'].attributes['cidr_block']=='10.0.2.0/24'
