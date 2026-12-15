"""H2 exit: typed null and inactive scope checks; no runtime/provider claims."""
import copy
import pytest
from backend.iac.terraform_parser import _var_value, _MISSING, resolve_root_documents
from backend.iac.module_provider_evidence import compare_module_providers
from test_h2g_module_provider_evidence import inputs
from test_local_modules import fixture, expand, var
from test_module_session import v

@pytest.mark.parametrize('constraint',['optional(number)','optional(number,null)'])
@pytest.mark.parametrize('raw,expected',[({},None),({'port':None},None),({'port':443},443),({'port':'443'},443),({'port':False},_MISSING),({'port':'${var.missing}'},_MISSING),({'port':'null'},_MISSING)])
def test_optional_null(constraint,raw,expected):
    before=copy.deepcopy(raw)
    result=_var_value({'type':'object({port='+constraint+'})'},raw)
    assert result is _MISSING if expected is _MISSING else result=={'port':expected}
    assert raw==before

@pytest.mark.parametrize('mode',['root','child_default','child_input'])
@pytest.mark.parametrize('optional',['optional(number)','optional(number,null)'])
def test_known_sibling(mode,optional):
    d=fixture(); root=d['main.tf']; child=d['modules/net/main.tf']
    schema='object({cidr=string, port='+optional+'})'; value={'cidr':'10.0.0.0/16'}
    if mode=='root':
        root['variable']=[var('cfg',type=schema,default=value)]; root['module'][1]['net']['cidr']=v('cfg.cidr')
    else:
        child['variable']=[var('cfg',type=schema,**({'default':value} if mode=='child_default' else {}))]; child['resource'][0]['aws_vpc']['main']['cidr_block']=v('cfg.cidr'); del root['module'][1]['net']['cidr']
        if mode=='child_input':root['module'][1]['net']['cfg']=value
    before=copy.deepcopy(d);r,_,w,_=expand(d)
    assert d==before and not w,w
    assert next(x.attributes['cidr_block'] for x in r if x.id=='module.net.aws_vpc.main')=='10.0.0.0/16'

@pytest.mark.parametrize('repeat',['count','for_each'])
@pytest.mark.parametrize('case',['valid_var','valid_local','missing_var','missing_local','missing_field'])
def test_inactive_scope_schema(repeat,case):
    h,p,s=inputs();child=h['child'][0];call=h['.'][0]['module'][0]['unused'];cfg=p['configuration']['root_module']['module_calls']['unused']
    if repeat=='for_each':call.pop('count');call['for_each']={};cfg.pop('count_expression');cfg['for_each_expression']={'constant_value':{}}
    child['variable']=[{'cidr':{'type':'string','default':'10.0.0.0/16'}}];child['locals']=[{'cidr':'10.0.0.0/16'}]
    attrs=child['resource'][0]['aws_vpc']['v']; expected=None
    if case=='valid_var':attrs['cidr_block']='${var.cidr}'
    if case=='valid_local':attrs['cidr_block']='${local.cidr}'
    if case=='missing_var':attrs['cidr_block']='${var.missing}';expected='UNDECLARED_INACTIVE_VARIABLE'
    if case=='missing_local':attrs['cidr_block']='${local.missing}';expected='UNDECLARED_INACTIVE_LOCAL'
    if case=='missing_field':expected='REQUIRED_ATTRIBUTE_MISSING'
    before=copy.deepcopy((h,p,s));out=compare_module_providers(h,p,s);rows={r['address']:r for r in out['rows']};r=rows['module.unused.aws_vpc.v']
    assert (h,p,s)==before and r['hcl_activity']=='LITERAL_ZERO_DECLARATION' and not out['session_admission_changed']
    assert r['hcl_schema_comparison']==('STATIC_TEMPLATE_FIELD_GAPS' if expected else 'STATIC_TEMPLATE_FIELD_EVIDENCE_ONLY'),r
    assert (expected in r['hcl_template_findings']) if expected else not r['hcl_template_findings']
    assert rows['aws_vpc.v']['hcl_activity']=='NOT_EVALUATED' and out['account_region_identity']=='NOT_VERIFIED'
    assert rows['module.unused.data.aws_vpc.v']['provider_partition']!=r['provider_partition']

@pytest.mark.parametrize('optional',['optional(number)','optional(number,null)'])
def test_actual_hcl_known_sibling(optional):
    import hcl2
    doc=hcl2.loads('''variable "cfg" {
  type = object({ cidr = string, port = '''+optional+''' })
  default = {cidr="10.0.0.0/16"}
}
resource "aws_vpc" "v" { cidr_block = var.cfg.cidr }
''')
    before=copy.deepcopy(doc);out,_=resolve_root_documents([doc]);from backend.iac.terraform_parser import resources_from_document
    assert next(r.attributes['cidr_block'] for r in resources_from_document(out[0]) if r.id=='aws_vpc.v')=='10.0.0.0/16' and doc==before
