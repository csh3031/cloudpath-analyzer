"""Opt-in exact Root attachment -> fixed local child policy output candidate.

Only explicit in-memory ZIP sources. No provider execution, account inference,
remote fetch, output value materialization, or effective authorization.
"""
import hashlib
import json
import re
from pathlib import PurePosixPath

from backend.iac.iam_hcl_policy import (_root_policy_sources, _normalize_hcl,
    _RESTRICTED, compose_hcl_iam_policies)
from backend.iac.iam_module_policy import _default_provider_scope
from backend.iac.local_modules import _blocks, local_directory
from backend.iac.terraform_parser import clean_value, resolve_root_documents
from backend.iac.upload_snapshot import read_project_zip, select_project_root
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST

_NAME = r'[A-Za-z_][A-Za-z0-9_-]*'
_POLICY = r'aws_iam_policy\.' + _NAME


def _match(pattern, raw):
    return re.fullmatch(pattern, raw, re.ASCII) if isinstance(raw, str) and len(raw) <= 1000 else None


def _declarations(docs):
    result = {}
    for doc in docs:
        for block in doc.get('resource', []):
            for kind, instances in block.items():
                for name, attrs in instances.items():
                    address = str(clean_value(kind)) + '.' + str(clean_value(name))
                    if not _match(r'[A-Za-z_][A-Za-z0-9_]*\.' + _NAME, address) or address in result or type(attrs) is not dict:
                        raise ValueError('Invalid or duplicate resource declaration')
                    result[address] = attrs
                    if len(result) > 300:
                        raise ValueError('Resource limit')
    return result


def _document(raw, docs):
    normalized = _normalize_hcl(raw)
    if normalized is None:
        scope = []
        try:
            resolve_root_documents([{k:d[k] for k in ('variable','locals') if k in d} for d in docs], _scope_export=scope)
            normalized = _normalize_hcl(raw, scope[0])
        except (ValueError, TypeError, AttributeError, RecursionError, OverflowError, KeyError):
            return None
    return json.dumps(normalized, ensure_ascii=True, allow_nan=False) if normalized is not None else None


def compose_root_child_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root):
    """Explicitly selected fixed root principal, attachment and one child policy.

    Only exact direct child output of policy.arn, no indirect symbolic paths.
    Root boundary, if present, must be an exact local managed policy reference.
    Projection uses synthetic labels only after source relationship validation.
    """
    principal = _match(r'aws_iam_(role|user)\.'+_NAME, principal_address)
    policy = _match(r'module\.('+_NAME+r')\.('+_POLICY+r')', policy_address)
    if not principal or not policy or not _match(r'aws_iam_'+principal[1]+r'_policy_attachment\.'+_NAME, attachment_address):
        raise ValueError('Invalid fixed root-child IAM selection')
    _bounded_json(request_raw, MAX_REQUEST)
    sources,_ = read_project_zip(entry)
    root,_,_ = select_project_root(sources,root)
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result = {'schema':'cloudpath-iac-hcl-root-child-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_ROOT_CHILD_ATTACHMENT_ONLY','input_identity':'sha256-hcl-root-child-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-root-child-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def stop(status):
        result['module_status']=status
        return result
    def load(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name=='terraform.tfvars' or k.endswith('.auto.tfvars') for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        if not files or len(files)>50:return None
        return _root_policy_sources(files)[0]
    parent=load(root)
    if parent is None:return stop('ROOT_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(parent,root=True):return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    call=_blocks(parent,'module').get(policy[1])
    if call is None or set(call)-{'source','__is_block__'}:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    child_dir=local_directory(root,clean_value(call.get('source')))
    if child_dir is None or child_dir==root:return stop('NONLOCAL_OR_INVALID_SOURCE')
    child=load(child_dir)
    if child is None:return stop('CHILD_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(child,root=False):return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    roots, children = _declarations(parent), _declarations(child)
    p,a,c = roots.get(principal_address),roots.get(attachment_address),children.get(policy[2])
    if any(v is None or set(v)&_RESTRICTED for v in (p,a,c)):
        return stop('SELECTED_DECLARATION_UNRESOLVED')
    field=principal[1]
    if a.get(field) not in ('${'+principal_address+'.name}','${'+principal_address+'.id}'):
        return stop('PRINCIPAL_LINK_UNRESOLVED')
    out=_match(r'\$\{module\.'+re.escape(policy[1])+r'\.('+_NAME+r')\}',a.get('policy_arn'))
    if out is None:return stop('OUTPUT_LINK_UNRESOLVED')
    spec=_blocks(child,'output').get(out[1])
    if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or spec.get('value')!='${'+policy[2]+'.arn}':
        return stop('OUTPUT_LINK_UNRESOLVED')
    pk='aws_iam_'+field; ak=pk+'_policy_attachment'
    principal_attrs={}; blocks=[]
    if 'permissions_boundary' in p:
        # Never drop a declared but unresolved boundary, and never map it by name.
        principal_attrs['permissions_boundary']=None
        boundary=_match(r'\$\{('+_POLICY+r')\.arn\}',p['permissions_boundary'])
        b=roots.get(boundary[1]) if boundary else None
        if b is not None and not set(b)&_RESTRICTED:
            principal_attrs['permissions_boundary']='${aws_iam_policy.cp_boundary.arn}'
            blocks.append({'aws_iam_policy':{'cp_boundary':{'policy':_document(b.get('policy'),parent)}}})
    blocks.extend([{pk:{'cp_principal':principal_attrs}},
        {ak:{'cp_attachment':{field:'${'+pk+'.cp_principal.name}','policy_arn':'${aws_iam_policy.cp_child.arn}'}}},
        {'aws_iam_policy':{'cp_child':{'policy':_document(c.get('policy'),child)}}}])
    ev=compose_hcl_iam_policies([{'resource':blocks}],pk+'.cp_principal',
        [{'policy':'aws_iam_policy.cp_child','attachment':ak+'.cp_attachment'}],request_raw)
    for k in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):
        result[k]=ev[k]
    result['module_status']='FIXED_ROOT_CHILD_OUTPUT_CANDIDATE'
    result['provider_scope']='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    return result


def compose_child_input_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root):
    """Selected fixed child role/user attachment to one root managed policy.

    Only one explicit, direct policy ARN argument with a declared non-sensitive
    child variable. No evaluation of symbolic ARN or child input default.
    Child boundary, if present, must be an exact local policy link with a
    static document. Other call arguments and provider configurations are
    deliberately outside this mode. Never effective authorization.
    """
    principal = _match(r'module\.('+_NAME+r')\.(aws_iam_(role|user)\.'+_NAME+r')', principal_address)
    attachment = _match(r'module\.('+_NAME+r')\.(aws_iam_(role|user)_policy_attachment\.'+_NAME+r')', attachment_address)
    if not principal or not attachment or principal[1]!=attachment[1] or principal[3]!=attachment[3] or not _match(_POLICY,policy_address):
        raise ValueError('Invalid fixed child-input IAM selection')
    _bounded_json(request_raw, MAX_REQUEST)
    sources,_ = read_project_zip(entry)
    root,_,_ = select_project_root(sources,root)
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result = {'schema':'cloudpath-iac-hcl-child-input-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_CHILD_INPUT_ATTACHMENT_ONLY','input_identity':'sha256-hcl-child-input-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-child-input-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def stop(status):
        result['module_status']=status
        return result
    def load(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name=='terraform.tfvars' or k.endswith('.auto.tfvars') for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        if not files or len(files)>50:return None
        return _root_policy_sources(files)[0]
    parent=load(root)
    if parent is None:return stop('ROOT_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(parent,root=True):return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    call=_blocks(parent,'module').get(principal[1])
    if call is None:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    child_dir=local_directory(root,clean_value(call.get('source')))
    if child_dir is None or child_dir==root:return stop('NONLOCAL_OR_INVALID_SOURCE')
    child=load(child_dir)
    if child is None:return stop('CHILD_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(child,root=False):return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    roots, children = _declarations(parent), _declarations(child)
    p,a,c = children.get(principal[2]),children.get(attachment[2]),roots.get(policy_address)
    if any(v is None or set(v)&_RESTRICTED for v in (p,a,c)):
        return stop('SELECTED_DECLARATION_UNRESOLVED')
    field=principal[3]
    if a.get(field) not in ('${'+principal[2]+'.name}','${'+principal[2]+'.id}'):
        return stop('PRINCIPAL_LINK_UNRESOLVED')
    arg=_match(r'\$\{var\.('+_NAME+r')\}',a.get('policy_arn'))
    if arg is None or arg[1] in {'source','version','providers','count','for_each','depends_on','__is_block__'}:
        return stop('INPUT_LINK_UNRESOLVED')
    if set(call)-{'source','__is_block__',arg[1]} or call.get(arg[1])!='${'+policy_address+'.arn}':
        return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    spec=_blocks(child,'variable').get(arg[1])
    if spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False:
        return stop('INPUT_VARIABLE_UNSUPPORTED')
    if 'type' in spec and spec['type'] not in ('string','${string}'):
        return stop('INPUT_VARIABLE_UNSUPPORTED')
    pk='aws_iam_'+field; ak=pk+'_policy_attachment'
    principal_attrs={}; blocks=[]
    if 'permissions_boundary' in p:
        principal_attrs['permissions_boundary']=None
        boundary=_match(r'\$\{('+_POLICY+r')\.arn\}',p['permissions_boundary'])
        b=children.get(boundary[1]) if boundary else None
        if b is not None and not set(b)&_RESTRICTED:
            principal_attrs['permissions_boundary']='${aws_iam_policy.cp_boundary.arn}'
            # Do not resolve child defaults/locals against symbolic inputs.
            normalized=_normalize_hcl(b.get('policy'))
            blocks.append({'aws_iam_policy':{'cp_boundary':{'policy':json.dumps(normalized,ensure_ascii=True,allow_nan=False) if normalized is not None else None}}})
    blocks.extend([{pk:{'cp_principal':principal_attrs}},
        {ak:{'cp_attachment':{field:'${'+pk+'.cp_principal.name}','policy_arn':'${aws_iam_policy.cp_parent.arn}'}}},
        {'aws_iam_policy':{'cp_parent':{'policy':_document(c.get('policy'),parent)}}}])
    ev=compose_hcl_iam_policies([{'resource':blocks}],pk+'.cp_principal',
        [{'policy':'aws_iam_policy.cp_parent','attachment':ak+'.cp_attachment'}],request_raw)
    for k in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):
        result[k]=ev[k]
    result['module_status']='FIXED_CHILD_INPUT_CANDIDATE'
    result['provider_scope']='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    return result


def compose_sibling_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root):
    """Selected fixed sibling link via exact output and non-sensitive input.

    No ARN materialization, provider/account inference, or completeness claim.
    Only a producer call without arguments and a consumer with one symbolic
    argument are modeled; other scopes remain unsupported.
    """
    principal = _match(r'module\.('+_NAME+r')\.(aws_iam_(role|user)\.'+_NAME+r')', principal_address)
    attachment = _match(r'module\.('+_NAME+r')\.(aws_iam_(role|user)_policy_attachment\.'+_NAME+r')', attachment_address)
    policy = _match(r'module\.('+_NAME+r')\.('+_POLICY+r')', policy_address)
    if not principal or not attachment or not policy or principal[1]!=attachment[1] or principal[3]!=attachment[3] or principal[1]==policy[1]:
        raise ValueError('Invalid fixed sibling IAM selection')
    _bounded_json(request_raw, MAX_REQUEST)
    sources,_ = read_project_zip(entry)
    root,_,_ = select_project_root(sources,root)
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result = {'schema':'cloudpath-iac-hcl-sibling-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_SIBLING_ATTACHMENT_ONLY','input_identity':'sha256-hcl-sibling-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-sibling-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def stop(status):
        result['module_status']=status
        return result
    def load(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or k.endswith(('.auto.tfvars','.auto.tfvars.json','.tf.json')) for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        if not files or len(files)>50:return None
        return _root_policy_sources(files)[0]
    parent=load(root)
    if parent is None:return stop('ROOT_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(parent,root=True):return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    calls=_blocks(parent,'module')
    consumer,producer=calls.get(principal[1]),calls.get(policy[1])
    if consumer is None or producer is None or set(producer)-{'source','__is_block__'}:
        return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    cdir=local_directory(root,clean_value(consumer.get('source')))
    pdir=local_directory(root,clean_value(producer.get('source')))
    if cdir is None or pdir is None or root in (cdir,pdir):return stop('NONLOCAL_OR_INVALID_SOURCE')
    cd,pd=load(cdir),load(pdir)
    if cd is None or pd is None:return stop('CHILD_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(cd,root=False) or not _default_provider_scope(pd,root=False):
        return stop('PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED')
    cr,pr=_declarations(cd),_declarations(pd)
    p,a,c=cr.get(principal[2]),cr.get(attachment[2]),pr.get(policy[2])
    if any(v is None or set(v)&_RESTRICTED for v in (p,a,c)):return stop('SELECTED_DECLARATION_UNRESOLVED')
    field=principal[3]
    if a.get(field) not in ('${'+principal[2]+'.name}','${'+principal[2]+'.id}'):
        return stop('PRINCIPAL_LINK_UNRESOLVED')
    arg=_match(r'\$\{var\.('+_NAME+r')\}',a.get('policy_arn'))
    if arg is None or arg[1] in {'source','version','providers','count','for_each','depends_on','__is_block__'}:
        return stop('INPUT_LINK_UNRESOLVED')
    if set(consumer)-{'source','__is_block__',arg[1]}:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    out=_match(r'\$\{module\.'+re.escape(policy[1])+r'\.('+_NAME+r')\}',consumer.get(arg[1]))
    if out is None:return stop('OUTPUT_LINK_UNRESOLVED')
    spec=_blocks(pd,'output').get(out[1])
    if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or spec.get('value')!='${'+policy[2]+'.arn}':
        return stop('OUTPUT_LINK_UNRESOLVED')
    spec=_blocks(cd,'variable').get(arg[1])
    if spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or ('type' in spec and spec['type'] not in ('string','${string}')):
        return stop('INPUT_VARIABLE_UNSUPPORTED')
    pk='aws_iam_'+field; ak=pk+'_policy_attachment'
    principal_attrs={}; blocks=[]
    if 'permissions_boundary' in p:
        principal_attrs['permissions_boundary']=None
        boundary=_match(r'\$\{('+_POLICY+r')\.arn\}',p['permissions_boundary'])
        b=cr.get(boundary[1]) if boundary else None
        if b is not None and not set(b)&_RESTRICTED:
            principal_attrs['permissions_boundary']='${aws_iam_policy.cp_boundary.arn}'
            normalized=_normalize_hcl(b.get('policy'))
            blocks.append({'aws_iam_policy':{'cp_boundary':{'policy':json.dumps(normalized,ensure_ascii=True,allow_nan=False) if normalized is not None else None}}})
    blocks.extend([{pk:{'cp_principal':principal_attrs}},
        {ak:{'cp_attachment':{field:'${'+pk+'.cp_principal.name}','policy_arn':'${aws_iam_policy.cp_sibling.arn}'}}},
        {'aws_iam_policy':{'cp_sibling':{'policy':_document(c.get('policy'),pd)}}}])
    ev=compose_hcl_iam_policies([{'resource':blocks}],pk+'.cp_principal',
        [{'policy':'aws_iam_policy.cp_sibling','attachment':ak+'.cp_attachment'}],request_raw)
    for k in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):
        result[k]=ev[k]
    result['module_status']='FIXED_SIBLING_OUTPUT_INPUT_CANDIDATE'
    result['provider_scope']='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    return result


def compose_nested_sibling_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root):
    """Opt-in sibling link under a fixed, source-only nested common ancestor.

    Validate every ancestor before delegating to the existing sibling evaluator.
    No repeated calls, ancestor inputs, explicit providers or symbolic ARN values.
    """
    pattern = r'((?:module\.'+_NAME+r'\.)+)(module\.'+_NAME+r'\.)'
    principal = _match(pattern+r'(aws_iam_(role|user)\.'+_NAME+r')', principal_address)
    attachment = _match(pattern+r'(aws_iam_(role|user)_policy_attachment\.'+_NAME+r')', attachment_address)
    policy = _match(pattern+r'('+_POLICY+r')', policy_address)
    if (not principal or not attachment or not policy or
            principal[1]!=attachment[1] or principal[1]!=policy[1] or
            principal[2]!=attachment[2] or principal[4]!=attachment[4] or
            principal[2]==policy[2]):
        raise ValueError('Invalid nested sibling IAM selection')
    chain=principal[1].rstrip('.').split('.')[1::2]
    if len(chain)>8:
        raise ValueError('Nested ancestor depth limit')
    _bounded_json(request_raw, MAX_REQUEST)
    sources,_=read_project_zip(entry)
    root,_,_=select_project_root(sources,root)
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result={'schema':'cloudpath-iac-hcl-nested-sibling-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_NESTED_SIBLING_ATTACHMENT_ONLY',
        'input_identity':'sha256-hcl-nested-sibling-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-nested-sibling-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN',
        'complete':False,'live_observation':False,'inventory_registration':'NOT_PERFORMED',
        'selected_grant_status':'UNKNOWN','selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def stop(status):
        result['module_status']=status
        return result
    def load(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or k.endswith(('.auto.tfvars','.auto.tfvars.json','.tf.json')) for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        return _root_policy_sources(files)[0] if 0<len(files)<=50 else None
    directory=root
    seen={root}
    for name in chain:
        docs=load(directory)
        if docs is None:return stop('ANCESTOR_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
        if not _default_provider_scope(docs,root=directory==root):
            return stop('ANCESTOR_PROVIDER_OR_DECLARATION_UNSUPPORTED')
        call=_blocks(docs,'module').get(name)
        if call is None or set(call)-{'source','__is_block__'}:
            return stop('ANCESTOR_CALL_OR_ARGUMENT_UNSUPPORTED')
        child=local_directory(directory,clean_value(call.get('source')))
        if child is None or child in seen:
            return stop('ANCESTOR_NONLOCAL_OR_CYCLIC_SOURCE')
        seen.add(child)
        directory=child
    docs=load(directory)
    if docs is None:return stop('ANCESTOR_SOURCE_OR_AUTO_TFVARS_UNSUPPORTED')
    if not _default_provider_scope(docs,root=False):
        return stop('ANCESTOR_PROVIDER_OR_DECLARATION_UNSUPPORTED')
    calls=_blocks(docs,'module')
    for part in (principal[2],policy[2]):
        name=part.split('.')[1]
        call=calls.get(name)
        if call is None:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
        child=local_directory(directory,clean_value(call.get('source')))
        if child is None or child in seen:return stop('ANCESTOR_NONLOCAL_OR_CYCLIC_SOURCE')
    prefix=principal[1]
    evidence=compose_sibling_iam_policy_zip(entry,principal_address[len(prefix):],
        attachment_address[len(prefix):],policy_address[len(prefix):],request_raw,root=directory)
    for key in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status',
                'boundary_status','identity_documents','provider_scope','module_status'):
        if key in evidence:result[key]=evidence[key]
    if result['module_status']=='FIXED_SIBLING_OUTPUT_INPUT_CANDIDATE':
        result['module_status']='FIXED_NESTED_SIBLING_OUTPUT_INPUT_CANDIDATE'
    return result


def compose_multilevel_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root):
    """Selected fixed branches with explicit output forwarding and input forwarding.

    No runtime ARN, provider alias, repeated call, or complete authorization.
    Each traversed call must have only the modeled arguments. Each forwarding
    output and variable must be non-sensitive and syntactically supported.
    """
    prefix=r'((?:module\.'+_NAME+r'\.)+)'
    p=_match(prefix+r'(aws_iam_(role|user)\.'+_NAME+r')',principal_address)
    a=_match(prefix+r'(aws_iam_(role|user)_policy_attachment\.'+_NAME+r')',attachment_address)
    c=_match(prefix+r'('+_POLICY+r')',policy_address)
    if not p or not a or not c or p[1]!=a[1] or p[3]!=a[3]:
        raise ValueError('Invalid fixed multilevel IAM selection')
    consumer=tuple(p[1].rstrip('.').split('.')[1::2]); producer=tuple(c[1].rstrip('.').split('.')[1::2])
    common=0
    while common<min(len(consumer),len(producer)) and consumer[common]==producer[common]:common+=1
    if common==min(len(consumer),len(producer)) or max(len(consumer),len(producer))>8:
        raise ValueError('Distinct branches and depth <= 8 required')
    _bounded_json(request_raw,MAX_REQUEST)
    sources,_=read_project_zip(entry);root,_,_=select_project_root(sources,root)
    def digest(v):return hashlib.sha256(json.dumps(v,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result={'schema':'cloudpath-iac-hcl-multilevel-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_MULTILEVEL_ATTACHMENT_ONLY',
        'input_identity':'sha256-hcl-multilevel-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-multilevel-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def stop(status):result['module_status']=status;return result
    def load(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or k.endswith(('.auto.tfvars','.auto.tfvars.json','.tf.json')) for k,v in items):return None
        files=[v for k,v in items if k.endswith('.tf')]
        return _root_policy_sources(files)[0] if 0<len(files)<=50 else None
    def walk(path):
        directory=root;seen={root};docs=load(root)
        if docs is None or not _default_provider_scope(docs,root=True):return None
        nodes=[docs];calls=[]
        for name in path:
            call=_blocks(docs,'module').get(name)
            if call is None:return None
            directory=local_directory(directory,clean_value(call.get('source')))
            if directory is None or directory in seen:return None
            seen.add(directory);docs=load(directory)
            if docs is None or not _default_provider_scope(docs,root=False):return None
            nodes.append(docs);calls.append(call)
        return nodes,calls
    cw,pw=walk(consumer),walk(producer)
    if cw is None or pw is None:return stop('MODULE_SOURCE_OR_PROVIDER_UNRESOLVED')
    cn,cc=cw;pn,pc=pw
    plain={'source','__is_block__'}
    if any(set(call)-plain for call in pc+cc[:common]):return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    cr,pr=_declarations(cn[-1]),_declarations(pn[-1]);principal,attachment,policy=cr.get(p[2]),cr.get(a[2]),pr.get(c[2])
    if any(v is None or set(v)&_RESTRICTED for v in (principal,attachment,policy)):return stop('SELECTED_DECLARATION_UNRESOLVED')
    field=p[3]
    if attachment.get(field) not in ('${'+p[2]+'.name}','${'+p[2]+'.id}'):return stop('PRINCIPAL_LINK_UNRESOLVED')
    ref=attachment.get('policy_arn')
    reserved={'source','version','providers','count','for_each','depends_on','__is_block__','lifecycle'}
    for i in range(len(consumer)-1,common-1,-1):
        arg=_match(r'\$\{var\.('+_NAME+r')\}',ref)
        if arg is None or arg[1] in reserved:return stop('INPUT_LINK_UNRESOLVED')
        name=arg[1];spec=_blocks(cn[i+1],'variable').get(name)
        if spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or ('type' in spec and spec['type'] not in ('string','${string}')):return stop('INPUT_VARIABLE_UNSUPPORTED')
        if set(cc[i])-plain-{name}:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
        ref=cc[i].get(name)
    for i in range(common,len(producer)):
        out=_match(r'\$\{module\.'+re.escape(producer[i])+r'\.('+_NAME+r')\}',ref)
        if out is None:return stop('OUTPUT_LINK_UNRESOLVED')
        spec=_blocks(pn[i+1],'output').get(out[1])
        if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False:return stop('OUTPUT_LINK_UNRESOLVED')
        ref=spec.get('value')
    if ref!='${'+c[2]+'.arn}':return stop('OUTPUT_LINK_UNRESOLVED')
    pk='aws_iam_'+field;ak=pk+'_policy_attachment';attrs={};blocks=[]
    if 'permissions_boundary' in principal:
        attrs['permissions_boundary']=None
        boundary=_match(r'\$\{('+_POLICY+r')\.arn\}',principal['permissions_boundary'])
        b=cr.get(boundary[1]) if boundary else None
        if b is not None and not set(b)&_RESTRICTED:
            attrs['permissions_boundary']='${aws_iam_policy.cp_boundary.arn}'
            normalized=_normalize_hcl(b.get('policy'))
            blocks.append({'aws_iam_policy':{'cp_boundary':{'policy':json.dumps(normalized,ensure_ascii=True,allow_nan=False) if normalized is not None else None}}})
    blocks.extend([{pk:{'cp_principal':attrs}}, {ak:{'cp_attachment':{field:'${'+pk+'.cp_principal.name}','policy_arn':'${aws_iam_policy.cp_forwarded.arn}'}}}, {'aws_iam_policy':{'cp_forwarded':{'policy':_document(policy.get('policy'),pn[-1])}}}])
    ev=compose_hcl_iam_policies([{'resource':blocks}],pk+'.cp_principal',[{'policy':'aws_iam_policy.cp_forwarded','attachment':ak+'.cp_attachment'}],request_raw)
    for key in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):result[key]=ev[key]
    result['module_status']='FIXED_MULTILEVEL_OUTPUT_INPUT_CANDIDATE';result['provider_scope']='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    return result
