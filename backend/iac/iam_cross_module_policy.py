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


def compose_root_child_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root, _link_project=None):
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
    if _link_project is None:
        sources,_ = read_project_zip(entry)
        root,_,_ = select_project_root(sources,root)
    else:
        sources, root, parsed = _link_project
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result = ({'module_status':'UNRESOLVED'} if _link_project is not None else {'schema':'cloudpath-iac-hcl-root-child-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_ROOT_CHILD_ATTACHMENT_ONLY','input_identity':'sha256-hcl-root-child-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-root-child-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]})
    def stop(status):
        result['module_status']=status
        return result
    def load_uncached(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name=='terraform.tfvars' or k.endswith('.auto.tfvars') for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        if not files or len(files)>50:return None
        return _root_policy_sources(files)[0]
    def load(directory):
        if _link_project is None:
            return load_uncached(directory)
        if directory not in parsed:
            parsed[directory] = load_uncached(directory)
        return parsed[directory]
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
    if _link_project is not None:
        return {'module_status': 'LINK_VERIFIED_CANDIDATE'}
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


def compose_child_input_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root, _link_project=None):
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
    if _link_project is None:
        sources,_ = read_project_zip(entry)
        root,_,_ = select_project_root(sources,root)
    else:
        sources, root, parsed = _link_project
    def digest(value):
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result = ({'module_status':'UNRESOLVED'} if _link_project is not None else {'schema':'cloudpath-iac-hcl-child-input-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_CHILD_INPUT_ATTACHMENT_ONLY','input_identity':'sha256-hcl-child-input-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-child-input-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]})
    def stop(status):
        result['module_status']=status
        return result
    def load_uncached(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name=='terraform.tfvars' or k.endswith('.auto.tfvars') for k,v in items):
            return None
        files=[v for k,v in items if k.endswith('.tf')]
        if not files or len(files)>50:return None
        return _root_policy_sources(files)[0]
    def load(directory):
        if _link_project is None:
            return load_uncached(directory)
        if directory not in parsed:
            parsed[directory] = load_uncached(directory)
        return parsed[directory]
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
    if _link_project is not None:
        return {'module_status': 'LINK_VERIFIED_CANDIDATE'}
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


def _literal_iteration(raw, *, clean_iteration=False):
    # No expression evaluation here: repetition membership must be a bounded literal.
    if type(raw) is int:return raw
    if type(raw) is not dict or len(raw)>128:return None
    values={}
    for key,value in raw.items():
        key=clean_value(key)
        if not isinstance(key,str) or key in values or not _match(r'[A-Za-z0-9_-]{1,64}',key):return None
        if type(value) not in (str,int,bool):return None
        if isinstance(value,str) and any(t in value for t in ('${','%{')):return None
        values[key]=clean_value(value) if clean_iteration else value
    return values

def compose_multilevel_iam_policy_zip(entry, principal_address, attachment_address, policy_address, request_raw, *, root, explicit_repeated_modules=False, explicit_provider_aliases=False, explicit_repeated_iam=False, explicit_iteration_forwarding=False, check_selection_coverage=False, check_project_selection_coverage=False, check_project_grant_links=False, check_project_grant_scope=False, check_project_grant_instances=False, _link_project=None):
    """Selected fixed branches with explicit output forwarding and input forwarding.

    No runtime ARN or complete authorization. Optional explicit provider mappings
    require the same root configuration for all selected IAM declarations. Optional literal
    repeated calls require explicit instance addresses and exact indexed outputs.
    Optional repeated IAM declarations require bounded literal membership and exact
    indexed links. Opt-in iteration forwarding resolves exact count.index/each.key
    links and literal selected-instance policy expressions; no general expressions.
    Each traversed call must have only the modeled arguments. Each forwarding
    output and variable must be non-sensitive and syntactically supported.
    """
    from backend.iac.resource_address import INDEX
    from backend.iac.iam_module_policy import (_selected_iteration, _root_provider_candidates,
        _child_provider_names, _child_provider_bindings, _provider_ref)
    if type(check_project_grant_instances) is not bool or (check_project_grant_instances and not check_project_grant_scope):
        raise ValueError('Invalid project grant instance mode')
    if type(check_project_grant_scope) is not bool or (check_project_grant_scope and not check_project_grant_links):
        raise ValueError('Invalid project grant scope mode')
    if type(check_project_grant_links) is not bool or (check_project_grant_links and not check_project_selection_coverage):
        raise ValueError('Invalid project grant link mode')
    if type(check_project_selection_coverage) is not bool or (check_project_selection_coverage and not check_selection_coverage):
        raise ValueError('Invalid project selection coverage mode')
    if type(check_selection_coverage) is not bool: raise ValueError('Invalid selection coverage mode')
    if type(explicit_repeated_modules) is not bool: raise ValueError('Invalid repeated Module mode')
    if type(explicit_provider_aliases) is not bool: raise ValueError('Invalid provider alias mode')
    if type(explicit_repeated_iam) is not bool: raise ValueError('Invalid repeated IAM mode')
    if type(explicit_iteration_forwarding) is not bool or (explicit_iteration_forwarding and not (explicit_repeated_iam or explicit_repeated_modules)):
        raise ValueError('Invalid iteration forwarding mode')
    leaf_index=INDEX if explicit_repeated_iam else ''
    index=INDEX if explicit_repeated_modules else ''
    prefix=r'((?:module\.'+_NAME+index+r'\.)+)'
    p=_match(prefix+r'(aws_iam_(role|user)\.'+_NAME+leaf_index+r')',principal_address)
    a=_match(prefix+r'(aws_iam_(role|user)_policy_attachment\.'+_NAME+leaf_index+r')',attachment_address)
    c=_match(prefix+r'('+_POLICY+leaf_index+r')',policy_address)
    if not p or not a or not c or p[1]!=a[1] or p[3]!=a[3]:
        raise ValueError('Invalid fixed multilevel IAM selection')
    consumer=tuple(p[1].rstrip('.').split('.')[1::2]); producer=tuple(c[1].rstrip('.').split('.')[1::2])
    def segment(value):
        m=_match('('+_NAME+')('+INDEX+')',value)
        return m[1],m[2]
    repeated=any(segment(v)[1] for v in consumer+producer)
    common=0
    while common<min(len(consumer),len(producer)) and consumer[common]==producer[common]:common+=1
    if common==min(len(consumer),len(producer)) or max(len(consumer),len(producer))>8:
        raise ValueError('Distinct branches and depth <= 8 required')
    if segment(consumer[common])[0]==segment(producer[common])[0]:
        raise ValueError('Self-referential Module call unsupported')
    _bounded_json(request_raw,MAX_REQUEST)
    if _link_project is None:
        sources,_ = read_project_zip(entry)
        root,_,_ = select_project_root(sources,root)
    else:
        sources, root, parsed = _link_project
    def digest(v):return hashlib.sha256(json.dumps(v,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result= ({'module_status':'UNRESOLVED'} if _link_project is not None else {'schema':'cloudpath-iac-hcl-multilevel-iam-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_MULTILEVEL_ATTACHMENT_ONLY',
        'input_identity':'sha256-hcl-multilevel-v1:'+digest([root,[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]]),
        'selection_identity':'sha256-iam-multilevel-selection-v1:'+digest([principal_address,attachment_address,policy_address]),
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]})
    if explicit_repeated_modules:
        result['scope']='SELECTED_INDEXED_MULTILEVEL_ATTACHMENT_ONLY'
        result['selection_identity']='sha256-iam-multilevel-selection-v1:'+digest([principal_address,attachment_address,policy_address,True])
    if explicit_provider_aliases:
        result['scope']='SELECTED_ALIAS_MULTILEVEL_ATTACHMENT_ONLY'
        result['selection_identity']='sha256-iam-multilevel-selection-v1:'+digest([principal_address,attachment_address,policy_address,explicit_repeated_modules,True])
    if explicit_repeated_iam:
        result['scope']='SELECTED_INDEXED_IAM_MULTILEVEL_ATTACHMENT_ONLY'
        result['selection_identity']='sha256-iam-multilevel-selection-v1:'+digest([principal_address,attachment_address,policy_address,explicit_repeated_modules,explicit_provider_aliases,True])
    if explicit_iteration_forwarding:
        result['scope']='SELECTED_ITERATION_MULTILEVEL_ATTACHMENT_ONLY'
        result['selection_identity']='sha256-iam-multilevel-iteration-selection-v1:'+digest([principal_address,attachment_address,policy_address,explicit_repeated_modules,explicit_provider_aliases,explicit_repeated_iam])
    if check_selection_coverage:
        result['selection_coverage'] = _cross_module_coverage_result('UNKNOWN', {'SELECTED_LINK_UNRESOLVED'})
    if check_project_selection_coverage:
        result['project_selection_coverage'] = _project_coverage_result({'SELECTED_LINK_UNRESOLVED'})
    if check_project_grant_links:
        result['project_grant_links'] = _project_grant_result({'SELECTED_LINK_UNRESOLVED'})
    def stop(status):result['module_status']=status;return result
    def literal(raw):
        return _literal_iteration(raw, clean_iteration=explicit_iteration_forwarding)
    def load_uncached(directory):
        items=[(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory]
        if any(PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or k.endswith(('.auto.tfvars','.auto.tfvars.json','.tf.json')) for k,v in items):return None
        files=[v for k,v in items if k.endswith('.tf')]
        return _root_policy_sources(files)[0] if 0<len(files)<=50 else None
    def load(directory):
        if _link_project is None:
            return load_uncached(directory)
        if directory not in parsed:
            parsed[directory] = load_uncached(directory)
        return parsed[directory]
    def walk(path):
        directory=root;seen={root};docs=load(root)
        if docs is None:return None
        bindings=None
        if explicit_provider_aliases:
            names=_root_provider_candidates(docs)
            if names is None:return None
            bindings={name:name for name in names}
        elif not _default_provider_scope(docs,root=True):return None
        nodes=[docs];calls=[];contexts=[]
        for item in path:
            name,suffix=segment(item)
            call=_blocks(docs,'module').get(name)
            if call is None:return None
            ctx=_selected_iteration(call,suffix,literal) if explicit_repeated_modules else {}
            if ctx is None:return None
            contexts.append(ctx)
            directory=local_directory(directory,clean_value(call.get('source')))
            if directory is None or directory in seen:return None
            seen.add(directory);docs=load(directory)
            if docs is None:return None
            if explicit_provider_aliases:
                names=_child_provider_names(docs)
                if names is None:return None
                bindings=_child_provider_bindings(call,bindings,names)
                if bindings is None:return None
            elif not _default_provider_scope(docs,root=False):return None
            nodes.append(docs);calls.append(call)
        return nodes,calls,bindings,contexts
    cw,pw=walk(consumer),walk(producer)
    if cw is None or pw is None:return stop('MODULE_SOURCE_OR_PROVIDER_UNRESOLVED')
    cn,cc,cb,cctx=cw;pn,pc,pb,pctx=pw
    plain={'source','__is_block__'}
    if explicit_repeated_modules:plain|={'count','for_each'}
    if explicit_provider_aliases:plain.add('providers')
    if any(set(call)-plain for call in pc+cc[:common]):return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
    cr,pr=_declarations(cn[-1]),_declarations(pn[-1])
    def selected(declarations,address):
        if not explicit_repeated_iam:return declarations.get(address),{}
        leaf=_match(r'(aws_iam_[A-Za-z0-9_]+\.'+_NAME+r')('+INDEX+r')',address)
        if leaf is None:return None,{}
        attrs=declarations.get(leaf[1])
        if attrs is None:return None,{}
        ctx=_selected_iteration(attrs,leaf[2],literal)
        if ctx is None:return None,{}
        return attrs,ctx
    principal,principal_ctx=selected(cr,p[2]);attachment,attachment_ctx=selected(cr,a[2]);policy,policy_ctx=selected(pr,c[2])
    def iteration_reference(raw,ctx):
        # Substitute only the index of a single complete reference, not templates.
        if not explicit_iteration_forwarding:return raw
        m=_match(r'\$\{((?:module|aws_iam_[A-Za-z0-9_]+)\.'+_NAME+r')\[(count\.index|each\.key)\]\.('+_NAME+r')\}',raw)
        if m is None:return raw
        v=ctx.get(tuple(m[2].split('.')))
        if type(v) is int and 0<=v<128:suffix=f'[{v}]'
        elif type(v) is str and _match(r'[A-Za-z0-9_-]{1,64}',v):suffix='["'+v+'"]'
        else:return None
        return '${'+m[1]+suffix+'.'+m[3]+'}'
    def iteration_document(raw,ctx):
        if not explicit_iteration_forwarding or not ctx:return None
        from backend.iac.terraform_parser import _MISSING
        # Only direct iteration fields; no implicit variable/Local/ambient inputs.
        def evaluate(v):
            m=_match(r'\$\{(count\.index|each\.key|each\.value)\}',v)
            return ctx.get(tuple(m[1].split('.')),_MISSING) if m else _MISSING
        normalized=_normalize_hcl(raw,evaluate,iteration=True)
        return json.dumps(normalized,ensure_ascii=True,allow_nan=False) if normalized is not None else None
    restricted=_RESTRICTED-({'provider'} if explicit_provider_aliases else set())-({'count','for_each'} if explicit_repeated_iam else set())
    if any(v is None or set(v)&restricted for v in (principal,attachment,policy)):return stop('SELECTED_DECLARATION_UNRESOLVED')
    def config(attrs,bindings):
        slot=_provider_ref(attrs['provider']) if 'provider' in attrs else 'aws'
        return bindings.get(slot)
    selected_config=None
    if explicit_provider_aliases:
        selected_config=config(principal,cb)
        if selected_config is None or config(attachment,cb)!=selected_config or config(policy,pb)!=selected_config:
            return stop('IAM_RESOURCE_PROVIDER_SCOPE_UNRESOLVED')
    field=p[3]
    if iteration_reference(attachment.get(field),attachment_ctx) not in ('${'+p[2]+'.name}','${'+p[2]+'.id}'):return stop('PRINCIPAL_LINK_UNRESOLVED')
    ref=attachment.get('policy_arn')
    reserved={'source','version','providers','count','for_each','depends_on','__is_block__','lifecycle'}
    for i in range(len(consumer)-1,common-1,-1):
        arg=_match(r'\$\{var\.('+_NAME+r')\}',ref)
        if arg is None or arg[1] in reserved:return stop('INPUT_LINK_UNRESOLVED')
        name=arg[1];spec=_blocks(cn[i+1],'variable').get(name)
        if spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or ('type' in spec and spec['type'] not in ('string','${string}')):return stop('INPUT_VARIABLE_UNSUPPORTED')
        if set(cc[i])-plain-{name}:return stop('MODULE_CALL_OR_ARGUMENT_UNSUPPORTED')
        ref=iteration_reference(cc[i].get(name),cctx[i])
    for i in range(common,len(producer)):
        out=_match(r'\$\{module\.'+re.escape(producer[i])+r'\.('+_NAME+r')\}',ref)
        if out is None:return stop('OUTPUT_LINK_UNRESOLVED')
        spec=_blocks(pn[i+1],'output').get(out[1])
        if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False:return stop('OUTPUT_LINK_UNRESOLVED')
        ref=spec.get('value')
    if ref!='${'+c[2]+'.arn}':return stop('OUTPUT_LINK_UNRESOLVED')
    if _link_project is not None:
        return {'module_status': 'LINK_VERIFIED_CANDIDATE'}
    pk='aws_iam_'+field;ak=pk+'_policy_attachment';attrs={};blocks=[]
    if 'permissions_boundary' in principal:
        attrs['permissions_boundary']=None
        boundary=_match(r'\$\{('+_POLICY+leaf_index+r')\.arn\}',iteration_reference(principal['permissions_boundary'],principal_ctx))
        b,bctx=selected(cr,boundary[1]) if boundary else (None,{})
        if b is not None and not set(b)&restricted and (not explicit_provider_aliases or config(b,cb)==selected_config):
            attrs['permissions_boundary']='${aws_iam_policy.cp_boundary.arn}'
            normalized=_normalize_hcl(b.get('policy'))
            blocks.append({'aws_iam_policy':{'cp_boundary':{'policy':json.dumps(normalized,ensure_ascii=True,allow_nan=False) if normalized is not None else iteration_document(b.get('policy'),bctx)}}})
    blocks.extend([{pk:{'cp_principal':attrs}}, {ak:{'cp_attachment':{field:'${'+pk+'.cp_principal.name}','policy_arn':'${aws_iam_policy.cp_forwarded.arn}'}}}, {'aws_iam_policy':{'cp_forwarded':{'policy':_document(policy.get('policy'),pn[-1]) or iteration_document(policy.get('policy'),policy_ctx)}}}])
    ev=compose_hcl_iam_policies([{'resource':blocks}],pk+'.cp_principal',[{'policy':'aws_iam_policy.cp_forwarded','attachment':ak+'.cp_attachment'}],request_raw)
    for key in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):result[key]=ev[key]
    result['module_status']='INDEXED_MULTILEVEL_OUTPUT_INPUT_CANDIDATE' if repeated else 'FIXED_MULTILEVEL_OUTPUT_INPUT_CANDIDATE';result['provider_scope']='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    if explicit_provider_aliases:result['provider_scope']='SAME_ROOT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'
    if explicit_repeated_iam:result['module_status']='INDEXED_IAM_MULTILEVEL_OUTPUT_INPUT_CANDIDATE'
    if explicit_iteration_forwarding:result['module_status']='ITERATION_MULTILEVEL_OUTPUT_INPUT_CANDIDATE'
    if check_selection_coverage:
        result['selection_coverage'] = _cross_module_direct_coverage(
            cr, p[2], a[2], field, result, literal, iteration_reference,
            restricted, (lambda attrs: config(attrs, cb) == selected_config) if explicit_provider_aliases else (lambda attrs: 'provider' not in attrs))
    if check_project_selection_coverage:
        visited = {} if check_project_grant_links else None
        coverage = _project_declaration_coverage(root, consumer, load, literal, visited=visited)
        result['project_selection_coverage'] = coverage
        if check_project_grant_links:
            if coverage['scanned_module_instance_count'] is None:
                result['project_grant_links'] = _project_grant_result({'PROJECT_SCREENING_LIMIT'})
            elif check_project_grant_instances:
                result['project_grant_links'] = _project_scoped_grant_links(
                    visited, consumer, p[2], field, literal, explicit_repeated_modules,
                    explicit_provider_aliases, selected_config, expand_iam=True,
                    resolve_iteration=iteration_reference)
            elif check_project_grant_scope and not (explicit_repeated_iam or explicit_iteration_forwarding):
                result['project_grant_links'] = _project_scoped_grant_links(
                    visited, consumer, p[2], field, literal, explicit_repeated_modules,
                    explicit_provider_aliases, selected_config)
            elif explicit_repeated_modules or explicit_repeated_iam or explicit_provider_aliases or explicit_iteration_forwarding:
                result['project_grant_links'] = _project_grant_result({'SELECTED_SCOPE_MODE_UNSUPPORTED'})
            else:
                result['project_grant_links'] = _project_grant_links(visited, consumer, p[2], field)
    return result



def _cross_module_coverage_result(status, reasons, candidates=None, omitted=None, unresolved=None):
    # Counts are direct grant declaration instances, not verified policy documents.
    return {'scope': 'SUBMITTED_CROSS_MODULE_SELECTED_CONSUMER_DIRECT_GRANT_DECLARATIONS_ONLY',
            'count_unit': 'DIRECT_GRANT_DECLARATION_INSTANCE', 'status': status,
            'reason_codes': sorted(reasons), 'candidate_count': candidates,
            'omitted_count': omitted, 'unresolved_count': unresolved,
            'selected_count': 1, 'effective_policy_set_complete': False}


def _cross_module_direct_coverage(declarations, principal, attachment, kind, result,
                                  literal, iteration_reference, restricted, same_provider):
    """Inspect original consumer declarations after validating the selected forwarding path.

    An additional direct attachment is a candidate even if its policy ARN is
    unresolved; do not count it as a resolved policy. Other Module scopes,
    alternative grant mechanisms and deployed identity equivalence remain unknown.
    """
    from backend.iac.iam_module_policy import _selected_iteration
    from backend.iac.resource_address import INDEX
    reasons = {'OTHER_MODULE_SCOPES_UNVERIFIED'}
    unresolved, candidates = set(), set()
    def mark(address, reason):
        unresolved.add(address); reasons.add(reason)
    def unknown(reason):
        reasons.add(reason)
        return _cross_module_coverage_result('UNKNOWN', reasons)
    inline = 'aws_iam_'+kind+'_policy'
    attach = inline+'_attachment'
    harmless = {'aws_iam_role','aws_iam_user','aws_iam_policy','aws_iam_instance_profile',
                'aws_iam_openid_connect_provider','aws_iam_saml_provider'}
    total = 0
    for address, attrs in declarations.items():
        k = address.split('.',1)[0]
        if not k.startswith('aws_iam_'): continue
        if k not in (inline, attach) and k not in harmless:
            mark(address,'OTHER_IAM_DECLARATION_UNMODELED'); continue
        if k not in (inline, attach): continue
        if 'count' in attrs and 'for_each' in attrs:
            return unknown('INSTANCE_EXPANSION_UNRESOLVED')
        if 'count' in attrs:
            n = literal(attrs['count'])
            if type(n) is not int or not 0 <= n <= 128:
                return unknown('INSTANCE_EXPANSION_UNRESOLVED')
            suffixes = [f'[{i}]' for i in range(n)]
        elif 'for_each' in attrs:
            values = literal(attrs['for_each'])
            if type(values) is not dict:
                return unknown('INSTANCE_EXPANSION_UNRESOLVED')
            suffixes = ['["'+key+'"]' for key in sorted(values)]
        else:
            suffixes = ['']
        total += len(suffixes)
        if total > 300: return unknown('INSTANCE_COVERAGE_LIMIT')
        for suffix in suffixes:
            instance = address+suffix
            ctx = _selected_iteration(attrs,suffix,literal)
            if ctx is None: return unknown('INSTANCE_EXPANSION_UNRESOLVED')
            if (set(attrs)&(restricted-{'count','for_each'})) or not same_provider(attrs):
                mark(instance,'DIRECT_DECLARATION_SCOPE_UNRESOLVED'); continue
            ref = iteration_reference(attrs.get(kind),ctx)
            if ref not in ('${'+principal+'.name}', '${'+principal+'.id}'):
                mark(instance,'DIRECT_TARGET_UNCORROBORATED'); continue
            candidates.add(instance)
            if instance != attachment and k == attach:
                mark(instance,'ADDITIONAL_ATTACHMENT_POLICY_NOT_VERIFIED')
    leaf = _match(r'(aws_iam_[A-Za-z0-9_]+\.'+_NAME+r')('+INDEX+r')',principal)
    attrs = declarations.get(leaf[1],{}) if leaf else {}
    if any(key in attrs and attrs[key] != [] for key in ('inline_policy','managed_policy_arns')):
        mark(principal,'EMBEDDED_POLICY_UNMODELED')
    if attachment not in candidates: return unknown('SELECTED_LINK_NOT_CORROBORATED')
    if result['boundary_status']=='UNKNOWN': reasons.add('BOUNDARY_UNRESOLVED')
    if any(d['document_match_status']=='UNKNOWN' for d in result['identity_documents']):
        reasons.add('SELECTED_DOCUMENT_UNRESOLVED')
    omitted = candidates-{attachment}
    if omitted: reasons.add('DIRECT_CANDIDATE_NOT_SELECTED')
    return _cross_module_coverage_result('OMITTED_DIRECT_CANDIDATES' if omitted else 'UNKNOWN',
                                         reasons,len(candidates),len(omitted),len(unresolved))


def _project_coverage_result(reasons, scopes=None, declarations=None, outside=None, unresolved=None):
    return {'scope': 'SUBMITTED_REACHABLE_LOCAL_MODULE_IAM_DECLARATION_SCREENING_ONLY',
            'count_unit': 'IAM_RESOURCE_DECLARATION_PER_MODULE_INSTANCE',
            'status': 'UNKNOWN', 'reason_codes': sorted(reasons),
            'scanned_module_instance_count': scopes,
            'scanned_iam_declaration_count': declarations,
            'outside_consumer_iam_declaration_count': outside,
            'unresolved_module_branch_count': unresolved,
            'effective_policy_set_complete': False}


def _project_declaration_coverage(root, consumer, load, literal, *, visited=None):
    """Screen reachable local sources, not grant membership or runtime identities.

    Counts are original IAM resource declaration templates per visited Module
    instance, not expanded IAM resource instances. Inaccessible branches and
    budget limits never certify absence. No source values escape this summary.
    """
    reasons = {'PROJECT_IAM_LINKS_UNCORROBORATED', 'IAM_RESOURCE_INSTANCES_NOT_EXPANDED'}
    scopes = declarations = outside = unresolved = 0
    pending = [(root, (), frozenset())]
    # Work is bounded by visits plus pending instances, not directory count.
    while pending:
        directory, path, ancestors = pending.pop()
        if len(path) > 8 or directory in ancestors:
            reasons.add('MODULE_DEPTH_OR_CYCLE_UNRESOLVED'); unresolved += 1; continue
        try:
            docs = load(directory)
            if docs is None: raise ValueError('Unavailable local source')
            resources = _declarations(docs)
            calls = _blocks(docs, 'module')
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            reasons.add('MODULE_DECLARATION_UNRESOLVED'); unresolved += 1; continue
        scopes += 1
        if visited is not None:
            visited[path] = (docs, resources, calls)
        iam = sum(address.startswith('aws_iam_') for address in resources)
        declarations += iam
        if declarations > 3000:
            return _project_coverage_result(reasons | {'PROJECT_DECLARATION_LIMIT'})
        if path != consumer:
            outside += iam
        if any(set(d) & {'data', 'import', 'moved', 'removed'} for d in docs):
            reasons.add('OTHER_DECLARATION_KIND_UNMODELED')
        for name, call in sorted(calls.items()):
            if scopes + len(pending) + unresolved >= 300:
                return _project_coverage_result(reasons | {'PROJECT_MODULE_VISIT_LIMIT'})
            child = local_directory(directory, clean_value(call.get('source')))
            if child is None:
                reasons.add('NONLOCAL_OR_INVALID_MODULE_SOURCE'); unresolved += 1; continue
            if 'count' in call and 'for_each' in call:
                suffixes = None
            elif 'count' in call:
                n = literal(call['count'])
                suffixes = [f'[{i}]' for i in range(n)] if type(n) is int and 0 <= n <= 128 else None
            elif 'for_each' in call:
                keys = literal(call['for_each'])
                suffixes = ['["'+key+'"]' for key in sorted(keys)] if type(keys) is dict else None
            else:
                suffixes = ['']
            if suffixes is None:
                reasons.add('MODULE_INSTANCE_EXPANSION_UNRESOLVED'); unresolved += 1; continue
            if not suffixes:
                reasons.add('INACTIVE_MODULE_DECLARATION_NOT_VALIDATED')
            if scopes + len(pending) + len(suffixes) + unresolved > 300:
                return _project_coverage_result(reasons | {'PROJECT_MODULE_VISIT_LIMIT'})
            pending.extend((child, path+(name+suffix,), ancestors | {directory}) for suffix in reversed(suffixes))
    if outside: reasons.add('OUTSIDE_CONSUMER_IAM_DECLARATIONS_UNCORROBORATED')
    return _project_coverage_result(reasons, scopes, declarations, outside, unresolved)


def _project_grant_result(reasons, candidates=None, unresolved=None):
    return {'scope': 'SUBMITTED_FIXED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_LINKS_ONLY',
            'count_unit': 'DIRECT_GRANT_DECLARATION_TEMPLATE', 'status': 'UNKNOWN',
            'reason_codes': sorted(reasons), 'additional_target_link_candidate_count': candidates,
            'unresolved_target_declaration_count': unresolved,
            'effective_policy_set_complete': False}


def _project_grant_links(visited, consumer, principal, kind):
    """Trace only exact, non-sensitive name/id references to the selected declaration.

    This is declaration membership evidence, not proof of a policy document,
    deployed identity, or a grant. Never equate literal names across scopes.
    """
    reasons = {'PROJECT_POLICY_MEMBERSHIP_INCOMPLETE', 'POLICY_DOCUMENTS_NOT_VERIFIED'}
    candidates = unresolved = 0
    scopes = {}
    # A child is usable only through a validated fixed default-provider ancestry.
    for path, (docs, resources, calls) in sorted(visited.items(), key=lambda item: (len(item[0]), item[0])):
        if not _default_provider_scope(docs, root=not path):
            continue
        if path:
            if path[:-1] not in scopes or not _match(_NAME, path[-1]):
                continue
            call = scopes[path[:-1]][2].get(path[-1])
            if call is None or set(call) & {'count','for_each','providers','version','depends_on','lifecycle','dynamic'}:
                continue
        try:
            variables = _blocks(docs, 'variable')
            if path and set(call)-{'source','__is_block__'}-set(variables):
                continue
            scopes[path] = (docs, resources, calls, variables, _blocks(docs, 'output'))
        except (ValueError, TypeError, AttributeError, KeyError):
            continue
    if consumer not in scopes:
        return _project_grant_result(reasons | {'SELECTED_SCOPE_UNRESOLVED'})
    reserved = {'source','version','providers','count','for_each','depends_on','__is_block__','lifecycle'}
    def target(path, raw):
        seen = set()
        # Bounded, single-reference chain; no expression or literal inference.
        for _ in range(32):
            if path not in scopes or not isinstance(raw,str) or len(raw)>1000:
                return False
            token = (path, raw)
            if token in seen: return False
            seen.add(token)
            if raw in ('${'+principal+'.name}', '${'+principal+'.id}'):
                return path == consumer
            var = _match(r'\$\{var\.('+_NAME+r')\}',raw)
            if var and path:
                name=var[1]; spec=scopes[path][3].get(name)
                if name in reserved or spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or ('type' in spec and spec['type'] not in ('string','${string}')):
                    return False
                call=scopes[path[:-1]][2][path[-1]]
                raw=call.get(name); path=path[:-1]; continue
            output = _match(r'\$\{module\.('+_NAME+r')\.('+_NAME+r')\}',raw)
            if output:
                path=path+(output[1],)
                if path not in scopes:return False
                spec=scopes[path][4].get(output[2])
                if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False:return False
                raw=spec.get('value');continue
            return False
        return False
    direct = {'aws_iam_'+kind+'_policy', 'aws_iam_'+kind+'_policy_attachment'}
    for path, (_, resources, _) in visited.items():
        if path == consumer:continue
        for address, attrs in resources.items():
            if address.split('.',1)[0] not in direct:continue
            if path in scopes and not set(attrs)&_RESTRICTED and target(path,attrs.get(kind)):
                candidates += 1
            else:
                unresolved += 1
    if candidates: reasons.add('ADDITIONAL_OUTSIDE_CONSUMER_TARGET_LINK_CANDIDATES')
    if unresolved: reasons.add('OUTSIDE_TARGET_DECLARATIONS_UNCORROBORATED')
    if len(scopes)!=len(visited): reasons.add('UNSUPPORTED_MODULE_SCOPE')
    return _project_grant_result(reasons,candidates,unresolved)


def _project_scoped_grant_links(visited, consumer, principal, kind, literal,
                                repeated, aliases, selected_config, *, expand_iam=False, resolve_iteration=None):
    """Bounded exact outside-consumer links with explicit Module instances and slots.

    Optional literal IAM instance expansion; exact iteration references only
    when explicitly enabled by the caller. No name lookup, document membership
    or deployed account inference.
    """
    from backend.iac.resource_address import INDEX
    from backend.iac.iam_module_policy import (_selected_iteration, _root_provider_candidates,
        _child_provider_names, _child_provider_bindings, _provider_ref)
    reasons = {'PROJECT_POLICY_MEMBERSHIP_INCOMPLETE', 'POLICY_DOCUMENTS_NOT_VERIFIED',
               'REPEATED_IAM_TARGET_DECLARATIONS_NOT_EXPANDED'}
    if expand_iam: reasons.discard('REPEATED_IAM_TARGET_DECLARATIONS_NOT_EXPANDED')
    scopes = {}
    unresolved_templates = 0
    plain = {'source','__is_block__'}
    if repeated: plain |= {'count','for_each'}
    if aliases: plain.add('providers')
    def summary(candidates=None, unresolved=None):
        result = _project_grant_result(reasons, candidates, unresolved)
        result['scope'] = 'SUBMITTED_SCOPED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_LINKS_ONLY'
        result['count_unit'] = 'DIRECT_GRANT_DECLARATION_TEMPLATE_PER_MODULE_INSTANCE'
        if expand_iam:
            result['scope'] = 'SUBMITTED_SCOPED_LOCAL_OUTSIDE_CONSUMER_DIRECT_TARGET_INSTANCES_ONLY'
            result['count_unit'] = 'DIRECT_GRANT_DECLARATION_INSTANCE'
            result['unresolved_expansion_template_count'] = unresolved_templates if candidates is not None else None
        return result
    for path, (docs, resources, calls) in sorted(visited.items(), key=lambda item: (len(item[0]), item[0])):
        try:
            variables, outputs = _blocks(docs,'variable'), _blocks(docs,'output')
            if not path:
                names = _root_provider_candidates(docs) if aliases else ({'aws'} if _default_provider_scope(docs,root=True) else None)
                if names is None: continue
                bindings = {name:name for name in names}
                call = None
                call_ctx = {}
            else:
                parent = scopes.get(path[:-1])
                segment = _match('('+_NAME+')('+INDEX+')',path[-1])
                if parent is None or segment is None: continue
                call = parent[0].get(segment[1])
                if call is None or set(call)-plain-set(variables): continue
                call_ctx = {}
                if repeated:
                    call_ctx = _selected_iteration(call,segment[2],literal)
                    if call_ctx is None: continue
                elif segment[2] or set(call)&{'count','for_each'}: continue
                if aliases:
                    names = _child_provider_names(docs)
                    bindings = _child_provider_bindings(call,parent[3],names) if names is not None else None
                    if bindings is None: continue
                else:
                    if not _default_provider_scope(docs,root=False) or 'providers' in call: continue
                    bindings = {'aws':'aws'}
            scopes[path] = (calls, variables, outputs, bindings, call, call_ctx)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            continue
    if consumer not in scopes:
        reasons.add('SELECTED_SCOPE_UNRESOLVED')
        return summary()
    expected = selected_config if aliases else 'aws'
    if expected is None:
        reasons.add('SELECTED_SCOPE_UNRESOLVED')
        return summary()
    reserved = {'source','version','providers','count','for_each','depends_on','__is_block__','lifecycle','dynamic'}
    def target(path, raw):
        seen = set()
        for _ in range(32):
            if path not in scopes or not isinstance(raw,str) or len(raw)>1000: return False
            token = (path,raw)
            if token in seen: return False
            seen.add(token)
            if raw in ('${'+principal+'.name}', '${'+principal+'.id}'):
                return path == consumer
            scope = scopes[path]
            var = _match(r'\$\{var\.('+_NAME+r')\}',raw)
            if var and path:
                name = var[1]; spec = scope[1].get(name)
                if name in reserved or spec is None or set(spec)-{'type','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False or ('type' in spec and spec['type'] not in ('string','${string}')): return False
                raw = scope[4].get(name)
                if expand_iam and resolve_iteration is not None: raw = resolve_iteration(raw, scope[5])
                path = path[:-1]; continue
            out = _match(r'\$\{module\.('+_NAME+(INDEX if repeated else '')+r')\.('+_NAME+r')\}',raw)
            if out:
                path = path+(out[1],)
                if path not in scopes: return False
                spec = scopes[path][2].get(out[2])
                if spec is None or set(spec)-{'value','description','sensitive','__is_block__'} or spec.get('sensitive',False) is not False: return False
                raw = spec.get('value'); continue
            return False
        return False
    direct = {'aws_iam_'+kind+'_policy','aws_iam_'+kind+'_policy_attachment'}
    restricted = _RESTRICTED-({'provider'} if aliases else set())
    candidates = unresolved = 0
    for path, (_,resources,_) in visited.items():
        if path == consumer: continue
        for address, attrs in resources.items():
            if address.split('.',1)[0] not in direct: continue
            scope = scopes.get(path)
            if not expand_iam:
                if scope is None or set(attrs)&restricted:
                    unresolved += 1; continue
                slot = _provider_ref(attrs['provider']) if 'provider' in attrs else 'aws'
                if scope[3].get(slot) != expected:
                    unresolved += 1; reasons.add('OUTSIDE_PROVIDER_SCOPE_UNCORROBORATED'); continue
                if target(path,attrs.get(kind)): candidates += 1
                else: unresolved += 1
                continue
            suffixes = ['']
            if 'count' in attrs and 'for_each' in attrs:
                suffixes = None
            elif 'count' in attrs:
                n = literal(attrs['count'])
                suffixes = [f'[{i}]' for i in range(n)] if type(n) is int and 0 <= n <= 128 else None
            elif 'for_each' in attrs:
                keys = literal(attrs['for_each'])
                suffixes = ['["'+key+'"]' for key in sorted(keys)] if type(keys) is dict else None
            if suffixes is None:
                unresolved_templates += 1
                reasons.add('OUTSIDE_IAM_INSTANCE_EXPANSION_UNRESOLVED')
                continue
            if candidates + unresolved + len(suffixes) > 3000:
                reasons.add('OUTSIDE_IAM_INSTANCE_COVERAGE_LIMIT')
                return summary()
            for suffix in suffixes:
                ctx = _selected_iteration(attrs, suffix, literal)
                if ctx is None or scope is None or set(attrs)&(restricted-{'count','for_each'}):
                    unresolved += 1; continue
                slot = _provider_ref(attrs['provider']) if 'provider' in attrs else 'aws'
                if scope[3].get(slot) != expected:
                    unresolved += 1; reasons.add('OUTSIDE_PROVIDER_SCOPE_UNCORROBORATED'); continue
                raw = attrs.get(kind)
                if resolve_iteration is not None: raw = resolve_iteration(raw, ctx)
                if target(path,raw): candidates += 1
                else: unresolved += 1
    if candidates: reasons.add('ADDITIONAL_OUTSIDE_CONSUMER_TARGET_LINK_CANDIDATES')
    if unresolved: reasons.add('OUTSIDE_TARGET_DECLARATIONS_UNCORROBORATED')
    if len(scopes)!=len(visited): reasons.add('UNSUPPORTED_MODULE_SCOPE')
    return summary(candidates,unresolved)
