"""Fixed local Module policy candidates with inherited default AWS scope.

Only explicitly submitted ZIP sources are read. No provider instantiation or
account/credential inference. Cross-module links remain unsupported. Selected repeated Module and IAM instances are opt-in. Explicit child
alias mappings are an opt-in candidate scope, never an account match.
"""
import copy
import hashlib
import json
import re
from pathlib import PurePosixPath

from backend.iac.iam_hcl_policy import compose_hcl_iam_policies, _RESTRICTED, _root_policy_sources, _normalize_hcl, _hcl_coverage_result
from backend.iac.local_modules import local_directory, _blocks
from backend.iac.terraform_parser import (clean_value, resources_from_document,
    resolve_root_documents, _MISSING, _var_value, _MAX_COLLECTION)
from backend.iac.resource_address import INDEX
from backend.iac.iam_projection import LINKS, FIELDS
from backend.iac.upload_snapshot import read_project_zip, select_project_root
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_REQUEST

_FIXED = re.compile(r'(?P<prefix>(?:module\.[A-Za-z_][A-Za-z0-9_-]*\.){1,8})(?P<leaf>aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)', re.ASCII)

_INDEXED = re.compile(r'(?P<prefix>(?:module\.[A-Za-z_][A-Za-z0-9_-]*' + INDEX + r'\.){1,8})(?P<leaf>aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)', re.ASCII)
_INDEXED_IAM = re.compile(r'(?P<prefix>(?:module\.[A-Za-z_][A-Za-z0-9_-]*' + INDEX + r'\.){1,8})(?P<leaf>aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*' + INDEX + r')', re.ASCII)
_LEAF = re.compile(r'(aws_iam_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)(' + INDEX + r')', re.ASCII)
_SEGMENT = re.compile(r'module\.([A-Za-z_][A-Za-z0-9_-]*)(' + INDEX + r')\.', re.ASCII)


def _selected_iteration(call, suffix, evaluate):
    """Resolve one explicitly addressed instance; never guess an index."""
    count, each = 'count' in call, 'for_each' in call
    if count and each:
        return None
    if not count and not each:
        return {} if not suffix else None
    if not suffix:
        return None
    if count:
        n = evaluate(call['count'])
        if type(n) is not int or not 0 <= n <= _MAX_COLLECTION or not re.fullmatch(r'\[(?:0|[1-9][0-9]{0,2})\]', suffix):
            return None
        index = int(suffix[1:-1])
        return {('count','index'): index} if index < n else None
    mapping = evaluate(call['for_each'])
    if type(mapping) is frozenset:
        mapping = {k:k for k in mapping}
    if type(mapping) is not dict or len(mapping) > _MAX_COLLECTION or not all(type(k) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', k, re.ASCII) for k in mapping):
        return None
    if not re.fullmatch(r'\["[A-Za-z0-9_-]{1,64}"\]', suffix, re.ASCII):
        return None
    key = suffix[2:-2]
    return {('each','key'):key, ('each','value'):mapping[key]} if key in mapping else None


def _aws_provider_body(block):
    """Normalize the parser's quoted block label, not arbitrary attributes.

    Reject multiple labels (including duplicate normalized labels).
    """
    if not isinstance(block, dict):
        return None
    labels = [(clean_value(k), v) for k,v in block.items() if k != '__is_block__']
    if len(labels) != 1 or labels[0][0] != 'aws' or not isinstance(labels[0][1], dict):
        return None
    return labels[0][1]


def _default_provider_scope(documents, *, root):
    """Only a syntactically plain default AWS provider; not authentication."""
    blocks = [b for d in documents for b in d.get('provider', [])]
    if len(blocks) > 1 or (blocks and not root):
        return False
    for b in blocks:
        aws = _aws_provider_body(b)
        if not isinstance(aws,dict) or set(aws)-{'region','__is_block__'}:
            return False
        if 'region' in aws and not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',str(clean_value(aws['region'])),re.ASCII):
            return False
    for d in documents:
        if any(d.get(k) for k in ('data','moved','removed','import','ephemeral','check','action')):
            return False
        for t in d.get('terraform', []):
            if not isinstance(t,dict) or set(t)-{'required_providers','required_version','__is_block__'}:
                return False
            required=t.get('required_providers',[])
            if not isinstance(required,list) or len(required)>1:
                return False
            for b in required:
                aws=b.get('aws') if isinstance(b,dict) else None
                if not isinstance(aws,dict) or set(b)-{'aws','__is_block__'} or set(aws)-{'source','version','__is_block__'} or clean_value(aws.get('source')) not in ('hashicorp/aws','registry.terraform.io/hashicorp/aws'):
                    return False
    return True


def _root_provider_candidates(documents):
    """Closed AWS configuration address set; no provider account inference."""
    names = set()
    for d in documents:
        for b in d.get('provider', []):
            aws = _aws_provider_body(b)
            if not isinstance(aws, dict) or set(aws)-{'alias','region','__is_block__'}:
                return None
            alias = clean_value(aws.get('alias')) if 'alias' in aws else None
            if 'alias' in aws and (not isinstance(alias,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*',alias,re.ASCII)):
                return None
            if 'region' in aws and not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',str(clean_value(aws['region'])),re.ASCII):
                return None
            name = 'aws' if alias is None else 'aws.'+alias
            if name in names: return None
            names.add(name)
    if not _default_provider_scope([{k:v for k,v in d.items() if k!='provider'} for d in documents],root=True):
        return None
    # Terraform can supply an implied empty default; this is not an account match.
    return names | {'aws'}


def _mapped_provider(call, available):
    if 'providers' not in call: return 'aws' if 'aws' in available else None
    mapping=call['providers']
    if type(mapping) is not dict: return None
    pairs=[(clean_value(k),v) for k,v in mapping.items() if k!='__is_block__']
    if len(pairs)!=1 or pairs[0][0]!='aws': return None
    raw=pairs[0][1]
    if not isinstance(raw,str): return None
    match=re.fullmatch(r'\$\{(aws(?:\.[A-Za-z_][A-Za-z0-9_-]*)?)\}',raw,re.ASCII)
    return match[1] if match and match[1] in available else None


_PROVIDER_REF = re.compile(r'\$\{(aws(?:\.[A-Za-z_][A-Za-z0-9_-]*)?)\}', re.ASCII)


def _provider_ref(raw):
    match = _PROVIDER_REF.fullmatch(raw) if isinstance(raw, str) else None
    return match[1] if match else None


def _child_provider_names(documents):
    """Read declared child aliases; reject local provider configuration and ambiguity."""
    normalized = copy.deepcopy(documents)
    names = {'aws'}
    declarations = 0
    for d in normalized:
        for t in d.get('terraform', []):
            if not isinstance(t, dict): return None
            for b in t.get('required_providers', []):
                if not isinstance(b, dict): return None
                aws = b.get('aws')
                if not isinstance(aws, dict): return None
                declarations += 1
                if declarations > 1: return None
                if 'configuration_aliases' not in aws: continue
                aliases = aws.pop('configuration_aliases')
                if type(aliases) is not list or not 1 <= len(aliases) <= 16: return None
                for raw in aliases:
                    name = _provider_ref(raw)
                    if name is None or name in names: return None
                    names.add(name)
    return names if _default_provider_scope(normalized, root=False) else None


def _child_provider_bindings(call, parent, names):
    """Map each declared slot to a root configuration, not an AWS identity."""
    if 'providers' not in call:
        return {'aws': parent['aws']} if names == {'aws'} and 'aws' in parent else None
    mapping = call['providers']
    if type(mapping) is not dict: return None
    bindings = {}
    for key, raw in mapping.items():
        if key == '__is_block__': continue
        # python-hcl2 8.2 emits traversal keys as ${aws.alias} and
        # the unqualified default provider value as the bare token aws.
        # Accept only exact references; do not evaluate arbitrary expressions.
        name = _provider_ref(key) or clean_value(key)
        ref = 'aws' if raw == 'aws' else _provider_ref(raw)
        if not isinstance(name, str) or name in bindings or name not in names or ref not in parent:
            return None
        bindings[name] = parent[ref]
    return bindings if set(bindings) == names else None


def _single_iam_provider_projection(documents, bindings, *, allow_repetitions=False):
    """Only project IAM resources if every declaration shares one root provider slot.

    Remove provider selectors from a private copy only after validating all IAM
    declarations, so the existing policy evaluator can be reused unchanged.
    """
    projected = copy.deepcopy(documents)
    used = set()
    addresses = set()
    for doc in projected:
        for block in doc.get('resource', []):
            if not isinstance(block, dict): return None
            for kind, instances in block.items():
                kind = clean_value(kind)
                if not isinstance(kind, str) or not kind.startswith('aws_iam_'): continue
                if not isinstance(instances, dict): return None
                for name, attrs in instances.items():
                    address = (kind, clean_value(name))
                    if address in addresses or not isinstance(attrs, dict): return None
                    addresses.add(address)
                    if set(attrs) & (_RESTRICTED - ({'provider','count','for_each'} if allow_repetitions else {'provider'})): return None
                    slot = _provider_ref(attrs['provider']) if 'provider' in attrs else 'aws'
                    if slot not in bindings: return None
                    used.add(bindings[slot])
                    if len(used) > 1: return None
                    attrs.pop('provider', None)
    return projected if used else None


def _iam_instance_reference(value, ctx, field, evaluate):
    if not isinstance(value,str) or len(value)>1024 or not value.startswith('${') or not value.endswith('}'): return None
    kind, allowed = LINKS[field]
    match = re.fullmatch(r'\$\{\s*(aws_iam_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)(?:\[([^\[\]{}]{1,256})\])?\.([A-Za-z_][A-Za-z0-9_]*)\s*\}',value,re.ASCII)
    if not match or match[3] not in allowed or not match[1].startswith(kind+'.'): return None
    target = match[1]
    if match[2] is not None:
        key = evaluate('${'+match[2]+'}',ctx)
        # Literal quoted keys also use the established resolver.
        if type(key) is int and 0<=key<300: target+=f'[{key}]'
        elif type(key) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',key,re.ASCII): target+='["'+key+'"]'
        else: return None
    return target,match[3]

def _selected_iam_projection(documents, principal, selections, inputs, *, iteration_policies=False):
    """Private fixed-label projection of explicitly selected local IAM instances.

    Only exact symbolic links qualify. No name/ARN lookup or cross-module
    traversal; unsupported/missing references cannot hit generated labels.
    Iteration-dependent policy documents require explicit opt-in and use
    only the selected declaration's own bounded iteration context.
    """
    declarations = {}
    for doc in documents:
        for block in doc.get('resource', []):
            for kind, instances in block.items():
                kind = clean_value(kind)
                if kind not in FIELDS: continue
                for label, attrs in instances.items():
                    address = kind + '.' + clean_value(label)
                    if address in declarations or not _LEAF.fullmatch(address): return None
                    declarations[address] = attrs
    if len(declarations) > 300: return None
    scope = []
    variables = [{k:d[k] for k in ('variable','locals') if k in d} for d in documents]
    resolve_root_documents(variables, inputs, _scope_export=scope)
    evaluate = scope[0]
    selected = {}
    def add(address):
        if address in selected: return True
        m = _LEAF.fullmatch(address)
        if not m or m[1] not in declarations: return False
        attrs = declarations[m[1]]
        ctx = _selected_iteration(attrs, m[2], evaluate)
        if ctx is None: return False
        selected[address] = (copy.deepcopy(attrs),ctx)
        return True
    if not add(principal): return None
    for row in selections:
        if not add(row['policy']) or (row['attachment'] is not None and not add(row['attachment'])): return None
    def reference(value, ctx, field):
        return _iam_instance_reference(value, ctx, field, evaluate)
    attrs,ctx=selected[principal]
    if 'permissions_boundary' in attrs:
        boundary=reference(attrs['permissions_boundary'],ctx,'permissions_boundary')
        if boundary: add(boundary[0])
    aliases={address:address.split('.',1)[0]+'.cp_selected_'+str(i) for i,address in enumerate(selected)}
    blocks=[]
    normalized_instances=set()
    for address,(attrs,ctx) in selected.items():
        kind,label=aliases[address].split('.',1)
        for field in set(attrs)&set(LINKS):
            ref=reference(attrs[field],ctx,field)
            attrs[field]='${'+aliases[ref[0]]+'.'+ref[1]+'}' if ref and ref[0] in aliases else None
        if iteration_policies and ctx and 'policy' in attrs:
            # Only use the iteration context for a document that the existing
            # root-scope normalizer cannot resolve. Never rewrite unresolved
            # documents or substitute template text.
            raw = attrs['policy']
            if _normalize_hcl(raw, evaluate) is None:
                normalized = _normalize_hcl(raw, lambda v: evaluate(v, ctx), iteration=True)
                if normalized is not None:
                    attrs['policy'] = json.dumps(normalized, ensure_ascii=True, allow_nan=False)
                    normalized_instances.add(address)
        for k in ('count','for_each'): attrs.pop(k,None)
        blocks.append({kind:{label:attrs}})
    projected=variables+[{'resource':blocks}]
    # Existing evaluator has a 100-document bound; avoid one extra document.
    if len(projected)>100: return None
    return projected, aliases[principal], [{'policy':aliases[r['policy']], 'attachment':aliases[r['attachment']] if r['attachment'] is not None else None} for r in selections], normalized_instances


def _repeated_selection_coverage(documents, principal, selections, inputs, result):
    """Bounded declaration coverage over the original selected Module, not projection.

    Distinct symbolic targets do not prove distinct deployed identities. No raw
    addresses or policy values leave this function, and completeness is never
    a claim about effective AWS authorization.
    """
    scope = []
    resolve_root_documents([{k:d[k] for k in ('variable','locals') if k in d}
                            for d in documents], inputs, _scope_export=scope)
    evaluate = scope[0]
    candidates, unresolved, reasons = set(), set(), set()
    declarations, instances = {}, {}
    selected = {(s['policy'], s['attachment']) for s in selections}
    scope_name = 'SUBMITTED_SELECTED_LOCAL_MODULE_DIRECT_INSTANCE_CANDIDATES_ONLY'
    def out(status, candidate_count=None, omitted_count=None, unresolved_count=None):
        return dict(_hcl_coverage_result(status, reasons, candidate_count, omitted_count,
                    unresolved_count, len(selected)), scope=scope_name)
    def mark(address, reason):
        unresolved.add(address); reasons.add(reason)
    def incomplete(reason):
        reasons.add(reason)
        return out('UNKNOWN')
    if any(d.get('module') for d in documents):
        mark(None, 'MODULE_SCOPE_UNMODELED')
    for d in documents:
        for block in d.get('resource', []):
            for kind, resources in block.items():
                kind = clean_value(kind)
                if not isinstance(kind,str) or not kind.startswith('aws_iam_'): continue
                for label, attrs in resources.items():
                    address = kind+'.'+clean_value(label)
                    if address in declarations or not _LEAF.fullmatch(address):
                        return incomplete('INSTANCE_DECLARATION_AMBIGUOUS')
                    declarations[address] = attrs
                    if len(declarations)>300:
                        return incomplete('INSTANCE_COVERAGE_LIMIT')
    for address, attrs in declarations.items():
        if 'count' in attrs and 'for_each' in attrs:
            return incomplete('INSTANCE_EXPANSION_UNRESOLVED')
        if 'count' in attrs:
            n=evaluate(attrs['count'])
            if type(n) is not int or not 0<=n<=_MAX_COLLECTION:
                return incomplete('INSTANCE_EXPANSION_UNRESOLVED')
            suffixes=[f'[{i}]' for i in range(n)]
        elif 'for_each' in attrs:
            values=evaluate(attrs['for_each'])
            if type(values) is frozenset:
                values={k:k for k in values}
            if type(values) is not dict or len(values)>_MAX_COLLECTION or not all(
                type(k) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',k,re.ASCII) for k in values):
                return incomplete('INSTANCE_EXPANSION_UNRESOLVED')
            suffixes=['["'+k+'"]' for k in sorted(values)]
        else:
            suffixes=['']
        if len(instances)+len(suffixes)>300:
            return incomplete('INSTANCE_COVERAGE_LIMIT')
        for suffix in suffixes:
            ctx=_selected_iteration(attrs,suffix,evaluate)
            if ctx is None: return incomplete('INSTANCE_EXPANSION_UNRESOLVED')
            instances[address+suffix]=(attrs,ctx)
    if principal not in instances:
        return incomplete('PRINCIPAL_INSTANCE_UNRESOLVED')
    kind=principal.split('.',1)[0].removeprefix('aws_iam_')
    if kind not in ('role','user'): return incomplete('PRINCIPAL_INSTANCE_UNRESOLVED')
    inline='aws_iam_'+kind+'_policy'
    attachment=inline+'_attachment'
    harmless={'aws_iam_role','aws_iam_user','aws_iam_policy',
              'aws_iam_instance_profile','aws_iam_openid_connect_provider','aws_iam_saml_provider'}
    for address,(attrs,ctx) in instances.items():
        k=address.split('.',1)[0]
        if k in (inline,attachment):
            ref=_iam_instance_reference(attrs.get(kind),ctx,kind,evaluate)
            if ref is None or ref[0]!=principal:
                mark(address,'DIRECT_TARGET_UNCORROBORATED'); continue
            if k==inline:
                candidates.add((address,None))
            else:
                ref=_iam_instance_reference(attrs.get('policy_arn'),ctx,'policy_arn',evaluate)
                if ref is None or ref[0] not in instances:
                    mark(address,'MANAGED_POLICY_LINK_UNRESOLVED')
                else:
                    candidates.add((ref[0],address))
        elif k not in harmless:
            mark(address,'OTHER_IAM_DECLARATION_UNMODELED')
    attrs,_=instances[principal]
    if any(key in attrs and attrs[key]!=[] for key in ('inline_policy','managed_policy_arns')):
        mark(principal,'EMBEDDED_POLICY_UNMODELED')
    omitted=candidates-selected
    if omitted: reasons.add('DIRECT_CANDIDATE_NOT_SELECTED')
    if selected-candidates: reasons.add('SELECTED_LINK_NOT_CORROBORATED')
    if any(d['document_match_status']=='UNKNOWN' for d in result['identity_documents']):
        reasons.add('SELECTED_DOCUMENT_UNRESOLVED')
    if result['boundary_status']=='UNKNOWN': reasons.add('BOUNDARY_UNRESOLVED')
    status=('OMITTED_DIRECT_CANDIDATES' if omitted else 'UNKNOWN' if reasons else
            'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED')
    return out(status,len(candidates),len(omitted),len(unresolved))


def compose_local_module_iam_policy_zip(entry, principal_address, selections, request_raw, *, root, explicit_module_inputs=False, explicit_child_aliases=False, explicit_repeated_modules=False, explicit_repeated_iam=False, explicit_iteration_policies=False, check_selection_coverage=False, check_repeated_selection_coverage=False):
    """Selected fixed local Module, optional bounded arguments and provider maps.

    Reuse the established root evaluator in the selected Module's local scope.
    All selected addresses must have the exact same Module instance prefix.
    """
    if type(check_repeated_selection_coverage) is not bool or (check_repeated_selection_coverage and not (check_selection_coverage and explicit_repeated_iam)):
        raise ValueError('Invalid repeated selection coverage mode')
    if type(check_selection_coverage) is not bool: raise ValueError("Invalid selection coverage mode")
    if type(explicit_module_inputs) is not bool: raise ValueError("Invalid Module input mode")
    if type(explicit_child_aliases) is not bool or (explicit_child_aliases and not explicit_module_inputs):
        raise ValueError("Invalid child alias mode")
    if type(explicit_repeated_modules) is not bool or (explicit_repeated_modules and not explicit_child_aliases):
        raise ValueError("Invalid repeated Module mode")
    if type(explicit_repeated_iam) is not bool or (explicit_repeated_iam and not explicit_repeated_modules):
        raise ValueError("Invalid repeated IAM mode")
    if type(explicit_iteration_policies) is not bool or (explicit_iteration_policies and not explicit_repeated_iam):
        raise ValueError("Invalid iteration policy mode")
    def address(a):
        if not isinstance(a,str) or len(a)>1000 or not (m:=(_INDEXED_IAM if explicit_repeated_iam else _INDEXED if explicit_repeated_modules else _FIXED).fullmatch(a)):
            raise ValueError('Invalid fixed Module IAM address')
        return m['prefix'],m['leaf']
    prefix, principal=address(principal_address)
    if not isinstance(selections,list) or not 1<=len(selections)<=8:
        raise ValueError('Invalid Module IAM selection')
    local=[]
    for s in selections:
        if type(s) is not dict or set(s)!={'policy','attachment'}:
            raise ValueError('Invalid Module IAM selection')
        p,leaf=address(s['policy']); att=None
        if s['attachment'] is not None:
            a,att=address(s['attachment'])
            if a!=prefix: raise ValueError('Cross-Module IAM selection unsupported')
        if p!=prefix: raise ValueError('Cross-Module IAM selection unsupported')
        local.append({'policy':leaf,'attachment':att})
    ats=[s['attachment'] for s in local if s['attachment'] is not None]
    if len({s['policy'] for s in local})!=len(local) or len(set(ats))!=len(ats):
        raise ValueError('Duplicate Module IAM selection')
    _bounded_json(request_raw,MAX_REQUEST)
    sources,_=read_project_zip(entry)
    root,_,_=select_project_root(sources,root)
    binding={'root':root,'files':[(k,hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]}
    if explicit_module_inputs: binding['explicit_module_inputs']=True
    if explicit_child_aliases: binding['explicit_child_aliases']=True
    if explicit_repeated_modules: binding['explicit_repeated_modules']=True
    if explicit_repeated_iam: binding['explicit_repeated_iam']=True
    if explicit_iteration_policies: binding['explicit_iteration_policies']=True
    identity='sha256-hcl-iam-module-project-v1:'+hashlib.sha256(json.dumps(binding,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest()
    result={'schema':'cloudpath-iac-hcl-module-iam-composition-v1','source':'TERRAFORM_HCL','layer':'PLANNED',
        'scope':'SELECTED_FIXED_LOCAL_MODULE_ONLY','input_identity':identity,
        'selection_identity':'sha256-iam-module-selection-v1:'+hashlib.sha256(json.dumps([principal_address,selections],sort_keys=True,ensure_ascii=True,separators=(',',':')).encode('ascii')).hexdigest(),'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'module_status':'UNRESOLVED','provider_scope':'UNCONFIRMED','authorization_status':'UNKNOWN','complete':False,
        'live_observation':False,'inventory_registration':'NOT_PERFORMED','selected_grant_status':'UNKNOWN',
        'selected_identity_status':'UNKNOWN','boundary_status':'UNKNOWN','identity_documents':[]}
    def coverage(status, reasons, candidate_count=None, omitted_count=None, unresolved_count=None):
        c = _hcl_coverage_result(status, reasons, candidate_count, omitted_count, unresolved_count, len(local))
        c['scope'] = ('SUBMITTED_SELECTED_LOCAL_MODULE_DIRECT_INSTANCE_CANDIDATES_ONLY' if check_repeated_selection_coverage else 'SUBMITTED_SELECTED_LOCAL_MODULE_STANDALONE_DIRECT_POLICIES_ONLY')
        return c
    if check_selection_coverage:
        result['selection_coverage'] = coverage('UNKNOWN', {'PREREQUISITES_UNRESOLVED'})
    directory=root; visited=set(); inputs=None; pending_call=None; parent_evaluate=None; available=set(); mapped=False; provider_bindings={}
    names=_SEGMENT.findall(prefix)
    repeated=any(suffix for _,suffix in names)
    parent_context={}
    for i in range(len(names)+1):
        if directory in visited:
            result['module_status']='LOCAL_SOURCE_CYCLE'; return result
        visited.add(directory)
        files=[v for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent)==directory and k.endswith('.tf')]
        if not files:
            result['module_status']='LOCAL_SOURCE_MISSING'; return result
        if len(files)>50: raise ValueError('Module source file limit')
        if any(str(PurePosixPath(k).parent)==directory and (PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or k.endswith(('.auto.tfvars','.auto.tfvars.json'))) for k in sources):
            result['module_status']='UNSELECTED_AUTO_TFVARS'; return result
        documents,_=_root_policy_sources(files)
        if explicit_module_inputs and i==0:
            available=_root_provider_candidates(documents)
            scope_ok=available is not None
            if explicit_child_aliases and scope_ok:
                provider_bindings={name:name for name in available}
        elif explicit_child_aliases:
            child_names=_child_provider_names(documents)
            scope_ok=child_names is not None
            if scope_ok:
                provider_bindings=_child_provider_bindings(pending_call,provider_bindings,child_names)
                if provider_bindings is None:
                    result['module_status']='PROVIDER_MAPPING_UNRESOLVED'; return result
        else:
            scope_ok=_default_provider_scope(documents,root=i==0)
        if not scope_ok:
            result['module_status']='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'; return result
        if i>0:
            declared=_blocks(documents,'variable')
            if explicit_module_inputs:
                args={k:v for k,v in pending_call.items() if k not in ('source','providers','__is_block__','count','for_each')}
                if not set(args)<=set(declared) or len(args)>128:
                    result['module_status']='MODULE_INPUT_UNRESOLVED'; return result
                inputs={}
                for k,v in args.items():
                    value=parent_evaluate(v,parent_context)
                    if value is _MISSING or _var_value(declared[k],value) is _MISSING:
                        result['module_status']='MODULE_INPUT_UNRESOLVED'; return result
                    inputs[k]=value
                if any(_var_value(v,inputs.get(k,v.get('default',_MISSING))) is _MISSING or ('default' in v and _var_value(v,v['default']) is _MISSING) for k,v in declared.items()):
                    result['module_status']='MODULE_INPUT_UNRESOLVED'; return result
            elif any('default' not in v for v in declared.values()):
                result['module_status']='MODULE_INPUT_UNRESOLVED'; return result
        if i==len(names): break
        call=_blocks(documents,'module').get(names[i][0])
        if call is None:
            result['module_status']='MODULE_CALL_MISSING'; return result
        if explicit_module_inputs:
            if set(call)&({'depends_on','version','lifecycle','dynamic'} | (set() if explicit_repeated_modules else {'count','for_each'})):
                result['module_status']='MODULE_ARGUMENT_OR_META_UNSUPPORTED'; return result
            if not explicit_child_aliases:
                provider=_mapped_provider(call,available)
                if provider is None:
                    result['module_status']='PROVIDER_MAPPING_UNRESOLVED'; return result
                available={'aws'}  # legacy child default only
            mapped=mapped or 'providers' in call
            scope=[]
            resolve_root_documents(documents,inputs,_scope_export=scope)
            parent_evaluate=scope[0]; pending_call=call
            if explicit_repeated_modules:
                parent_context=_selected_iteration(call,names[i][1],parent_evaluate)
                if parent_context is None:
                    result['module_status']='MODULE_INSTANCE_UNRESOLVED'; return result
        elif set(call)-{'source','__is_block__'}:
            result['module_status']='MODULE_ARGUMENT_OR_META_UNSUPPORTED'; return result
        child=local_directory(directory,clean_value(call.get('source')))
        if child is None:
            result['module_status']='NONLOCAL_OR_INVALID_SOURCE'; return result
        directory=child
    if explicit_child_aliases:
        documents=_single_iam_provider_projection(documents,provider_bindings,allow_repetitions=explicit_repeated_iam)
        if documents is None:
            result['module_status']='IAM_RESOURCE_PROVIDER_SCOPE_UNRESOLVED'; return result
    if explicit_repeated_iam:
        projection=_selected_iam_projection(documents,principal,local,inputs,iteration_policies=explicit_iteration_policies)
        if projection is None:
            result['module_status']='IAM_RESOURCE_INSTANCE_UNRESOLVED'; return result
        original_local=local
        if check_repeated_selection_coverage:
            original_documents, original_principal = documents, principal
        documents,principal,local,normalized_instances=projection
    # Even an attachment or boundary not directly selected must not silently
    # switch provider or instance scope inside this narrow candidate profile.
    for d in documents:
        for r in resources_from_document(d):
            if r.id.startswith('aws_iam_') and any(k in r.attributes for k in _RESTRICTED):
                result['module_status']='IAM_RESOURCE_SCOPE_UNSUPPORTED'; return result
    # The instance projection contains only user-selected declarations. It is
    # never valid evidence that all policy candidates in the Module were selected.
    ev=compose_hcl_iam_policies(documents,principal,local,request_raw,overrides=inputs,
        check_selection_coverage=check_selection_coverage and not explicit_repeated_iam)
    if check_selection_coverage:
        if check_repeated_selection_coverage:
            result['selection_coverage'] = _repeated_selection_coverage(original_documents, original_principal, original_local, inputs, ev)
        elif explicit_repeated_iam:
            result['selection_coverage'] = coverage('UNKNOWN', {'SELECTED_INSTANCE_PROJECTION_NOT_COMPLETE'})
        else:
            result['selection_coverage'] = dict(ev['selection_coverage'],
                scope='SUBMITTED_SELECTED_LOCAL_MODULE_STANDALONE_DIRECT_POLICIES_ONLY')
    for k in ('principal_status','sensitivity_status','selected_grant_status','selected_identity_status','boundary_status','identity_documents'):
        result[k]=ev[k]
    if explicit_iteration_policies:
        result['iteration_policy_scope']='SELECTED_RESOURCE_CONTEXT_ONLY'
        for row, selection in zip(result['identity_documents'], original_local):
            if selection['policy'] in normalized_instances and row['document_status']=='NORMALIZED_LITERAL_CANDIDATE':
                row['document_status']='NORMALIZED_SELECTED_ITERATION_CANDIDATE'
    result['module_status']='REPEATED_LOCAL_SCOPE_CANDIDATE' if repeated else 'FIXED_LOCAL_SCOPE_CANDIDATE'
    if repeated: result['scope']='SELECTED_REPEATED_LOCAL_MODULE_ONLY'
    if explicit_repeated_iam:
        result['scope']='SELECTED_LOCAL_IAM_INSTANCES_ONLY'
        result['module_status']='SELECTED_LOCAL_IAM_INSTANCE_CANDIDATE'
    result['provider_scope']='EXPLICIT_CHILD_AWS_SLOT_CANDIDATE_NOT_ACCOUNT_MATCH' if explicit_child_aliases else ('EXPLICIT_DEFAULT_AWS_MAPPING_CANDIDATE_NOT_ACCOUNT_MATCH' if mapped else 'INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH')
    return result
