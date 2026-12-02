"""Explicit bounded direct declaration pairing, not policy evaluation or AWS authority."""
import re
from pathlib import PurePosixPath
from backend.aws.s3_authorization_evidence import PRINCIPAL
from backend.iac.iam_policy_composition import _plan_link_context, _POLICY_ARN
from backend.iac.iam_policy_evaluation import _bounded_json, MAX_PLAN
from backend.iac.plan_adapter import load_plan
from backend.iac.iam_hcl_policy import (_root_policy_sources, _selected_tfvars,
    _explicit_overrides, _ROOT, _RESTRICTED)
from backend.iac.iam_projection import project_iam_declarations
from backend.iac.terraform_parser import resources_from_document, clean_value, resolve_root_documents, _MISSING, _var_value, _MAX_COLLECTION
from backend.iac.local_modules import _blocks, local_directory
from backend.iac.iam_module_policy import (_INDEXED_IAM, _LEAF, _SEGMENT, _selected_iteration, _iam_instance_reference, _root_provider_candidates,
    _child_provider_names, _child_provider_bindings, _single_iam_provider_projection)
from backend.iac.upload_snapshot import validate_files, read_project_zip, select_project_root
from backend.iac.resource_address import resource_kind

from backend.iac.iam_cross_module_policy import (compose_root_child_iam_policy_zip,
    compose_child_input_iam_policy_zip, compose_multilevel_iam_policy_zip,
    _project_declaration_coverage, _literal_iteration)

CROSS_MODES = {'CROSS_MODULE', 'ROOT_CHILD_OUTPUT', 'CHILD_POLICY_INPUT'}
MODES = {'PLAN', 'HCL_ROOT', 'HCL_ZIP_ROOT', 'LOCAL_MODULE'} | CROSS_MODES
MAX_CROSS_PAIRS = 32


def _plan_pairs(raw, principal):
    doc = _bounded_json(raw, MAX_PLAN)
    _, _, snapshot = load_plan(raw)
    if doc.get('complete') is not True or doc.get('deferred_changes') or doc.get('action_invocations'):
        return None
    eligible, rows, changes, field, provider = _plan_link_context(doc, snapshot)
    arn, name, scope = field(principal, 'arn'), field(principal, 'name'), provider(principal)
    match = PRINCIPAL.fullmatch(arn) if isinstance(arn, str) else None
    if (match is None or scope is None or eligible.get(principal) != 'aws_iam_'+match[2]
            or name != arn.rsplit('/', 1)[-1]
            or sum(field(a, 'arn') == arn for a,k in eligible.items() if k == 'aws_iam_'+match[2]) != 1):
        return None
    kind = match[2]
    managed = {}
    for a, k in eligible.items():
        if k == 'aws_iam_policy':
            value = field(a, 'arn')
            m = _POLICY_ARN.fullmatch(value) if isinstance(value, str) else None
            if m and m[1] == match[1]:
                managed.setdefault(value, []).append(a)
    pairs = []
    for a, k in eligible.items():
        if k not in ('aws_iam_'+kind+'_policy', 'aws_iam_'+kind+'_policy_attachment'):
            continue
        if provider(a) != scope or field(a, kind) != name:
            continue
        if k.endswith('_attachment'):
            value = field(a, 'policy_arn')
            policies = managed.get(value, []) if isinstance(value, str) else []
            if len(policies) == 1 and provider(policies[0]) == scope:
                pairs.append((policies[0], a))
        else:
            pairs.append((a, None))
    return pairs


def _hcl_pairs(items, principal):
    docs, identity = _root_policy_sources([v for n,v in items if n.endswith('.tf')])
    overrides, _ = _selected_tfvars(next((v for n,v in items if n.endswith('.tfvars')), None), identity)
    _explicit_overrides(docs, overrides)
    return _document_pairs(docs, principal)


def _document_pairs(docs, principal):
    if not _ROOT.fullmatch(principal):
        return None
    resources = []
    for doc in docs:
        resources.extend(resources_from_document(doc))
        if len(resources) > 300:
            raise ValueError('Root declaration limit')
    index = {r.id:r for r in resources}
    if len(index) != len(resources):
        raise ValueError('Duplicate declaration')
    p = index.get(principal)
    if p is None or any(k in p.attributes for k in _RESTRICTED):
        return None
    rows = {r['address']:r for r in project_iam_declarations(resources, source='TERRAFORM_HCL', provenance=[])['resources']}
    if principal not in rows:
        return None
    kind = resource_kind(principal).rsplit('_',1)[-1]
    pairs = []
    for a, row in rows.items():
        if not _ROOT.fullmatch(a) or row['kind'] not in ('aws_iam_'+kind+'_policy', 'aws_iam_'+kind+'_policy_attachment'):
            continue
        links = row['relationship_candidates']
        if [x['target'] for x in links if x['field']==kind] != [principal]:
            continue
        if row['kind'].endswith('_attachment'):
            targets = [x['target'] for x in links if x['field']=='policy_arn']
            if len(targets)==1 and _ROOT.fullmatch(targets[0]) and resource_kind(targets[0])=='aws_iam_policy':
                pairs.append((targets[0], a))
        else:
            pairs.append((a,None))
    return pairs



def _instance_pairs(docs, principal, inputs):
    """Enumerate bounded local direct links using each declaration's own context."""
    scope = []
    resolve_root_documents([{k:d[k] for k in ('variable','locals') if k in d}
                            for d in docs], inputs, _scope_export=scope)
    evaluate = scope[0]
    declarations, instances = {}, {}
    for d in docs:
        for block in d.get('resource', []):
            for kind, labels in block.items():
                kind = clean_value(kind)
                if not isinstance(kind, str) or not kind.startswith('aws_iam_'):
                    continue
                for label, attrs in labels.items():
                    address = kind + '.' + clean_value(label)
                    if address in declarations or not _LEAF.fullmatch(address) or len(declarations) >= 300:
                        return None
                    declarations[address] = attrs
    for address, attrs in declarations.items():
        if 'count' in attrs and 'for_each' in attrs:
            return None
        if 'count' in attrs:
            n = evaluate(attrs['count'])
            if type(n) is not int or not 0 <= n <= _MAX_COLLECTION:
                return None
            suffixes = [f'[{i}]' for i in range(n)]
        elif 'for_each' in attrs:
            values = evaluate(attrs['for_each'])
            if type(values) is frozenset:
                values = {k:k for k in values}
            if (type(values) is not dict or len(values) > _MAX_COLLECTION or not all(
                    type(k) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', k, re.ASCII) for k in values)):
                return None
            suffixes = ['["'+k+'"]' for k in sorted(values)]
        else:
            suffixes = ['']
        if len(instances) + len(suffixes) > 300:
            return None
        for suffix in suffixes:
            ctx = _selected_iteration(attrs, suffix, evaluate)
            if ctx is None:
                return None
            instances[address+suffix] = (attrs, ctx)
    if principal not in instances:
        return None
    kind = principal.split('.', 1)[0].removeprefix('aws_iam_')
    if kind not in ('role', 'user'):
        return None
    inline = 'aws_iam_'+kind+'_policy'
    pairs = []
    for address, (attrs, ctx) in instances.items():
        k = address.split('.', 1)[0]
        if k not in (inline, inline+'_attachment'):
            continue
        ref = _iam_instance_reference(attrs.get(kind), ctx, kind, evaluate)
        if ref is None or ref[0] != principal:
            continue
        if k == inline:
            pairs.append((address, None))
        else:
            target = _iam_instance_reference(attrs.get('policy_arn'), ctx, 'policy_arn', evaluate)
            if target is not None and target[0] in instances:
                pairs.append((target[0], address))
    return pairs


def _module_pairs(entry, root, principal):
    """Selected local instance with bounded explicit arguments and direct links only."""
    match = _INDEXED_IAM.fullmatch(principal)
    if not match:
        return None
    prefix, leaf = match['prefix'], match['leaf']
    sources, _ = read_project_zip(entry)
    directory, _, _ = select_project_root(sources, root)
    visited = set()
    slots = pending = inputs = parent_evaluate = None
    parent_context = {}
    names = _SEGMENT.findall(prefix)
    for i in range(len(names) + 1):
        if directory in visited:
            return None
        visited.add(directory)
        files = [v for k, v in sorted(sources.items())
                 if str(PurePosixPath(k).parent) == directory and k.endswith('.tf')]
        if not files or len(files) > 50:
            return None
        if any(str(PurePosixPath(k).parent) == directory and
               (PurePosixPath(k).name in ('terraform.tfvars', 'terraform.tfvars.json') or
                k.endswith(('.auto.tfvars', '.auto.tfvars.json'))) for k in sources):
            return None
        docs, _ = _root_policy_sources(files)
        if i == 0:
            available = _root_provider_candidates(docs)
            if available is None:
                return None
            slots = {name: name for name in available}
        else:
            child_names = _child_provider_names(docs)
            slots = _child_provider_bindings(pending, slots, child_names) if child_names is not None else None
            if slots is None:
                return None
            declared = _blocks(docs, 'variable')
            args = {k:v for k,v in pending.items() if k not in ('source','providers','__is_block__','count','for_each')}
            if not set(args) <= set(declared) or len(args) > 128:
                return None
            inputs = {}
            for k,v in args.items():
                value = parent_evaluate(v, parent_context)
                if value is _MISSING or _var_value(declared[k], value) is _MISSING:
                    return None
                inputs[k] = value
            if any(_var_value(v, inputs.get(k, v.get('default', _MISSING))) is _MISSING
                   or ('default' in v and _var_value(v, v['default']) is _MISSING)
                   for k,v in declared.items()):
                return None
        if i == len(names):
            break
        pending = _blocks(docs, 'module').get(names[i][0])
        if pending is None or set(pending) & {'depends_on','version','lifecycle','dynamic'}:
            return None
        scope = []
        resolve_root_documents(docs, inputs, _scope_export=scope)
        parent_evaluate = scope[0]
        parent_context = _selected_iteration(pending, names[i][1], parent_evaluate)
        if parent_context is None:
            return None
        directory = local_directory(directory, clean_value(pending.get('source')))
        if directory is None:
            return None
    projected = _single_iam_provider_projection(docs, slots, allow_repetitions=True)
    if projected is None:
        return None
    pairs = _instance_pairs(projected, leaf, inputs)
    return None if pairs is None else [(prefix + p, prefix + a if a else None) for p, a in pairs]


def _cross_pairs(body, identity):
    """Reuse exact link checks across all three single-selection modes.

    Bounded declaration discovery is incomplete by design. No policy evaluation, guesses or arbitrary
    selection among multiple verified candidates. Per-request parse cache only.
    """
    mode, principal = body['mode'], body['principal_address']
    sources, _ = read_project_zip(body['project_file'])
    root, _, _ = select_project_root(sources, body['root'])
    # Per-request snapshot/cache shared by discovery and link validation.
    parsed = {}
    project = (sources, root, parsed)
    def load(directory):
        if directory not in parsed:
            items = [(k,v) for k,v in sorted(sources.items()) if str(PurePosixPath(k).parent) == directory]
            files = [v for k,v in items if k.endswith('.tf')]
            parsed[directory] = (_root_policy_sources(files)[0] if 0 < len(files) <= 50 and not any(
                PurePosixPath(k).name in ('terraform.tfvars','terraform.tfvars.json') or
                k.endswith(('.auto.tfvars','.auto.tfvars.json','.tf.json')) for k,v in items) else None)
        return parsed[directory]
    def literal(value):
        return _literal_iteration(value, clean_iteration=True)
    visited = {}
    coverage = _project_declaration_coverage(root, (), load, literal, visited=visited)
    if coverage['scanned_module_instance_count'] is None:
        return [], 'PROJECT_SCREENING_LIMIT'
    if coverage['unresolved_module_branch_count']:
        return [], 'MODULE_SCOPE_UNRESOLVED'
    prefix = principal.rsplit('.', 2)[0] + '.' if principal.startswith('module.') else ''
    kind = resource_kind(principal) + '_policy_attachment'
    principals, attachments, policies = set(), [], []
    total = 0
    for path, (_, resources, _) in sorted(visited.items()):
        scope = ''.join('module.'+name+'.' for name in path)
        for address, attrs in resources.items():
            k = resource_kind(address)
            if k not in (resource_kind(principal), kind, 'aws_iam_policy'):
                continue
            if k != 'aws_iam_policy' and scope != prefix:
                continue
            if k == 'aws_iam_policy' and ((mode == 'CHILD_POLICY_INPUT' and scope) or
                    (mode != 'CHILD_POLICY_INPUT' and (not scope or scope == prefix))):
                continue
            if 'count' in attrs and 'for_each' in attrs:
                return [], 'IAM_ITERATION_UNRESOLVED'
            if 'count' in attrs:
                n = literal(attrs['count'])
                suffixes = [f'[{i}]' for i in range(n)] if type(n) is int and 0 <= n <= 128 else None
            elif 'for_each' in attrs:
                keys = literal(attrs['for_each'])
                suffixes = ['["'+key+'"]' for key in sorted(keys)] if type(keys) is dict else None
            else:
                suffixes = ['']
            if suffixes is None:
                return [], 'IAM_ITERATION_UNRESOLVED'
            if total+len(suffixes)>300:
                return [], 'IAM_INSTANCE_LIMIT'
            total += len(suffixes)
            for suffix in suffixes:
                full = scope+address+suffix
                if len(full) > 1000 or resource_kind(full) != k:
                    return [], 'RESOURCE_ADDRESS_UNSUPPORTED'
                if k == kind:
                    attachments.append(full)
                elif k == 'aws_iam_policy':
                    policies.append(full)
                else:
                    principals.add(full)
    if principal not in principals:
        return None, 'PRINCIPAL_NOT_DISCOVERED'
    if len(attachments) * len(policies) > MAX_CROSS_PAIRS:
        return [], 'PAIR_SEARCH_LIMIT'
    evaluator = {'ROOT_CHILD_OUTPUT': compose_root_child_iam_policy_zip,
                 'CHILD_POLICY_INPUT': compose_child_input_iam_policy_zip,
                 'CROSS_MODULE': compose_multilevel_iam_policy_zip}[mode]
    options = dict(explicit_repeated_modules=True, explicit_provider_aliases=True,
                   explicit_repeated_iam=True, explicit_iteration_forwarding=True) if mode == 'CROSS_MODULE' else {}
    pairs = []
    for a in attachments:
        for p in policies:
            # Unsupported shapes are not passed to the strict evaluators.
            if mode == 'ROOT_CHILD_OUTPUT' and (prefix or not _LEAF.fullmatch(principal) or
                    not re.fullmatch(r'module\.[A-Za-z_][A-Za-z0-9_-]*\.aws_iam_policy\.[A-Za-z_][A-Za-z0-9_-]*', p) or not _LEAF.fullmatch(a)):
                continue
            if mode == 'CHILD_POLICY_INPUT' and (not re.fullmatch(r'module\.[A-Za-z_][A-Za-z0-9_-]*\.aws_iam_(role|user)\.[A-Za-z_][A-Za-z0-9_-]*', principal) or
                    not re.fullmatch(r'module\.[A-Za-z_][A-Za-z0-9_-]*\.aws_iam_(role|user)_policy_attachment\.[A-Za-z_][A-Za-z0-9_-]*', a) or not _LEAF.fullmatch(p)):
                continue
            if mode == 'CROSS_MODULE':
                # Existing evaluator only accepts distinct non-ancestor branches.
                producer = p.rsplit('.', 2)[0] + '.'
                if not prefix or producer.startswith(prefix) or prefix.startswith(producer):
                    continue
                left, right = _SEGMENT.findall(prefix), _SEGMENT.findall(producer)
                if not left or not right or max(len(left),len(right)) > 8:
                    continue
                divergence = next(((x,y) for x,y in zip(left,right) if x != y), None)
                if divergence is None or divergence[0][0] == divergence[1][0]:
                    continue
            result = evaluator(body['project_file'], principal, a, p, b'{}', root=root,
                               _link_project=project, **options)
            if result['module_status'] == 'LINK_VERIFIED_CANDIDATE':
                pairs.append((p,a))
                if len(pairs) > 1:
                    return [], 'AMBIGUOUS_LINKS'
    return pairs, 'VERIFIED_LINK_CANDIDATE' if pairs else 'NO_VERIFIED_LINK'


def suggest_iam_pairs(body, current_identity):
    if type(body) is not dict or type(body.get('mode')) is not str or body['mode'] not in MODES or body.get('input_identity') != current_identity:
        raise ValueError('Invalid pairing context or mode')
    mode, principal = body['mode'], body.get('principal_address')
    if not isinstance(principal,str) or len(principal)>1000 or (mode not in CROSS_MODES | {'LOCAL_MODULE'} and principal.startswith('module.')) or resource_kind(principal) not in ('aws_iam_role','aws_iam_user'):
        raise ValueError('Invalid principal address')
    common = {'mode','input_identity','principal_address'}
    reason = None
    if mode == 'PLAN' and set(body)==common|{'plan_file'}:
        [(name, raw)] = validate_files([body['plan_file']], allow_plan=True)
        if not name.endswith('.json'):
            raise ValueError('Expected Plan JSON')
        pairs = _plan_pairs(raw, principal)
    elif mode == 'HCL_ROOT' and set(body)==common|{'files'}:
        pairs = _hcl_pairs(validate_files(body['files'], allow_tfvars=True), principal)
    elif mode == 'HCL_ZIP_ROOT' and set(body)==common|{'project_file','root','tfvars'}:
        if type(body['root']) is not str or not 0<len(body['root'])<=240:
            raise ValueError('Explicit root required')
        sources, _ = read_project_zip(body['project_file'])
        selected = body['tfvars']
        root, _, items = select_project_root(sources, body['root'], selected)
        if any(str(PurePosixPath(k).parent)==root and (PurePosixPath(k).name=='terraform.tfvars' or k.endswith('.auto.tfvars')) and k!=selected for k in sources):
            raise ValueError('Unselected automatic tfvars')
        pairs = _hcl_pairs(items, principal)
    elif mode == 'LOCAL_MODULE' and set(body) == common | {'project_file','root'}:
        if type(body['root']) is not str or not 0 < len(body['root']) <= 240:
            raise ValueError('Explicit root required')
        pairs = _module_pairs(body['project_file'], body['root'], principal)
    elif mode in CROSS_MODES and set(body) == common | {'project_file','root'}:
        pairs, reason = _cross_pairs(body, current_identity)
    else:
        raise ValueError('Invalid pairing fields')
    # Never truncate or silently choose between duplicate policy attachments.
    status = 'PRINCIPAL_UNRESOLVED' if pairs is None else 'NO_DIRECT_CANDIDATES' if not pairs else 'DIRECT_LINK_CANDIDATES'
    if reason in {'PROJECT_SCREENING_LIMIT','MODULE_SCOPE_UNRESOLVED','IAM_ITERATION_UNRESOLVED',
                  'IAM_INSTANCE_LIMIT','RESOURCE_ADDRESS_UNSUPPORTED','PAIR_SEARCH_LIMIT','AMBIGUOUS_LINKS'}:
        status = 'MANUAL_SELECTION_REQUIRED'
    if pairs and (len(pairs)>8 or len({p for p,a in pairs})!=len(pairs)):
        status = 'MANUAL_SELECTION_REQUIRED'
    selections = [{'policy':p,'attachment':a} for p,a in sorted(pairs,key=lambda x:(x[0],x[1] or ''))] if status=='DIRECT_LINK_CANDIDATES' else []
    return {'schema':'cloudpath-iac-iam-pair-candidates-v1','mode':mode,'layer':'PLANNED',
            'principal_address':principal,'status':status,'selections':selections,
            'authorization_status':'NOT_EVALUATED','complete':False,'inventory_registration':'NOT_PERFORMED',
            **({'reason_code': reason} if reason is not None else {})}
