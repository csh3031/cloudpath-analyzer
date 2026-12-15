"""Bounded project-local module expansion; no filesystem or provider execution."""
import json
import re
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from backend.iac.dynamic_declaration import dynamic_spec
from backend.iac.iam_projection import IAM_IDENTITY_FIELDS, hcl_iam_relationship_slot
from backend.iac.managed_services import IDENTITY_FIELDS, LISTENER, RULE, has_hcl_dynamic, hcl_relationship_slot
from backend.iac.resource_address import ROOT_ADDRESS, ipv4_cidr_instance_suffix, parse_reference, resource_kind
from backend.iac.terraform_parser import (clean_value, resolve_root_documents, resources_from_document,
    _MISSING, _var_value, _IDENT, _MAX_COLLECTION, _bounded, _Unresolved, _scalar, _allowed_value, _reference_steps, _splat_tail, _Expression, _require, _matchkey_indices)
from backend.models.service_config import valid_forward_weight

_CALL_OUTPUT = re.compile(r'module\.([A-Za-z_][A-Za-z0-9_-]*)(.*)', re.ASCII)
_LOCAL_PATH = re.compile(r'local\.([A-Za-z_][A-Za-z0-9_-]*)(.*)', re.ASCII)
_VAR_PATH = re.compile(r'var\.([A-Za-z_][A-Za-z0-9_-]*)(.*)', re.ASCII)
_ITERATOR_PATH = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)\.(key|value)(.*)', re.ASCII)
_RESOURCE_ID = re.compile(r'(aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)(.*)', re.ASCII)
_MODULE_ORDER_REF = re.compile(r'\$\{\s*module\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}', re.ASCII)
_LOCAL_REF = re.compile(r'\$\{\s*(' + ROOT_ADDRESS + r')\.([A-Za-z_][A-Za-z0-9_]*)\s*\}', re.ASCII)
_UNKNOWN = '${cloudpath_unresolved.module_value}'
_ID_FIELDS = {'vpc_id','subnet_id','route_table_id','network_acl_id','security_group_id',
              'referenced_security_group_id','source_security_group_id','vpc_security_group_ids',
              'security_groups','subnet_ids','gateway_id','nat_gateway_id','network_interface_id','instance_id',
              'default_route_table_id','default_network_acl_id','transit_gateway_id','vpc_peering_connection_id'}

DYNAMIC_WARNING = 'Local Module dynamic declaration is unresolved'
REGION_WARNING = 'Declared AWS provider region input is unresolved'
DATA_WARNING = 'Provider data source requires supplied evidence'
S3_REGION_WARNING = 'Regional S3 Endpoint service differs from the declared AWS region'


@dataclass(frozen=True)
class _ManagedBlock:
    required: set
    optional: frozenset = frozenset()
    counts: range = range(1, 2)
    children: dict | None = None


_FORWARD = _ManagedBlock({'target_group'}, children={
    'target_group': _ManagedBlock({'arn', 'weight'}, counts=range(1, 6)),
})
_ACTION = _ManagedBlock({'type'}, frozenset({'order', 'target_group_arn'}), children={'forward': _FORWARD})
_MANAGED_DYNAMIC = {
    'aws_eks_cluster': {'vpc_config': _ManagedBlock({'subnet_ids'}, frozenset({
        'security_group_ids', 'endpoint_private_access', 'endpoint_public_access',
    }))},
    'aws_ecs_service': {
        'network_configuration': _ManagedBlock({'subnets', 'security_groups'}, frozenset({'assign_public_ip'})),
        'load_balancer': _ManagedBlock({'target_group_arn', 'container_name', 'container_port'}, counts=range(0, 6)),
    },
    **{kind: {'default_action': _ACTION} for kind in LISTENER},
    **{kind: {'action': _ACTION} for kind in RULE},
}


@dataclass(frozen=True)
class _Symbol:
    # Only created by exact, in-scope resource lookup. Never from literal input.
    reference: str


def _tree(value, *, placeholder=False, depth=0, budget=None):
    """Bound composite shape, including reused outputs, before copying."""
    if budget is None: budget = [2048]
    budget[0] -= 1
    if depth > 12 or budget[0] < 0: raise _Unresolved()
    if isinstance(value, _Symbol):
        return 'cloudpath-symbolic-id' if placeholder else value
    if type(value) is list:
        if len(value) > _MAX_COLLECTION: raise _Unresolved()
        return [_tree(v, placeholder=placeholder, depth=depth+1, budget=budget) for v in value]
    if type(value) is dict:
        if len(value) > _MAX_COLLECTION: raise _Unresolved()
        result = {}
        for k,v in value.items():
            key = _scalar(k)
            if type(key) is not str or key in result or key == '__is_block__': raise _Unresolved()
            result[key] = _tree(v, placeholder=placeholder, depth=depth+1, budget=budget)
        return result
    return _bounded(value)


def _has_symbol(value):
    if isinstance(value, _Symbol): return True
    if type(value) is dict: return any(_has_symbol(v) for v in value.values())
    if type(value) is list: return any(_has_symbol(v) for v in value)
    return False


def _typed_reference(value, kinds, identities):
    if isinstance(value, _Symbol) and any(
            resource_kind(parse_reference(value.reference, attribute=attr, wrapped_only=True)) in kinds
            for attr in identities):
        return value.reference
    return None


def _managed_dynamic_blocks(attrs, kind, resolve):
    """Materialize only supported service templates and preserve lexical scope."""
    emitted = 0

    def emit_blocks(raw, supported, path, context, *, within_template=False):
        nonlocal emitted
        templates = {}
        blocks = raw.get('dynamic', [])
        _require(type(blocks) is list and len(blocks) <= 16)
        for block in blocks:
            label, iterator, expression, body = dynamic_spec(block)
            _require(label in supported)
            templates.setdefault(label, []).append((iterator, expression, body))

        result = {}
        for label, spec in supported.items():
            static = raw.get(label, [])
            if label not in templates and (label not in raw or (not within_template and not has_hcl_dynamic(static))):
                continue
            _require(type(static) is list and len(static) <= spec.counts[-1])
            rows = [(row, context) for row in static]
            for iterator, expression, body in templates.get(label, ()):
                collection = resolve(expression, context)
                _require(type(collection) in (dict, list, frozenset) and len(rows) + len(collection) <= spec.counts[-1])
                if type(collection) is dict:
                    pairs = sorted(collection.items())
                elif type(collection) is list:
                    pairs = enumerate(collection)
                else:
                    pairs = ((value, value) for value in sorted(collection))
                for key, value in pairs:
                    rows.append((body, {**context, (iterator, 'key'): key, (iterator, 'value'): value}))
                emitted += len(collection)
            _require(len(rows) in spec.counts)
            result[label] = [materialize(row, spec, (*path, label, i), binding)
                             for i, (row, binding) in enumerate(rows)]
        return result

    def materialize(raw, spec, path, context):
        _require(type(raw) is dict)
        children = spec.children or {}
        fields = raw.keys() - {'__is_block__', 'dynamic'} - children.keys()
        _require(fields <= spec.required | spec.optional)
        row = emit_blocks(raw, children, path, context, within_template=True)
        for field in sorted(fields):
            slot = (*path, field)
            value = resolve(raw[field], context)
            relation = hcl_relationship_slot(kind, slot)
            if relation:
                kinds, identities, multiple = relation
                values = value if multiple else [value]
                _require(type(values) is list and (values or field not in spec.required))
                references = [_typed_reference(v, kinds, identities) for v in values]
                _require(None not in references)
                row[field] = references if multiple else references[0]
                continue
            if field == 'container_name':
                _require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,255}', value, re.ASCII))
            elif spec is _ACTION and field == 'type':
                _require(value == 'forward')
            elif spec is _ACTION and field == 'order':
                _require(type(value) is int and 1 <= value <= 50000)
            elif field == 'weight':
                _require(valid_forward_weight(value))
            else:
                _require(_allowed_value(kind, slot, value))
            row[field] = value
        _require(spec.required <= row.keys())
        if spec is _ACTION:
            _require('target_group_arn' in row or 'forward' in row)
        return row

    try:
        _require(not {'count', 'for_each'} & attrs.keys())
        replacement = emit_blocks(attrs, _MANAGED_DYNAMIC.get(kind, {}), (), {})
        _require(bool(replacement) and not has_hcl_dynamic({k: v for k, v in attrs.items()
                                                           if k != 'dynamic' and k not in replacement}))
    except _Unresolved:
        return None
    return replacement, emitted


def _input_tree(spec, value):
    # Surrogates are only for type checking and are never emitted as IDs.
    try: candidate = _tree(value, placeholder=True)
    except _Unresolved: return False
    converted = _var_value(spec, candidate)
    return (converted is not _MISSING and converted == candidate and
            not (_has_symbol(value) and re.search(r'\boptional\s*\(', str(spec.get('type','')))) and
            ('default' not in spec or _var_value(spec, spec['default']) is not _MISSING))


def local_directory(parent, raw):
    """Resolve a literal relative source only within the virtual archive namespace."""
    if type(raw) is not str or not raw.startswith(('./','../')) or len(raw) > 240 or not re.fullmatch(r'[A-Za-z0-9_./-]+',raw,re.ASCII) or '//' in raw:
        return None
    parts = [] if parent == '.' else parent.split('/')
    for part in raw.split('/'):
        if part in ('','.'): continue
        if part == '..':
            if not parts: return None
            parts.pop()
        else: parts.append(part)
    return '/'.join(parts) or '.'


def _blocks(docs, kind):
    result = {}
    for doc in docs:
        for block in doc.get(kind, []):
            if not isinstance(block,dict): raise ValueError('Invalid Module block')
            for k,v in block.items():
                if k == '__is_block__': continue
                k = clean_value(k)
                if not isinstance(k,str) or not _IDENT.fullmatch(k) or k in result or not isinstance(v,dict):
                    raise ValueError('Invalid or duplicate Module declaration')
                result[k] = v
    return result



def _empty_declaration(child, spec):
    """Narrow static declaration subset, not Terraform/provider validation.

    No synthetic instance is evaluated. Nonliteral arguments and unmodeled
    declarations remain pending. The recursive audit checks nested sources separately.
    """
    reserved = {'source','version','providers','count','for_each','depends_on','lifecycle','locals'}
    try:
        defs = _blocks(child, 'variable')
        outputs = _blocks(child, 'output')
    except ValueError:
        return 'Empty local Module duplicate or invalid declaration'
    args = {k:v for k,v in spec.items() if k not in ('source','__is_block__','count','for_each')}
    if set(args) - set(defs) or set(defs) & reserved:
        return 'Empty local Module undeclared or reserved input'
    if any(name not in args and 'default' not in d for name,d in defs.items()):
        return 'Empty local Module required input missing'
    if any(set(d)-{'variable','output','__is_block__'} for d in child):
        return 'Empty local Module declaration validation pending'
    # Only literal trees and exact supported non-sensitive type constraints.
    # An iteration-dependent argument cannot be validated without an instance.
    for name,d in defs.items():
        if ('description' in d and type(_scalar(d['description'])) is not str or
            'default' in d and _var_value(d,d['default']) is _MISSING or
            _var_value(d,args.get(name,d.get('default',_MISSING))) is _MISSING):
            return 'Empty local Module declaration validation pending'
    for d in outputs.values():
        if (set(d)-{'value','description','sensitive','__is_block__'} or
            'value' not in d or d.get('sensitive',False) is not False or
            'description' in d and type(_scalar(d['description'])) is not str):
            return 'Empty local Module declaration validation pending'
        try: _bounded(d['value'])
        except _Unresolved: return 'Empty local Module declaration validation pending'
    return None


def _audit_empty_tree(child, spec, directory, ancestors, get_docs, budget):
    """Check inactive declarations without invoking any resource or Module instance.

    Resource labels are structurally checked, but provider schema and resource
    expressions remain unverified. Only a resource-free static tree qualifies.
    The budget counts declaration visits, including repeated uses of a source.
    """
    pending = 'Empty local Module declaration validation pending'
    if len(ancestors) > 8:
        return {pending, 'Empty local Module declaration depth limit'}
    if budget[0] <= 0:
        return {pending, 'Empty local Module declaration work limit'}
    budget[0] -= 1
    if not child or any(type(d) is not dict for d in child):
        return {pending, 'Empty local Module invalid source declaration'}
    issues = set()
    for doc in child:
        for kind in ('variable','output','module'):
            if kind in doc and (type(doc[kind]) is not list or not doc[kind] or any(
                    type(b) is not dict or not (set(b)-{'__is_block__'}) for b in doc[kind])):
                issues.update((pending, 'Empty local Module duplicate or invalid declaration'))
    # Only remove declarations that this audit handles independently.
    static_docs = [{k:v for k,v in d.items() if k not in ('module','resource')} for d in child]
    try:
        issue = _empty_declaration(static_docs, spec)
    except (TypeError, AttributeError):
        issue = 'Empty local Module duplicate or invalid declaration'
    if issue:
        issues.update((pending, issue))
    # Resource declarations are not expanded, even hypothetically. Validate
    # their identity/shape only, not the AWS provider schema or expressions.
    seen = set()
    try:
        declared_vars=set(_blocks(child,'variable'))
        declared_locals={clean_value(k) for doc in child for block in doc.get('locals',[]) for k in block if k!='__is_block__'}
    except (ValueError,TypeError,AttributeError):
        declared_vars=declared_locals=None
        issues.add(pending)
    for doc in child:
        if 'resource' not in doc:
            continue
        issues.update((pending, 'Empty local Module resource schema validation pending'))
        blocks = doc['resource']
        if type(blocks) is not list or not blocks:
            issues.add('Empty local Module invalid resource declaration')
            continue
        for block in blocks:
            if type(block) is not dict or not (set(block)-{'__is_block__'}):
                issues.add('Empty local Module invalid resource declaration')
                continue
            for raw_type, instances in block.items():
                if raw_type == '__is_block__': continue
                typ = clean_value(raw_type)
                if type(typ) is not str or not _IDENT.fullmatch(typ) or type(instances) is not dict or not (set(instances)-{'__is_block__'}):
                    issues.add('Empty local Module invalid resource declaration')
                    continue
                for raw_name, attrs in instances.items():
                    if raw_name == '__is_block__': continue
                    name = clean_value(raw_name)
                    if type(name) is not str or not _IDENT.fullmatch(name) or type(attrs) is not dict:
                        issues.add('Empty local Module invalid resource declaration')
                        continue
                    if (typ,name) in seen:
                        issues.add('Empty local Module duplicate resource declaration')
                    seen.add((typ,name))
                    if 'count' in attrs and 'for_each' in attrs:
                        issues.add('Empty local Module conflicting resource repetition')
                    from backend.iac.dynamic_declaration import inspect_inactive_resource
                    for finding in inspect_inactive_resource(attrs, declared_variables=declared_vars, declared_locals=declared_locals):
                        issues.add('Empty local Module resource declaration: '+finding)
    seen_data=set()
    for doc in child:
        if 'data' not in doc: continue
        issues.update((pending,'Empty local Module data source lookup not performed'))
        from backend.iac.provider_binding_evidence import _labels, _reference
        from backend.iac.dynamic_declaration import inspect_inactive_resource
        try:
            if not doc['data']: raise ValueError('Empty declaration')
            for typ,instances in _labels(doc['data']):
                for name,attrs in _labels([instances]):
                    if (typ,name) in seen_data:
                        issues.add('Empty local Module duplicate data declaration')
                    seen_data.add((typ,name))
                    if not typ.startswith('aws_'):
                        issues.add('Empty local Module non-AWS data source unsupported')
                    if 'provider' in attrs and _reference(attrs['provider']) is None:
                        issues.add('Empty local Module data provider binding unresolved')
                    for finding in inspect_inactive_resource(attrs, declared_variables=declared_vars, declared_locals=declared_locals):
                        issues.add('Empty local Module data declaration: '+finding)
        except (ValueError,TypeError,AttributeError):
            issues.add('Empty local Module invalid data declaration')
    try:
        nested = _blocks(child, 'module')
    except (ValueError, TypeError, AttributeError):
        return issues | {pending, 'Empty local Module duplicate or invalid declaration'}
    if len(nested) > 64:
        return issues | {pending, 'Empty local Module declaration work limit'}
    for name, call in sorted(nested.items()):
        if budget[0] <= 0:
            issues.update((pending, 'Empty local Module declaration work limit'))
            break
        path = local_directory(directory, clean_value(call.get('source')))
        if path is None:
            issues.update((pending, 'Remote or non-local Module is unsupported in V1; no download'))
            continue
        if path == directory or path in ancestors:
            issues.update((pending, 'Local Module source cycle'))
            continue
        if any(k in call for k in ('providers','depends_on','version','lifecycle')):
            issues.update((pending, 'Unsupported local Module meta-arguments'))
            continue
        # Inactive descendants still require valid declarations. Restrict
        # repetition to literal bounded shapes; never invent count/each values.
        if 'count' in call:
            n = call['count']
            if 'for_each' in call or type(n) is not int or not 0 <= n <= _MAX_COLLECTION:
                issues.update((pending, 'Unresolved local Module repetition'))
                continue
        if 'for_each' in call:
            try: mapping = _bounded(call['for_each'])
            except _Unresolved: mapping = _MISSING
            if type(mapping) is not dict or not all(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', k, re.ASCII) for k in mapping):
                issues.update((pending, 'Unresolved local Module repetition'))
                continue
        if len(ancestors) >= 8:
            issues.update((pending, 'Empty local Module declaration depth limit'))
            continue
        docs = get_docs(path)
        if docs is None:
            issues.update((pending, 'Local Module source missing from ZIP'))
            continue
        issues.update(_audit_empty_tree(docs, call, path, (*ancestors,directory), get_docs, budget))
    return issues


def _ordering_reference_count(value, declarations, caller):
    """Recognize bounded references to other declared local calls for topology."""
    if type(value) is not list or not 0 < len(value) <= 64:
        return None
    targets = set()
    for reference in value:
        match = _MODULE_ORDER_REF.fullmatch(reference) if type(reference) is str and len(reference) <= 256 else None
        if match is None:
            return None
        name = match[1]
        target = declarations.get(name)
        if name == caller or name in targets or target is None or 'depends_on' in target:
            return None
        targets.add(name)
    return len(targets)


def expand_project_modules(root_docs, overrides, sources, root, parse, *, context_evidence=None,
                           resolve_s3_policy_inputs=False):
    """Return candidate scoped resources and fixed-code warnings. Session qualification is performed separately.

    Root overrides are explicit; child tfvars are never read. Fixed and bounded repeated calls use separate scopes. Direct symbolic ID trees and non-sensitive bounded literal input values are supported.
    """
    resources, warnings, calls, count = [], set(), [], [0]
    loaded = {}
    total_bytes = [0]
    tree_work = [50000]
    empty_work = [64]  # inactive declaration visits, independently bounded
    def get_docs(directory):
        if directory not in loaded:
            names = sorted(k for k in sources if str(PurePosixPath(k).parent) == directory and k.endswith('.tf'))
            if not names: return None
            if len(names) > 50: raise ValueError('Module source file limit: 50')
            loaded[directory] = [parse(k, sources[k]) for k in names]
        return loaded[directory]
    # Only a fully proven, single declared context can normalize Module remaps.
    # On failure leave the existing restriction path and raw documents intact.
    from backend.iac.explicit_hcl_context import project_declared_aws_region
    root_docs, provider_region, region_unresolved = project_declared_aws_region(root_docs, overrides)
    if region_unresolved:
        warnings.add(REGION_WARNING)
    if context_evidence is not None:
        from backend.iac.explicit_hcl_context import project_single_module_context
        projected, children, evidence = project_single_module_context(root_docs, root, get_docs)
        if projected is not None:
            root_docs = projected
            loaded.update(children)
            context_evidence.update(evidence)
    def visit(docs, prefix, directory, chain, inputs, symbols):
        if len(chain) > 8: raise ValueError('Local Module depth limit: 8')
        if len(calls) > 64: raise ValueError('Local Module call limit: 64')
        scope, inactive_findings = [], []
        association_subnet_keys = {
            name: tuple(mapping) for name, mapping in symbols.items()
            if type(mapping) is dict and mapping and all(
                isinstance(value, _Symbol) and resource_kind(
                    parse_reference(value.reference, attribute='id', wrapped_only=True)) == 'aws_subnet'
                for value in mapping.values())
        }
        resolved, n = resolve_root_documents(
            docs, inputs, expand_repetitions=True, _scope_export=scope, _inactive_export=inactive_findings,
            _association_subnet_keys=association_subnet_keys)
        warnings.update('Inactive resource declaration: '+x for x in inactive_findings)
        count[0] += n
        evaluate = scope[0]
        own = [r for d in resolved for r in resources_from_document(d)]
        own_ids = {r.id for r in own}
        # resolve_root_documents has already validated duplicate local names.
        local_defs = {clean_value(k):v for d in docs for b in d.get('locals', [])
                      for k,v in b.items() if k != '__is_block__'}
        local_cache, local_active = {}, set()
        resource_counts = {}
        subnet_id_maps = {}
        for doc in docs:
            for block in doc.get('resource', []):
                for typ, instances in block.items():
                    for name, spec in instances.items():
                        if not isinstance(spec, dict):
                            continue
                        resource_type = clean_value(typ)
                        address = resource_type + '.' + clean_value(name)
                        if 'count' in spec and 'for_each' not in spec:
                            n = evaluate(spec['count'])
                            if type(n) is int and 0 < n <= _MAX_COLLECTION:
                                if address not in own_ids and all(address+f'[{i}]' in own_ids for i in range(n)):
                                    resource_counts[address] = n
                        if resource_type != 'aws_subnet' or 'count' in spec or 'for_each' not in spec:
                            continue
                        mapping = evaluate(spec['for_each'])
                        if type(mapping) is not dict or not 0 < len(mapping) <= _MAX_COLLECTION:
                            continue
                        suffixes = {key: ipv4_cidr_instance_suffix(key) for key in mapping}
                        if not any(suffixes.values()):
                            continue
                        warnings.add('CIDR-keyed subnets are restricted to topology comparison')
                        if address in own_ids or not all(suffix and address+suffix in own_ids for suffix in suffixes.values()):
                            continue
                        # Keep only opaque IDs backed by exact in-scope instance addresses.
                        subnet_id_maps[address] = {
                            key: {'id': _Symbol('${'+prefix+address+suffix+'.id}')}
                            for key, suffix in suffixes.items()
                        }
        declarations = _blocks(docs,'module')
        done, active, plans = {}, set(), {}
        if any(d.get('data') for d in docs):
            warnings.add(DATA_WARNING)
        if any(d.get(k) for d in docs for k in ('data','moved','removed','import','ephemeral','check','action')):
            warnings.add('Unsupported block in local Module project')
        # A child provider declaration or alias can change account/region and
        # must never inherit the root's modeled network identity silently.
        provider_blocks = [{clean_value(k):clean_value(v) for k,v in b.items()} if isinstance(b,dict) else b for d in docs for b in d.get('provider', [])]
        if provider_blocks and (prefix or len(provider_blocks)!=1 or any(
            not isinstance(b,dict) or set(b)-{'aws','__is_block__'} or
            not isinstance(b.get('aws'),dict) or set(b['aws'])-{'region','__is_block__'} or
            ('region' in b['aws'] and not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',str(clean_value(b['aws']['region'])),re.ASCII))
            for b in provider_blocks)):
            warnings.add('Unmodeled local Module provider configuration')
        provider_requirements_seen = False
        for d in docs:
            for t in d.get('terraform', []):
                # Only standard AWS provider declaration and required_version
                # are accepted for this qualification, not alternative sources.
                if not isinstance(t,dict) or set(t)-{'required_providers','required_version','__is_block__'}:
                    warnings.add('Unmodeled Terraform settings in local Module project'); continue
                required = t.get('required_providers', [])
                if not isinstance(required,list):
                    warnings.add('Unmodeled local Module provider requirements'); continue
                for b in required:
                    aws = b.get('aws') if isinstance(b,dict) else None
                    if provider_requirements_seen or not isinstance(aws,dict) or set(b)-{'aws','__is_block__'} or set(aws)-{'source','version','__is_block__'} or clean_value(aws.get('source')) not in ('hashicorp/aws','registry.terraform.io/hashicorp/aws'):
                        warnings.add('Unmodeled local Module provider requirements')
                    provider_requirements_seen = True
        def suffix(key):
            if type(key) is int and 0 <= key < _MAX_COLLECTION: return f'[{key}]'
            if type(key) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key, re.ASCII): return '["'+key+'"]'
            return None
        def plan(name):
            if name in plans: return plans[name]
            spec = declarations.get(name)
            if spec is None: return None
            choices = {'': {}}
            if local_directory(directory, clean_value(spec.get('source'))) is None:
                warnings.add('Remote or non-local Module is unsupported in V1; no download')
            if 'count' in spec or 'for_each' in spec:
                choices = {}
                known = False
                if 'count' in spec and 'for_each' not in spec:
                    n = evaluate(spec['count'])
                    if type(n) is int and 0 <= n <= _MAX_COLLECTION:
                        known = True
                        choices = {suffix(i): {('count','index'):i} for i in range(n)}
                elif 'for_each' in spec and 'count' not in spec:
                    mapping = evaluate(spec['for_each'])
                    if mapping is _MISSING:
                        # A lookup of this call's own outputs while evaluating
                        # the map must see no available instance.
                        plans[name] = {}
                        mapping = direct(spec['for_each'])
                    if type(mapping) is frozenset: mapping = {v:v for v in mapping}
                    if type(mapping) is dict and all(suffix(k) is not None for k in mapping):
                        known = True
                        choices = {suffix(k): {('each','key'):k, ('each','value'):mapping[k]} for k in sorted(mapping)}
                if not known:
                    warnings.add('Unresolved local Module repetition')
                    if len(calls) >= 64: raise ValueError('Local Module call limit: 64')
                    calls.append({'address':prefix+'module.'+name,'status':'UNRESOLVED'})
                elif not choices:
                    # Zero instances do not resolve any output or bypass source validation.
                    path = local_directory(directory, clean_value(spec.get('source')))
                    if (path is None or path == directory or path in chain or
                        any(k in spec for k in ('providers','depends_on','version')) or get_docs(path) is None):
                        warnings.add('Unsupported empty local Module declaration')
                    else:
                        warnings.update(_audit_empty_tree(get_docs(path), spec, path,
                            (*chain,directory), get_docs, empty_work))
                        if len(calls) >= 64: raise ValueError('Local Module call limit: 64')
                        calls.append({'address':prefix+'module.'+name,'status':'EXPANDED_TOPOLOGY_CANDIDATE'})
            plans[name] = choices
            return choices
        def select(value, steps, context, depth=0):
            # Full splat takes the remaining traversal. Legacy splat takes
            # consecutive attributes, then applies indexing to the projected list.
            if depth > 12: return _MISSING
            for i, (kind, index) in enumerate(steps):
                if kind in ('splat', 'legacy_splat'):
                    if type(value) is not list or len(value) > _MAX_COLLECTION or (not value and kind == 'splat'):
                        return _MISSING
                    tree_work[0] -= len(value)
                    if tree_work[0] < 0: raise ValueError('Local Module composite work limit')
                    element_steps, remaining = _splat_tail(steps[i:])
                    try: projected = _tree([select(v, element_steps, context, depth+1) for v in value])
                    except _Unresolved: return _MISSING
                    return select(projected, remaining, context, depth+1)
                if kind == 'index':
                    raw_index='${'+index+'}'
                    index=evaluate(raw_index,context)
                    if index is _MISSING: index=direct(raw_index,context,depth+1)
                if type(value) is dict and type(index) is str and index in value:
                    value = value[index]
                elif kind == 'index' and type(value) is list and type(index) is int and 0 <= index < len(value):
                    value = value[index]
                else: return _MISSING
            return value
        def resource_value(address, steps, context):
            if not steps:
                return subnet_id_maps.get(address, _MISSING)
            selected = ''
            if steps and steps[0][0] in ('splat', 'legacy_splat'):
                n = resource_counts.get(address)
                if n is None: return _MISSING
                element_steps, remaining = _splat_tail(steps)
                try: projected = _tree([resource_value(address,[('index',str(i)),*element_steps],context) for i in range(n)])
                except _Unresolved: return _MISSING
                return select(projected, remaining, context)
            if steps and steps[0][0] == 'index':
                key = evaluate('${'+steps[0][1]+'}',context)
                selected = suffix(key)
                if selected is None and type(key) is str and key in subnet_id_maps.get(address, {}):
                    selected = ipv4_cidr_instance_suffix(key)
                steps = steps[1:]
            if selected is not None and address+selected in own_ids and len(steps)==1 and steps[0][0]=='attr':
                attribute = steps[0][1]
                kind = address.split('.', 1)[0]
                if (attribute in ('id','default_route_table_id','default_network_acl_id')
                        or attribute in IDENTITY_FIELDS.get(kind, ()) or attribute in IAM_IDENTITY_FIELDS.get(kind, ())):
                    return _Symbol('${'+prefix+address+selected+'.'+attribute+'}')
            return _MISSING
        def module_value(name, steps, context):
            selected = ''
            if steps and steps[0][0] in ('splat', 'legacy_splat'):
                spec = declarations.get(name,{})
                choices = plan(name)
                if 'count' not in spec or 'for_each' in spec or not choices or not all(f'[{i}]' in choices for i in range(len(choices))):
                    return _MISSING
                tree_work[0] -= len(choices)
                if tree_work[0] < 0: raise ValueError('Local Module composite work limit')
                element_steps, remaining = _splat_tail(steps)
                try: projected = _tree([module_value(name,[('index',str(i)),*element_steps],context) for i in range(len(choices))])
                except _Unresolved: return _MISSING
                return select(projected, remaining, context)
            if steps and steps[0][0] == 'index':
                selected = suffix(evaluate('${'+steps[0][1]+'}',context)); steps = steps[1:]
            if selected is not None and steps and steps[0][0] == 'attr':
                return select(invoke(name,selected).get(steps[0][1],_MISSING),steps[1:],context)
            return _MISSING
        def local_value(name, steps, context, depth):
            if name not in local_defs or name in local_active or len(local_active) >= 12:
                return _MISSING
            if name not in local_cache:
                local_active.add(name)
                try:
                    # Locals are evaluated in declaration scope, not in the
                    # resource/module instance's count/each context.
                    value = direct(local_defs[name], None, depth+1)
                    local_cache[name] = _tree(value) if value is not _MISSING else _MISSING
                finally:
                    local_active.remove(name)
            return select(local_cache[name], steps, context, depth)

        def spelling(tokens):
            text=''.join((' ' if i and (tokens[i-1][0]!=3 and t[0]!=3 or tokens[i-1][1] in ('+','-') or t[1] in ('+','-')) else '')+t[1] for i,t in enumerate(tokens))
            _require(_Expression(text,lambda *_: _MISSING).tokens==tokens)
            return text

        def structural_shape(value):
            # Exact branch compatibility, without comparing runtime ID values.
            # Lists are tuples here; unequal lengths, different object fields,
            # and implicit coercion are not certified by this evaluator.
            if isinstance(value, _Symbol): return _Symbol
            if type(value) is list: return (list, tuple(structural_shape(x) for x in value))
            if type(value) is dict: return (dict, tuple((k, structural_shape(value[k])) for k in sorted(value)))
            _require(type(value) in (str, int, bool))
            return type(value)

        def structural_expression(tokens, resolve, context, depth):
            """Closed conditional/composite syntax, preserving opaque references.

            Both arms must resolve and agree structurally. No lazy suppression,
            ID comparison, coercion or unknown-to-null conversion. `resolve`
            uses the current lexical scope, including comprehension bindings.
            """
            _require(bool(tokens) and depth <= 12)
            tree_work[0] -= 1
            if tree_work[0] < 0: raise ValueError('Local Module composite work limit')
            pairs = {'(': ')', '[': ']', '{': '}'}
            stack, question, colon, nested = [], None, None, 0
            end = None
            for i, (kind, tok) in enumerate(tokens):
                if kind != 3: continue
                if tok in pairs: stack.append(pairs[tok]); continue
                if tok in pairs.values():
                    _require(bool(stack) and stack.pop() == tok)
                    if not stack and end is None: end = i
                    continue
                if stack: continue
                if tok == '?':
                    if question is None: question = i
                    else: nested += 1
                elif tok == ':' and question is not None:
                    if nested: nested -= 1
                    elif colon is None: colon = i; break
            if question is not None:
                _require(colon is not None and 0 < question < colon < len(tokens)-1)
                flag = resolve(tokens[:question])
                _require(type(flag) is bool)
                yes, no = _tree(resolve(tokens[question+1:colon])), _tree(resolve(tokens[colon+1:]))
                _require(structural_shape(yes) == structural_shape(no))
                return yes if flag else no
            _require(not stack)
            if tokens[0] not in ((3, '('), (3, '['), (3, '{')): return _MISSING
            _require(end is not None)
            opening = tokens[0][1]
            body = tokens[1:end]
            if opening == '(':
                value = _tree(resolve(body))
            else:
                # For-expressions use the pre-existing dedicated evaluator.
                if body and body[0] == (0, 'for'): return _MISSING
                parser = _Expression(spelling(tokens[:end+1]), lambda *_: _MISSING)
                parser.take(opening)
                closing = pairs[opening]
                value = [] if opening == '[' else {}
                while not parser.peek(closing):
                    _require(len(value) < _MAX_COLLECTION)
                    if opening == '{':
                        kind, key = parser.take()
                        _require(kind in (0,2))
                        key = _scalar(key)
                        _require(type(key) is str and key not in value and key != '__is_block__')
                        _require(parser.take() in ((3,'='),(3,':')))
                    part = parser.segment({(3,','),(3,closing)})
                    item = _tree(resolve(part))
                    if opening == '[': value.append(item)
                    else: value[key] = item
                    if not parser.peek(','): break
                    parser.take(',')
                parser.take(closing)
                _require(parser.i == len(parser.tokens))
            steps = _reference_steps(spelling(tokens[end+1:]))
            return _tree(select(_tree(value), steps, context, depth))

        def symbolic_function(expr, context, depth):
            # Closed, structural functions only. Never interpret a symbolic ID
            # as its unknown runtime string, compare IDs, or coerce types.
            parser = _Expression(expr, lambda *_: _MISSING)
            kind,name = parser.take()
            _require(kind==0 and name in {'concat','merge','lookup','keys','values','length','reverse','flatten','slice','chunklist','element','zipmap','matchkeys'})
            parser.take('(')
            args=[]
            if not parser.peek(')'):
                while True:
                    _require(len(args)<16)
                    tokens=parser.segment({(3,','),(3,')')})
                    _require(bool(tokens))
                    args.append(_tree(direct('${'+spelling(tokens)+'}',context,depth+1)))
                    if not parser.peek(','): break
                    parser.take(',')
                    if parser.peek(')'): break
            parser.take(')')
            steps=_reference_steps(spelling(parser.tokens[parser.i:]))
            def kind_of(value):
                return str if isinstance(value,_Symbol) else type(value)
            if name=='concat':
                _require(len(args)>=1 and all(type(x) is list for x in args))
                value=[item for arg in args for item in arg]
                _require(len(value)<=_MAX_COLLECTION and len({kind_of(x) for x in value})<=1)
                # Nested collection element unification is not modeled.
                _require(all(kind_of(x) in (str,int,bool) for x in value))
            elif name=='reverse':
                _require(len(args)==1 and type(args[0]) is list)
                _require(len({kind_of(x) for x in args[0]})<=1 and all(kind_of(x) in (str,int,bool) for x in args[0]))
                value=list(reversed(args[0]))
            elif name in ('flatten','slice','chunklist','element','zipmap'):
                # Shape-only operations may carry opaque symbolic references,
                # but never compare, stringify or use them as keys/indices.
                _require(len(args)=={'flatten':1,'slice':3,'chunklist':2,'element':2,'zipmap':2}[name]
                         and type(args[0]) is list)
                items=args[0]
                if name=='flatten':
                    value=[]
                    def visit(seq):
                        for item in seq:
                            if type(item) is list: visit(item)
                            else:
                                _require(type(item) is not frozenset and len(value)<_MAX_COLLECTION)
                                value.append(item)
                    visit(items)
                elif name=='slice':
                    start,end=args[1:]
                    _require(type(start) is int and type(end) is int and 0<=start<=end<=len(items))
                    value=items[start:end]
                elif name=='chunklist':
                    size=args[1]
                    _require(type(size) is int and size>0 and len({kind_of(x) for x in items})<=1
                             and all(kind_of(x) in (str,int,bool) for x in items))
                    value=[items[i:i+size] for i in range(0,len(items),size)]
                elif name=='element':
                    index=args[1]
                    _require(type(index) is int and index>=0 and bool(items))
                    value=items[index%len(items)]
                else:
                    values=args[1]
                    _require(type(values) is list and len(items)==len(values)
                             and all(type(k) is str and k!='__is_block__' for k in items)
                             and all(kind_of(v) in (str,int,bool) for v in values)
                             and len({kind_of(v) for v in values})<=1)
                    value=dict(zip(items,values))
            elif name=='matchkeys':
                _require(len(args)==3 and type(args[0]) is list and type(args[1]) is list
                         and len(args[0])==len(args[1]))
                values,keys,search=args
                _require(all(kind_of(v) in (str,int,bool) for v in values)
                         and len({kind_of(v) for v in values})<=1
                         and len({isinstance(v,_Symbol) for v in values})<=1)
                value=[values[i] for i in _matchkey_indices(keys,search)]
            elif name=='merge':
                _require(len(args)>=1 and all(type(x) is dict for x in args))
                value={}
                for arg in args: value.update(arg)
            elif name=='lookup':
                _require(len(args)==3 and type(args[0]) is dict and type(args[1]) is str)
                mapping,key,default=args
                _require(kind_of(default) in (str,int,bool) and all(kind_of(v) is kind_of(default) for v in mapping.values()))
                # Mixing runtime ID strings with literals would risk changing
                # the evaluator's identity contract. Require all symbolic or all literal.
                _require(all(isinstance(v,_Symbol)==isinstance(default,_Symbol) for v in mapping.values()))
                value=mapping.get(key,default)
            elif name in ('keys','values'):
                _require(len(args)==1 and type(args[0]) is dict)
                value=sorted(args[0]) if name=='keys' else [args[0][k] for k in sorted(args[0])]
                if name=='values':
                    _require(len({kind_of(x) for x in value})<=1 and all(kind_of(x) in (str,int,bool) for x in value))
            else:
                _require(len(args)==1 and type(args[0]) in (list,dict,frozenset))
                value=len(args[0])
            return _tree(select(_tree(value),steps,context,depth))

        def symbolic_for(expr, context, depth, outer_bindings=None):
            """Bounded nested projection with lexical bindings and literal indices.

            Never coerce symbolic IDs into strings or arithmetic operands. Empty
            sources, grouping, and shadowed bindings remain unsupported.
            """
            _require(depth <= 12)
            outer_bindings = {} if outer_bindings is None else outer_bindings
            parser = _Expression(expr, lambda *_: _MISSING)
            opening = parser.take()
            _require(opening in ((3,'['),(3,'{')) and parser.take()==(0,'for'))
            closing = ']' if opening[1]=='[' else '}'
            names = []
            reserved = {'var','local','count','each','module','data','self','path','terraform','true','false','null','for','in','if'}
            while True:
                kind, name = parser.take()
                _require(kind==0 and name not in reserved and name not in names and name not in outer_bindings and not name.startswith('aws_'))
                names.append(name)
                if not parser.peek(','): break
                parser.take(','); _require(len(names)<2)
            _require(parser.take()==(0,'in'))
            source = parser.segment({(3,':')}); parser.take(':')
            first = parser.segment({(3,'=>'),(3,closing),(0,'if')})
            second = None
            if closing=='}':
                parser.take('=>'); second=parser.segment({(3,closing),(0,'if')})
            predicate=None
            if parser.word('if'):
                parser.take(); predicate=parser.segment({(3,closing)})
            parser.take(closing)
            trailing = _reference_steps(spelling(parser.tokens[parser.i:]))
            def literal_index(tokens, bindings):
                # Only closed integer arithmetic or a single literal bound key.
                # In particular, no function calls, attributes, or ID coercion.
                _require(bool(tokens) and all(
                    t[0] == 1 or (t[0] == 0 and t[1] in bindings and type(bindings[t[1]]) in (int,str)) or
                    (t[0] == 3 and t[1] in ('(',')','+','-','*','%')) for t in tokens))
                evaluator = _Expression(spelling(tokens), lambda *_: _MISSING, tree_work)
                evaluator.bindings = bindings
                value = evaluator.parse()
                _require((type(value) is int and 0 <= value < _MAX_COLLECTION) or
                         (type(value) is str and _scalar(value) is not _MISSING))
                return value

            def freeze_indices(tokens, bindings):
                # Process nested brackets inside-out. Only replace traversal
                # indices, never literal collection constructors or strings.
                out, stack = [], []
                for t in tokens:
                    if t == (3,'['):
                        traversal = bool(out and (out[-1][0] == 0 or out[-1] in ((3,']'),(3,')'))))
                        stack.append((len(out),traversal))
                    if t == (3,']'):
                        _require(bool(stack))
                        i,traversal = stack.pop()
                        inner = out[i+1:]
                        if traversal and any(k==0 and v in bindings for k,v in inner):
                            key = literal_index(inner,bindings)
                            out[i+1:] = [(1,str(key)) if type(key) is int else (2,json.dumps(key,ensure_ascii=False))]
                    out.append(t)
                _require(not stack)
                return out

            def part(tokens, bindings):
                _require(bool(tokens))
                tree_work[0]-=1
                if tree_work[0]<0: raise ValueError('Local Module composite work limit')
                if len(tokens) >= 2 and tokens[0] in ((3,'['),(3,'{')) and tokens[1] == (0,'for'):
                    return _tree(symbolic_for(spelling(tokens),context,depth+1,bindings))
                _require(not any(t==(0,'for') for t in tokens))
                tokens=freeze_indices(tokens,bindings)
                # Scalar loop arithmetic/predicates are evaluated only by the
                # closed literal evaluator. Symbolic leaves are never operands.
                if any(t[0]==0 and t[1] in bindings for t in tokens):
                    try:
                        ev = _Expression(spelling(tokens), lambda scope,name: evaluate('${'+scope+'.'+name+'}',context), tree_work)
                        ev.bindings = bindings
                        return _bounded(ev.parse())
                    except (_Unresolved, ValueError, OverflowError, RecursionError): pass
                value = structural_expression(tokens, lambda t: part(t,bindings), context, depth+1)
                if value is not _MISSING: return value
                if tokens[0][0]==0 and tokens[0][1] in bindings:
                    tail=_reference_steps(spelling(tokens[1:]))
                    # Only fixed traversals in the bound value. Do not accidentally
                    # interpret another loop variable as an outer-scope name.
                    _require(not any(k in ('splat','legacy_splat') for k,_ in tail))
                    _require(not any(t[0]==0 and t[1] in bindings for t in tokens[1:]))
                    return _tree(select(bindings[tokens[0][1]],tail,context))
                _require(not any(t[0]==0 and t[1] in bindings for t in tokens))
                return _tree(direct('${'+spelling(tokens)+'}',context,depth+1))
            collection=part(source,outer_bindings)
            _require(type(collection) in (list,dict,frozenset) and 0<len(collection)<=_MAX_COLLECTION)
            choices=sorted(collection.items()) if type(collection) is dict else ([(v,v) for v in sorted(collection)] if type(collection) is frozenset else enumerate(collection))
            result=[] if closing==']' else {}
            for key,value in choices:
                bindings={**outer_bindings,names[-1]:value}
                if len(names)==2: bindings[names[0]]=key
                a=part(first,bindings)
                b=part(second,bindings) if second is not None else None
                if predicate is not None:
                    flag=part(predicate,bindings); _require(type(flag) is bool)
                    if not flag: continue
                if closing==']': result.append(a)
                else:
                    _require(type(a) is str and a not in result and a!='__is_block__')
                    result[a]=b
                _tree(result)
            return _tree(select(_tree(result), trailing, context, depth))

        def direct(raw, context=None, depth=0):
            """Resolve atomic composite trees without evaluating symbolic IDs as literals."""
            tree_work[0] -= 1
            if tree_work[0] < 0: raise ValueError('Local Module composite work limit')
            if depth > 12: return _MISSING
            if type(raw) in (dict,list):
                if len(raw) > _MAX_COLLECTION: return _MISSING
                if type(raw) is list:
                    value = [direct(v, context, depth+1) for v in raw]
                else:
                    value = {}
                    for k,v in raw.items():
                        key = _scalar(k)
                        if type(key) is not str or key in value or key == '__is_block__': return _MISSING
                        value[key] = direct(v, context, depth+1)
                try: return _tree(value)
                except _Unresolved: return _MISSING
            if isinstance(raw,str) and raw.startswith('${') and raw.endswith('}') and len(raw) <= 2048:
                expr = raw[2:-1].strip()
                try:
                    if re.match(r'^[\[{]\s*for\b',expr):
                        # Preserve existing literal semantics; only extend expressions
                        # that cannot be resolved by the literal evaluator.
                        literal = evaluate(raw,context)
                        if literal is not _MISSING: return literal
                        return symbolic_for(expr,context,depth)
                    # Conditional/composite expressions may carry only exact
                    # scoped IDs, never their guessed runtime strings.
                    tokens = _Expression(expr, lambda *_: _MISSING).tokens
                    if any(t == (3,'?') for t in tokens) or (tokens and tokens[0] in ((3,'('),(3,'['),(3,'{'))):
                        literal = evaluate(raw,context)
                        if literal is not _MISSING: return literal
                        result = structural_expression(tokens, lambda t: direct('${'+spelling(t)+'}',context,depth+1), context, depth)
                        if result is not _MISSING: return result
                    # Prefer the existing closed literal evaluator. Structural
                    # extensions only run when literal evaluation cannot resolve.
                    if re.match(r'^[A-Za-z_][A-Za-z0-9_-]*\s*\(',expr):
                        literal=evaluate(raw,context)
                        if literal is not _MISSING: return literal
                        return symbolic_function(expr,context,depth)
                    m = _LOCAL_PATH.fullmatch(expr)
                    if m:
                        literal=evaluate(raw,context)
                        if literal is not _MISSING: return literal
                        return local_value(m[1],_reference_steps(m[2]),context,depth)
                    m = _RESOURCE_ID.fullmatch(expr)
                    if m: return resource_value(m[1],_reference_steps(m[2]),context)
                    m = _VAR_PATH.fullmatch(expr)
                    if m and m[1] in symbols: return select(symbols[m[1]],_reference_steps(m[2]),context,depth)
                    m = _ITERATOR_PATH.fullmatch(expr)
                    if m and context and (m[1], m[2]) in context:
                        return select(context[m[1], m[2]], _reference_steps(m[3]), context, depth)
                    m = _CALL_OUTPUT.fullmatch(expr)
                    if m: return module_value(m[1],_reference_steps(m[2]),context)
                except _Unresolved:
                    return _MISSING
            return evaluate(raw,context)
        def invoke(name, selected):
            key = (name, selected)
            if key in done: return done[key]
            if key in active:
                warnings.add('Local Module output dependency cycle')
                return {}
            config = plan(name)
            if config is None or selected not in config: return {}
            context = config[selected]
            spec = declarations[name]
            active.add(key)
            try:
                # Reserve a slot before recursion (including rejected calls).
                if len(calls) >= 64: raise ValueError('Local Module call limit: 64')
                addr = prefix + 'module.' + name + selected
                calls.append({'address':addr,'status':'UNRESOLVED'})
                record = calls[-1]
                raw_source = spec.get('source')
                # Do not clean a quoted interpolation into an executable expression.
                source = clean_value(raw_source)
                path = local_directory(directory, source)
                if path is None:
                    warnings.add('Remote or non-local Module is unsupported in V1; no download')
                    return {}
                if path == directory or path in chain:
                    warnings.add('Local Module source cycle')
                    return {}
                ordering = _ordering_reference_count(spec['depends_on'], declarations, name) if 'depends_on' in spec else None
                if ('providers' in spec or 'version' in spec or
                        'depends_on' in spec and (ordering is None or 'lifecycle' in spec)):
                    warnings.add('Unsupported local Module meta-arguments')
                    return {}
                if ordering is not None:
                    warnings.add('Explicit local Module ordering is restricted to topology comparison')
                    record['ordering_reference_count'] = ordering
                child = get_docs(path)
                if child is None:
                    warnings.add('Local Module source missing from ZIP')
                    return {}
                defs = _blocks(child,'variable')
                args = {k:v for k,v in spec.items() if k not in ('source','__is_block__','count','for_each','depends_on')}
                if set(args) - set(defs):
                    warnings.add('Undeclared local Module input')
                    return {}
                vals, syms = {}, {}
                for arg, raw in args.items():
                    # Preserve only explicitly supplied null for the declared
                    # non-nullable default contract; unknown is never null.
                    value = _var_value(defs[arg], None) if raw is None else direct(raw, context)
                    if value is _MISSING and type(raw) in (dict, list) and isinstance(defs[arg].get('type'), str):
                        # Only a typed argument may preserve explicit null leaves.
                        # Every other leaf must resolve to a bounded literal.
                        budget = [2048]
                        seen_null = [False]
                        def typed_argument(v, depth=0):
                            budget[0] -= 1
                            _require(depth <= 12 and budget[0] >= 0)
                            if v is None:
                                seen_null[0] = True
                                return None
                            if type(v) is list:
                                _require(len(v) <= _MAX_COLLECTION)
                                return [typed_argument(x, depth+1) for x in v]
                            if type(v) is dict:
                                _require(len(v) <= _MAX_COLLECTION)
                                out = {}
                                for k, x in v.items():
                                    key = _scalar(k)
                                    _require(type(key) is str and key not in out and key != '__is_block__')
                                    out[key] = typed_argument(x, depth+1)
                                return out
                            return _bounded(direct(v, context, depth))
                        try:
                            literal = typed_argument(raw)
                            if seen_null[0]:
                                value = _var_value(defs[arg], literal)
                        except _Unresolved:
                            pass
                    if value is not _MISSING and (_has_symbol(value) or
                            (type(value) in (list,dict) and _var_value(defs[arg],value) is _MISSING)):
                        constraint = str(defs[arg].get('type',''))
                        if not (_has_symbol(value) and re.search(r'\bset\s*\(',constraint)) and _input_tree(defs[arg], value):
                            syms[arg] = _tree(value)
                        vals[arg] = _MISSING  # never feed symbolic or surrogate IDs to literal evaluator
                    else:
                        vals[arg] = sorted(value) if type(value) is frozenset else value
                    if arg not in syms and _var_value(defs[arg], vals[arg]) is _MISSING:
                        warnings.add('Unresolved or sensitive local Module input')
                for arg,v in defs.items():
                    if arg not in args and _var_value(v,v.get('default',_MISSING)) is _MISSING:
                        warnings.add('Unresolved or sensitive local Module input')
                result = visit(child, addr+'.', path, (*chain,directory), vals, syms)
                record['status'] = 'EXPANDED_TOPOLOGY_CANDIDATE'
                return result
            finally:
                active.remove(key)
        raw_invoke = invoke
        def invoke(name, selected):
            key = (name, selected)
            if key in active: return raw_invoke(name, selected)
            if key not in done: done[key] = raw_invoke(name, selected)
            return done[key]
        for name in sorted(declarations):
            for selected in plan(name): invoke(name, selected)
        def rewrite(raw, typ, path=(), field=None):
            if resolve_s3_policy_inputs and path == ('policy',) and typ in ('aws_s3_bucket_policy', 'aws_vpc_endpoint'):
                from backend.iac.iam_hcl_policy import _normalize_hcl
                # An unsupported document is local to that policy. A missing
                # module or unresolved attachment still blocks the project.
                value = direct(raw) if isinstance(raw, str) and raw.startswith('${') else raw
                document = _normalize_hcl(value)
                if document is None:
                    document = _normalize_hcl(raw, direct)
                return json.dumps(document, ensure_ascii=True, allow_nan=False) if document is not None else _UNKNOWN
            if isinstance(raw,dict): return {k:rewrite(v,typ,(*path,k),k) for k,v in raw.items()}
            if isinstance(raw,list): return [rewrite(v,typ,(*path,i),field) for i,v in enumerate(raw)]
            if not isinstance(raw,str): return raw
            relationship = (hcl_relationship_slot(typ, path) or hcl_iam_relationship_slot(typ, path)) if raw.startswith('${') else None
            if relationship is not None:
                kinds, identities, multiple = relationship
                value = direct(raw)
                values = value if multiple else [value]
                if type(values) is list:
                    references = [_typed_reference(item, kinds, identities) for item in values]
                    if all(ref is not None for ref in references):
                        return references if multiple else references[0]
                if resolve_s3_policy_inputs and typ == 'aws_s3_bucket_policy' and path == ('bucket',):
                    from backend.iac.managed_service_request import allowed_s3_context_literal
                    if allowed_s3_context_literal(typ, 'bucket', value):
                        return value
            elif field in _ID_FIELDS and raw.startswith('${'):
                value = direct(raw)
                if isinstance(value, _Symbol): return value.reference
                if field in ('vpc_security_group_ids','security_groups','subnet_ids') and path and type(path[-1]) is str and type(value) is list and all(isinstance(v,_Symbol) for v in value):
                    return [v.reference for v in value]
            elif raw.startswith('${'):
                value = direct(raw)
                if value is not _MISSING and not _has_symbol(value):
                    if _allowed_value(typ,path,value): return value
                    if resolve_s3_policy_inputs and len(path) == 1:
                        from backend.iac.managed_service_request import allowed_s3_context_literal
                        if allowed_s3_context_literal(typ, path[0], value):
                            return value
                    if type(value) is list and value and all(_allowed_value(typ,(*path,i),v) for i,v in enumerate(value)): return value
            # Direct local references can appear in any attribute (configuration graph only).
            m = _LOCAL_REF.fullmatch(raw)
            if m:
                if m[1] in own_ids: return '${'+prefix+m[1]+'.'+m[2]+'}'
                warnings.add('Unresolved local resource or Module output reference')
                return _UNKNOWN
            # Do not confuse an unsupported reference in a child with a root resource.
            # Also reject raw qualified resource addresses (not legal HCL module access).
            if '${' in raw or '%{' in raw:
                warnings.add('Unresolved expression in local Module resource')
                return _UNKNOWN
            return raw
        for r in own:
            if len(resources) >= 300: raise ValueError('Expanded project resource limit: 300')
            kind = r.id.split('.', 1)[0]
            attributes = r.attributes
            generated = None
            if has_hcl_dynamic(attributes):
                expanded = _managed_dynamic_blocks(attributes, kind, direct)
                if expanded is None:
                    warnings.add(DYNAMIC_WARNING)
                else:
                    generated, resolved_blocks = expanded
                    attributes = {k: v for k, v in attributes.items() if k != 'dynamic' and k not in generated}
                    count[0] += resolved_blocks
            attrs = rewrite(attributes, kind)
            if generated is not None:
                attrs.update({k: v for k, v in generated.items() if v})
            if resolve_s3_policy_inputs and kind == 'aws_vpc_endpoint' and provider_region is not None:
                from backend.iac.managed_service_request import allowed_s3_context_literal
                service = attrs.get('service_name')
                if (allowed_s3_context_literal(kind, 'service_name', service)
                        and service != f'com.amazonaws.{provider_region}.s3'):
                    warnings.add(S3_REGION_WARNING)
            total_bytes[0] += len(json.dumps(attrs,ensure_ascii=True))
            if total_bytes[0] > 5*1024*1024: raise ValueError('Expanded project attributes exceed 5 MiB')
            resources.append(replace(r,id=prefix+r.id,attributes=attrs))
        outputs = {}
        for name,spec in _blocks(docs,'output').items():
            if set(spec) <= {'value','description','sensitive','__is_block__'} and spec.get('sensitive',False) is False:
                value = direct(spec.get('value'))
                if value is not _MISSING:
                    try: outputs[name] = _tree(value)
                    except _Unresolved: pass
        return outputs
    visit(root_docs,'',root,(),overrides,{})
    return resources, count[0], sorted(warnings), calls
