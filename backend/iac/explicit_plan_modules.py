"""Bounded, supplied local-Module Plan instance certificate, not an evaluator.

Only exact constant integer counts / map keys are expanded. Provider bindings,
planned addresses, change records and normalized known values must independently
agree. Never load a module source path, execute Terraform, or infer an AWS ID.
"""
import re
from backend.iac.resource_address import resource_kind
from backend.iac.explicit_plan_policy import complete_network_evidence

_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,127}', re.ASCII)
_KEY = re.compile(r'[A-Za-z0-9_-]{1,64}', re.ASCII)
_PATH = re.compile(r'[A-Za-z0-9_.-]{1,128}', re.ASCII)
_MAX = 300
_DATA = {'aws_vpc', 'aws_subnet', 'aws_security_group'}


class Unsupported(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Unsupported(reason)


def instances(declaration):
    count = 'count_expression' in declaration
    each = 'for_each_expression' in declaration
    if not count and not each:
        return [('', None)]
    e = declaration.get('count_expression' if count else 'for_each_expression')
    require(not (count and each) and type(e) is dict and set(e) == {'constant_value'},
            'Module Plan repetition requires an exact literal')
    v = e['constant_value']
    if count and type(v) is int and 0 < v <= _MAX:
        return [(f'[{i}]', i) for i in range(v)]
    if each and type(v) is dict and 0 < len(v) <= _MAX and all(_KEY.fullmatch(k) for k in v):
        return [(f'["{k}"]', k) for k in sorted(v)]
    raise Unsupported('Inactive or unsupported Module Plan repetition')


def local_path(parent, source):
    require(type(source) is str and len(source) <= 1024 and source.startswith(('./', '../')),
            'Only bounded local Module sources certified')
    parts = list(parent)
    for p in source.split('/'):
        require(bool(_PATH.fullmatch(p)), 'Unsupported local Module source path')
        if p == '.':
            continue
        if p == '..':
            require(bool(parts), 'Module source outside declared local root')
            parts.pop()
        else:
            parts.append(p)
        require(len(parts) <= 32, 'Module source path depth limit')
    return tuple(parts)


def qualify_local_modules(doc, parsed, provider_key, declared_region, allowed_types):
    """Return exact per-instance declaration/scope maps, status and findings.

    Terraform configuration addresses are module-local, whereas planned values
    and resource changes are full instance addresses. Do not use references or
    observed keys to fill any declaration, module instance, or identity gap.
    """
    cfg = doc.get('configuration', {})
    cfg_root = cfg.get('root_module', {}) if type(cfg) is dict else {}
    plan_root = doc['planned_values'].get('root_module', {})
    root_decls = cfg_root.get('resources', []) if type(cfg_root) is dict else []
    repeated_data = type(root_decls) is list and any(type(d) is dict and d.get('mode') == 'data' and
                        ({'count_expression', 'for_each_expression'} & set(d)) for d in root_decls)
    if not (plan_root.get('child_modules') or (type(cfg_root) is dict and cfg_root.get('module_calls')) or repeated_data):
        return None, None, set()
    report = {'scope': 'SUPPLIED_LOCAL_MODULE_INSTANCES', 'status': 'RESTRICTED',
              'module_instances': 0, 'managed_instances': 0, 'data_instances': 0,
              'source_authenticity': 'NOT_VERIFIED', 'live_observation': False}
    try:
        require(bool(provider_key) and type(declared_region) is str,
                'Module Plan requires one explicit literal Provider region')
        expected, expected_scopes, source_declarations = {}, {'': None}, {}
        def walk_decl(node, scope, directory, ancestors, depth):
            require(type(node) is dict and depth <= 8, 'Invalid Module configuration tree or depth')
            resources, calls = node.get('resources', []), node.get('module_calls', {})
            require(type(resources) is list and len(resources) <= _MAX and type(calls) is dict and len(calls) <= _MAX,
                    'Invalid Module declaration collection')
            seen = set()
            prefix = scope + '.' if scope else ''
            for d in resources:
                require(type(d) is dict, 'Invalid Module resource declaration')
                typ, name, mode = d.get('type'), d.get('name'), d.get('mode')
                require(type(typ) is str and type(name) is str and _NAME.fullmatch(typ) and _NAME.fullmatch(name)
                        and (mode == 'managed' and typ in allowed_types or mode == 'data' and typ in _DATA),
                        'Unsupported Module resource declaration kind')
                base = ('data.' if mode == 'data' else '') + typ + '.' + name
                require(d.get('address') == base and base not in seen and d.get('provider_config_key') == provider_key,
                        'Module resource declaration identity or Provider mismatch')
                seen.add(base)
                for suffix, index in instances(d):
                    address = prefix + base + suffix
                    require(len(address) <= 1000 and address not in expected and len(expected) < _MAX,
                            'Module Plan instance address or limit')
                    expected[address] = (d, scope, index, mode, typ, name)
            for name, call in calls.items():
                require(bool(_NAME.fullmatch(name)) and type(call) is dict and 'version' not in call,
                        'Invalid local Module call')
                dest = local_path(directory, call.get('source'))
                require(dest not in ancestors, 'Recursive local Module source')
                # One local source directory cannot supply two contradictory
                # configuration trees under this single-binding profile.
                child_decl = call.get('module')
                require(type(child_decl) is dict, 'Missing local Module declaration tree')
                if dest in source_declarations and source_declarations[dest] is not child_decl:
                    from backend.iac.plan_adapter import _canonical_after
                    try:
                        require(_canonical_after(source_declarations[dest], '', '') == _canonical_after(child_decl, '', ''),
                                'Conflicting declarations for one local Module source')
                    except (ValueError, TypeError, RecursionError) as exc:
                        raise Unsupported('Conflicting or malformed local Module source declaration') from exc
                else:
                    source_declarations[dest] = child_decl
                for suffix, _ in instances(call):
                    child = prefix + 'module.' + name + suffix
                    require(len(child) <= 1000 and child not in expected_scopes and len(expected_scopes) <= _MAX,
                            'Module Plan scope address or limit')
                    expected_scopes[child] = scope
                    walk_decl(child_decl, child, dest, ancestors | {dest}, depth + 1)
        walk_decl(cfg_root, '', (), {()}, 0)
        actual, actual_scopes, data_rows = {}, set(), []
        def walk_values(node, scope, depth):
            require(type(node) is dict and depth <= 8 and scope not in actual_scopes,
                    'Invalid or duplicate Module Plan scope')
            actual_scopes.add(scope)
            resources, children = node.get('resources', []), node.get('child_modules', [])
            require(type(resources) is list and len(resources) <= _MAX and type(children) is list and len(children) <= _MAX,
                    'Invalid planned Module collection')
            for row in resources:
                require(type(row) is dict and type(row.get('address')) is str, 'Invalid planned Module instance')
                addr = row['address']
                require(addr not in actual and addr in expected and len(actual) < _MAX,
                        'Unexpected or duplicate planned Module instance')
                d, owner, index, mode, typ, name = expected[addr]
                require(owner == scope and row.get('mode') == mode and row.get('type') == typ and row.get('name') == name
                        and row.get('provider_name') == 'registry.terraform.io/hashicorp/aws',
                        'Planned Module instance identity mismatch')
                require(('index' not in row) if index is None else type(row.get('index')) is type(index) and row['index'] == index,
                        'Planned Module instance index mismatch')
                require('module_address' not in row or row['module_address'] == scope,
                        'Planned Module instance scope mismatch')
                actual[addr] = row
                if mode == 'data': data_rows.append(row)
            for child in children:
                require(type(child) is dict and type(child.get('address')) is str and bool(child['address'])
                        and expected_scopes.get(child['address']) == scope, 'Planned Module scope does not match declaration')
                walk_values(child, child['address'], depth+1)
        walk_values(plan_root, '', 0)
        require(actual_scopes == set(expected_scopes) and set(actual) == set(expected),
                'Module declaration and planned instance sets differ')
        changes = {}
        for c in doc['resource_changes']:
            require(type(c) is dict and type(c.get('address')) is str and not c.get('deposed'),
                    'Unsupported Module change record')
            addr = c['address']
            require(addr in expected and addr not in changes, 'Unexpected or duplicate Module change')
            d, scope, index, mode, typ, name = expected[addr]
            require(c.get('mode') == mode and c.get('type') == typ and c.get('name') == name
                    and c.get('provider_name') == actual[addr]['provider_name']
                    and ('module_address' not in c or c['module_address'] == scope), 'Module change identity mismatch')
            require(('index' not in c) if index is None else type(c.get('index')) is type(index) and c['index'] == index,
                    'Module change index mismatch')
            if mode == 'managed':
                require(complete_network_evidence(actual[addr], c.get('change')), 'Module complete network evidence required')
            changes[addr] = c
        require(set(changes) == set(expected), 'Module declaration and change sets differ')
        managed = {a for a, e in expected.items() if e[3] == 'managed'}
        require({r['address'] for r,*_ in parsed} == managed and len(parsed) == len(managed)
                and all(rid == r['address'] and resource_kind(rid) == r['type'] for r,rid,*_ in parsed),
                'Module managed projection differs from declared instances')
        report.update(status='SUPPLIED_STATIC_MODULE_INSTANCE_SET_MATCH', module_instances=len(actual_scopes)-1,
                      managed_instances=len(managed), data_instances=len(data_rows))
        return {'config': {a:e[0] for a,e in expected.items()}, 'scopes': {a:e[1] for a,e in expected.items()},
                'data_rows':data_rows, 'indices': {a:e[2] for a,e in expected.items()}}, report, set()
    except Unsupported as exc:
        return None, report, {str(exc)}
