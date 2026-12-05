"""Exact bounded root Plan repetition evidence; never evaluate Terraform expressions.

Configuration constants certify only the address set, not the correctness of
provider execution or of the instance values. Network policy uses independently
supplied, normalized and unmasked Plan fields.
"""
import re
from backend.iac.resource_address import resource_kind
from backend.iac.explicit_plan_policy import complete_network_evidence

_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_-]*', re.ASCII)
_KEY = re.compile(r'[A-Za-z0-9_-]{1,64}', re.ASCII)
_MAX = 300


def qualify_root_repetition(doc, parsed, cfg, provider_key, allowed_types):
    """Return instance bindings, evidence and findings for the new profile.

    Exact literal count/map only. No inference from observed instance keys,
    reference hints, unknown expressions, arbitrary list/set conversions or
    absent configuration. The old unindexed path is untouched.
    """
    if not any('[' in row['address'] and not row['address'].startswith('module.') for row, *_ in parsed):
        return None, None, set()
    issues = set()
    report = {'scope': 'SUPPLIED_ROOT_LITERAL_REPETITION', 'status': 'RESTRICTED',
              'managed_instances': len(parsed), 'repeated_declarations': 0,
              'source_authenticity': 'NOT_VERIFIED', 'live_observation': False}
    root = doc['planned_values']['root_module']
    if root.get('child_modules') or not provider_key or len(cfg) > _MAX:
        issues.add('Repeated Plan module/provider scope not certified')
        return None, report, issues
    expected = {}
    for address, declaration in cfg.items():
        if declaration.get('mode') == 'data':
            continue
        parts = address.split('.')
        if (len(parts) != 2 or not all(_NAME.fullmatch(x) for x in parts) or
                resource_kind(address) != parts[0] or parts[0] not in allowed_types or
                declaration.get('mode') != 'managed' or
                declaration.get('provider_config_key') != provider_key or
                any(k in declaration and declaration[k] != v for k, v in zip(('type','name'),parts))):
            issues.add('Invalid repeated Plan configuration identity'); continue
        count, each = 'count_expression' in declaration, 'for_each_expression' in declaration
        if count or each:
            report['repeated_declarations'] += 1
            expr = declaration.get('count_expression' if count else 'for_each_expression')
            if count and each or type(expr) is not dict or set(expr) != {'constant_value'}:
                issues.add('Repeated Plan expression not a certified literal'); continue
            value = expr['constant_value']
            if count and type(value) is int and 0 <= value <= _MAX:
                items = [(f'{address}[{i}]', i) for i in range(value)]
            elif each and type(value) is dict and len(value) <= _MAX and all(_KEY.fullmatch(k) for k in value):
                items = [(f'{address}["{k}"]', k) for k in sorted(value)]
            else:
                issues.add('Repeated Plan literal count/map outside supported bounds'); continue
            # Without independent template/schema evidence, an inactive
            # declaration cannot establish valid configuration in this profile.
            if not items:
                issues.add('Inactive declaration template not certified in repeated Plan profile'); continue
        else:
            items = [(address, None)]
        if len(expected) + len(items) > _MAX:
            issues.add('Repeated Plan instance limit'); break
        for instance, key in items:
            expected[instance] = (declaration, key)
    actual = {row['address'] for row, *_ in parsed}
    if set(expected) != actual or len(actual) != len(parsed):
        issues.add('Repeated Plan declaration and instance sets differ')
    changes = {r['address']: r for r in doc['resource_changes'] if r.get('mode') == 'managed' and not r.get('deposed')}
    # Deletions are not active instances, but cannot be used to fill a missing
    # expected key. The legacy adapter separately checks unexpected changes.
    for row, rid, *_ in parsed:
        addr = row['address']; match = expected.get(addr); change = changes.get(addr, {})
        if match is None or addr != rid:
            issues.add('Repeated Plan instance address not established'); continue
        decl, key = match
        if key is not None:
            if any(type(x.get('index')) is not type(key) or x.get('index') != key for x in (row, change)):
                issues.add('Repeated Plan instance index evidence mismatch')
        elif 'index' in row or 'index' in change:
            issues.add('Unexpected index in unindexed Plan instance')
        if (any(k in change and change[k] != row.get(k) for k in ('type','name','provider_name')) or
                not complete_network_evidence(row, change.get('change'))):
            issues.add('Repeated Plan complete network evidence required')
    if issues:
        return None, report, issues
    report['status'] = 'SUPPLIED_STATIC_INSTANCE_SET_MATCH'
    return {a: decl for a, (decl, _) in expected.items()}, report, issues
