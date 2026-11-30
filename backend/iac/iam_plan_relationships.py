"""Bounded configuration dependency candidates; never resolve IAM identity.

Only allowlisted local references in the exact module instance are projected.
No planned value, policy document, provider configuration or expression text is exported.
"""
import re
from collections import defaultdict
from backend.iac.resource_address import INDEX, parse_reference, resource_kind
from backend.iac.iam_projection import FIELDS, LINKS

MAX_WORK = 4096
MAX_TARGETS = 300
_SCOPE = re.compile(r'module\.([A-Za-z_][A-Za-z0-9_-]*)' + INDEX + r'\.', re.ASCII)
PLAN_LINKS = {**LINKS, 'groups': LINKS['group'], 'users': LINKS['user'],
              'managed_policy_arns': LINKS['policy_arn']}


def project_plan_iam_relationships(doc, parsed, provenance, *, masked):
    """Return sanitized per-resource evidence and a coverage flag, not edges of authority."""
    states = {p['resource']: p.get('iam_field_status', {}) for p in provenance}
    # Adapter already validates change structure. Require complete field-mask
    # metadata for both ends even when a field is marked unknown.
    valid_changes = {r['address'] for r in doc['resource_changes']
        if r.get('mode') == 'managed' and not r.get('deposed')
        and r.get('change', {}).get('actions') in (['no-op'], ['create'], ['update'], ['delete','create'], ['create','delete'])
        and all(k in r['change'] for k in ('after_unknown', 'after_sensitive'))}
    work = MAX_WORK
    incomplete = False

    def spend():
        nonlocal work, incomplete
        if work <= 0:
            incomplete = True
            return False
        work -= 1
        return True

    def scope_parts(address):
        pos = 0
        path = []
        while (m := _SCOPE.match(address, pos)):
            path.append(m.group(1))
            pos = m.end()
        return address[:pos], tuple(path)

    instances = defaultdict(list)
    by_address = {}
    for row, rid, _, unknown, cs, sensitive in parsed:
        if row['type'] not in FIELDS:
            continue
        if row['address'] not in valid_changes:
            incomplete = True
            continue
        if rid != row['address'] or resource_kind(rid) != row['type']:
            incomplete = True
            continue
        scope, path = scope_parts(rid)
        decl = row['type'] + '.' + row['name']
        instances[scope, decl].append(rid)
        by_address[rid] = (scope, path, decl, (unknown, cs, sensitive))
    if not by_address:
        return {}, incomplete

    configs = {}
    def walk(node, path=()):
        nonlocal incomplete
        if not spend():
            return
        if not isinstance(node, dict) or len(path) > 8:
            incomplete = True
            return
        rows, calls = node.get('resources', []), node.get('module_calls', {})
        if not isinstance(rows, list) or not isinstance(calls, dict):
            incomplete = True
            return
        seen, duplicates = {}, set()
        for c in rows:
            if not spend():
                return
            if not isinstance(c, dict):
                incomplete = True
                continue
            a = c.get('address')
            if not isinstance(a, str) or len(a) > 1000:
                incomplete = True
                continue
            if c.get('mode') != 'managed' or resource_kind(a) not in FIELDS or '[' in a or a.startswith('module.'):
                continue
            if a in seen:
                duplicates.add(a)
                incomplete = True
            seen[a] = c
        configs[path] = {a: c for a, c in seen.items() if a not in duplicates}
        for name, call in calls.items():
            if not spend():
                return
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', name, re.ASCII) or not isinstance(call, dict):
                incomplete = True
                continue
            walk(call.get('module'), path + (name,))

    configuration = doc.get('configuration')
    if isinstance(configuration, dict):
        walk(configuration.get('root_module'))
    else:
        incomplete = True
    result = {}
    target_count = 0
    for rid, (scope, path, decl, _) in sorted(by_address.items()):
        if not spend():
            break
        c = configs.get(path, {}).get(decl)
        if c is None:
            incomplete = True
            continue
        exprs = c.get('expressions', {})
        if not isinstance(exprs, dict):
            incomplete = True
            continue
        for field in FIELDS[resource_kind(rid)]:
            if field not in PLAN_LINKS or field not in exprs:
                continue
            if not spend():
                return result, True
            state = states[rid].get(field)
            # Missing change metadata and sensitive fields cannot generate evidence.
            if state not in ('PLANNED_VALUE', 'UNKNOWN_AFTER_APPLY'):
                continue
            expr = exprs[field]
            refs = expr.get('references', []) if isinstance(expr, dict) else None
            if not isinstance(refs, list):
                incomplete = True
                continue
            if not refs:
                continue
            target_kind, allowed = PLAN_LINKS[field]
            candidates, unsupported, ambiguous = set(), False, False
            bare, typed = set(), set()
            for ref in refs:
                if not spend():
                    return result, True
                if not isinstance(ref, str) or len(ref) > 1000 or ref.startswith('${'):
                    unsupported = True
                    continue
                pair = next(((a, attr) for attr in allowed if (a := parse_reference(ref, attribute=attr, aws_only=True))), None)
                if pair is None:
                    # Terraform can also emit the bare resource dependency. It is
                    # not evidence of an attribute and is never a candidate itself.
                    if resource_kind(ref) == target_kind and not ref.startswith('module.'):
                        bare.add(ref)
                    else:
                        unsupported = True
                    continue
                a, attr = pair
                if a.startswith('module.') or resource_kind(a) != target_kind:
                    unsupported = True
                    continue
                typed.add(a)
                targets = [scope + a] if '[' in a and scope + a in by_address else instances.get((scope, a), []) if '[' not in a else []
                if not targets:
                    unsupported = True
                    continue
                ambiguous |= len(targets) > 1
                for t in targets:
                    if not spend():
                        return result, True
                    masks = by_address[t][3]
                    if any(masked(m, attr) for m in masks[1:]):
                        unsupported = True
                        continue
                    candidates.add(t)
            unsupported |= bool(bare - typed)
            if target_count + len(candidates) > MAX_TARGETS:
                return result, True
            target_count += len(candidates)
            if len(candidates) > 1 and field not in ('groups', 'users', 'managed_policy_arns'):
                ambiguous = True
            result.setdefault(rid, []).append({'field': field, 'value_status': state,
                'candidate_targets': sorted(candidates), 'multiple_instances': ambiguous,
                'unsupported_reference_present': unsupported,
                'evidence': 'PLAN_CONFIGURATION_DEPENDENCY_CANDIDATE',
                'authorization_status': 'NOT_EVALUATED'})
            incomplete |= unsupported or ambiguous
    return result, incomplete
