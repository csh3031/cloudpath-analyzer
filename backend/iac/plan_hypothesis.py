"""Prepare a private, validated Plan copy for an explicit IPv4 hypothesis."""

from hashlib import sha256
import json

from backend.iac.plan_adapter import _array, _mask_at, _object, _read, load_plan
from backend.iac.resource_address import resource_kind


def _unique_row(rows, address):
    matches = [row for row in map(_object, _array(rows)) if row.get('address') == address]
    return matches[0] if len(matches) == 1 else None


def _endpoint_rows(planned_root, config_root, address):
    """Locate the exact instance and its declaration without inferring an index."""
    if resource_kind(address) != 'aws_instance':
        return None, None
    *modules, kind, name = address.split('.')
    planned, config, scope = planned_root, config_root, ''
    for offset in range(0, len(modules), 2):
        instance = modules[offset + 1]
        scope = f'{scope}module.{instance}'
        planned = _unique_row(planned.get('child_modules', []), scope)
        calls = _object(config.get('module_calls', {}))
        call = calls.get(instance.partition('[')[0], {})
        config = _object(_object(call).get('module', {}))
        if planned is None:
            return None, None
        scope += '.'
    return (_unique_row(planned.get('resources', []), address),
            _unique_row(config.get('resources', []), f'{kind}.{name.partition("[")[0]}'))


def project_plan_addresses(raw, identity, choices, *, joint_prefix_lists=False):
    """Fill only unresolved private IPv4 fields of exact new EC2 instances."""
    if type(raw) is not bytes or 'sha256-plan-v2:'+sha256(raw).hexdigest() != identity:
        raise ValueError('Hypothetical Plan input identity mismatch')
    doc = _read(raw)
    if not isinstance(doc.get('configuration'), dict):
        return None
    root = _object(_object(doc.get('planned_values')).get('root_module'))
    config_root = _object(doc['configuration'].get('root_module', {}))
    changes = [_object(row) for row in _array(doc.get('resource_changes'))]
    for address, ip in choices.items():
        row, declaration = _endpoint_rows(root, config_root, address)
        changed = _unique_row(changes, address)
        if row is None or declaration is None or changed is None:
            return None
        section = _object(changed.get('change'))
        after = section.get('after')
        mask = section.get('after_unknown')
        expressions = declaration.get('expressions', {})
        values = _object(row.get('values'))
        if (row.get('mode') != 'managed' or row.get('type') != 'aws_instance'
                or declaration.get('mode') != 'managed' or changed.get('mode') != 'managed'
                or changed.get('deposed') or changed.get('previous_address')
                or section.get('actions') != ['create'] or section.get('before') is not None
                or not isinstance(expressions, dict) or 'private_ip' in expressions
                or not isinstance(mask, dict) or mask.get('private_ip') is not True
                or not isinstance(section.get('after_sensitive'), dict)
                or not isinstance(after, dict) or values.get('private_ip') is not None
                or after.get('private_ip') is not None
                or not isinstance(row.get('sensitive_values', {}), (bool, dict))
                or any(_mask_at(source, 'private_ip') is not False for source in
                       (row.get('sensitive_values', {}), section['after_sensitive']))):
            return None
        values['private_ip'] = after['private_ip'] = ip
        del mask['private_ip']
    projected, _, snapshot = load_plan(json.dumps(doc, ensure_ascii=True).encode(),
                                       _joint_prefix_lists=joint_prefix_lists)
    return (projected, snapshot) if not snapshot['analysis_restricted'] else None
