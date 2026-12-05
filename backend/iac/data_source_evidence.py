"""Offline evidence for network-related data source fields in an uploaded Plan.

Only declaration-level counts and fixed status labels leave this module. A
planned value is never an observed AWS value or a managed resource identity.
"""
from collections import Counter
from ipaddress import ip_network
import re
from backend.iac.provider_schema_audit import AWS
from backend.iac.plan_adapter import _has_mask, _mask_at, _mask_valid

FIELDS = {
    'aws_vpc': ('id', 'cidr_block'),
    'aws_subnet': ('id', 'vpc_id', 'cidr_block'),
    'aws_security_group': ('id', 'vpc_id'),
    'aws_ec2_managed_prefix_list': ('id', 'address_family'),
    'aws_prefix_list': ('id',),
}
STATES = ('SUPPLIED_PLAN_VALUE', 'PENDING_READ', 'SENSITIVE', 'UNKNOWN_AFTER_APPLY',
          'NOT_PROVIDED', 'INCONSISTENT', 'INSUFFICIENT_METADATA', 'UNSUPPORTED_VALUE')


def _valid(typ, field, value):
    if type(value) is not str or not 0 < len(value) <= 256 or any(c in value for c in ('${', '%{')):
        return False
    if field == 'cidr_block':
        try: return str(ip_network(value, strict=True)) == value
        except ValueError: return False
    if field == 'address_family': return value in ('IPv4', 'IPv6')
    prefix = {'vpc_id':'vpc', 'id':{'aws_vpc':'vpc','aws_subnet':'subnet','aws_security_group':'sg','aws_ec2_managed_prefix_list':'pl','aws_prefix_list':'pl'}.get(typ)}.get(field)
    return bool(prefix and re.fullmatch(prefix+r'-[A-Za-z0-9-]+', value, re.ASCII))


def _field_state(typ, field, row, change, attrs):
    # No metadata is interpreted as absence of proof, not absence of a mask.
    if type(change) is not dict or row.get('provider_name') != AWS:
        return 'INSUFFICIENT_METADATA'
    values, after = row.get('values'), change.get('after')
    masks = (row.get('sensitive_values'), change.get('after_sensitive'), change.get('after_unknown'))
    # Whole-object and per-field masks are accepted; malformed masks are not.
    if any(type(m) not in (bool, dict) or not _mask_valid(m) for m in masks): return 'INSUFFICIENT_METADATA'
    if any(type(_mask_at(m, field)) is not bool for m in masks): return 'INSUFFICIENT_METADATA'
    spec = attrs.get(field)
    if type(spec) is not dict or ('sensitive' in spec and type(spec['sensitive']) is not bool):
        return 'INSUFFICIENT_METADATA'
    if spec.get('sensitive') is True or any(_has_mask(_mask_at(m, field)) for m in masks[:2]): return 'SENSITIVE'
    if _has_mask(_mask_at(masks[2], field)): return 'UNKNOWN_AFTER_APPLY'
    if change.get('actions') == ['read']: return 'PENDING_READ'
    if change.get('actions') != ['no-op'] or type(values) is not dict or type(after) is not dict:
        return 'INSUFFICIENT_METADATA'
    if (field in values) != (field in after) or (field in values and (type(values[field]) is not type(after[field]) or values[field] != after[field])):
        return 'INCONSISTENT'
    if field not in values or values[field] is None: return 'NOT_PROVIDED'
    return 'SUPPLIED_PLAN_VALUE' if _valid(typ, field, values[field]) else 'UNSUPPORTED_VALUE'


def summarize_data_values(plan, schema, data_instances, declarations):
    """Accepted instance rows are supplied by the exact declaration walker."""
    changes = {}; duplicate = set()
    raw = plan.get('resource_changes')
    if type(raw) is list and len(raw) <= 10000:
        for item in raw:
            if type(item) is not dict or item.get('mode') != 'data' or item.get('deposed'): continue
            address = item.get('address')
            if type(address) is not str or len(address)>4096: continue
            if address in changes: duplicate.add(address)
            changes[address] = item
    table = schema['provider_schemas'][AWS].get('data_source_schemas', {})
    out = {}
    for address, declaration in declarations.items():
        if declaration['mode'] != 'data': continue
        typ = address.split('.')[-2]
        fields = FIELDS.get(typ, ())
        counts = {f: Counter() for f in fields}
        instances = data_instances.get(address, [])
        entry = table.get(typ, {})
        block = entry.get('block', {}) if type(entry) is dict else {}
        attrs = block.get('attributes', {}) if type(block) is dict else {}
        if type(attrs) is not dict: attrs = {}
        for row in instances:
            change_row = changes.get(row['address'], {})
            change = change_row.get('change') if row['address'] not in duplicate else None
            if (declaration['schema_comparison'] == 'NOT_COMPARABLE' or
                any(k in change_row and change_row[k] != row.get(k) for k in ('type','name','provider_name'))):
                change = None
            for field in fields: counts[field][_field_state(typ, field, row, change, attrs)] += 1
        out[address] = {'scope':'SUPPLIED_PLAN_ONLY', 'instance_count':len(instances),
                        'field_status_counts':{f:{s:c[s] for s in STATES if c[s]} for f,c in counts.items()},
                        'support':'NETWORK_FIELD_METADATA_ONLY' if fields else 'TYPE_NOT_MODELED',
                        'data_lookup':'NOT_PERFORMED','live_observation':False,
                        'usable_as_managed_identity':False}
    return out
