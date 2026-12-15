"""Bounded hierarchical resource addresses; never evaluate expressions or guess an index."""
import re

INDEX = r'(?:\[(?:0|[1-9][0-9]{0,2}|"[A-Za-z0-9_-]{1,64}")\])?'
_IPV4_OCTET = r'(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
_IPV4_CIDR_KEY = rf'{_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}/(?:[0-9]|[12][0-9]|3[0-2])'
_CIDR_INDEXED_ADDRESS = rf'(?:aws_subnet|aws_route_table_association)\.[A-Za-z0-9_-]+\["{_IPV4_CIDR_KEY}"\]'
_STANDARD_ROOT_ADDRESS = r'[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z0-9_-]+' + INDEX
ROOT_ADDRESS = rf'(?:{_CIDR_INDEXED_ADDRESS}|{_STANDARD_ROOT_ADDRESS})'
MODULE_PREFIX = r'(?:module\.[A-Za-z_][A-Za-z0-9_-]*' + INDEX + r'\.){0,8}'
ADDRESS = MODULE_PREFIX + ROOT_ADDRESS
ATTRIBUTE = r'[A-Za-z_][A-Za-z0-9_]*'
EXACT = re.compile(r'(?P<address>' + ADDRESS + r')\.(?P<attribute>' + ATTRIBUTE + r')', re.ASCII)
# Structural graphs may retain dependency candidates within templates, but
# policy lookup requires an exact single attribute reference.
DEPENDENCY = re.compile(r'\$\{\s*(' + ADDRESS + r')(?=\.|\s*\})[^}]*\}', re.ASCII)
EXTERNAL = {'var', 'local', 'module', 'data', 'path', 'terraform', 'count', 'each'}


def ipv4_cidr_instance_suffix(key):
    """Quote an IPv4 CIDR instance key for a supported declaration."""
    if type(key) is str and re.fullmatch(_IPV4_CIDR_KEY, key, re.ASCII):
        return f'["{key}"]'
    return None


def resource_kind(address):
    """Return the resource type, not a module name; reject malformed addresses."""
    if not isinstance(address, str) or not re.fullmatch(ADDRESS, address, re.ASCII):
        return None
    kind = re.sub(r'^' + MODULE_PREFIX, '', address).split('.', 1)[0]
    return None if kind in EXTERNAL else kind


def parse_reference(value, *, attribute=None, wrapped_only=False, aws_only=False):
    if not isinstance(value, str):
        return None
    if value.startswith('${') and value.endswith('}'):
        value = value[2:-1].strip()
    elif wrapped_only:
        return None
    m = EXACT.fullmatch(value)
    if not m:
        return None
    address, attr = m.group('address', 'attribute')
    root = resource_kind(address)
    if root is None or (aws_only and not root.startswith('aws_')) or (attribute is not None and attr != attribute):
        return None
    return address
