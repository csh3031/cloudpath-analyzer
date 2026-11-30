"""Bounded hierarchical resource addresses; never evaluate expressions or guess an index."""
import re

INDEX = r'(?:\[(?:0|[1-9][0-9]{0,2}|"[A-Za-z0-9_-]{1,64}")\])?'
ROOT_ADDRESS = r'[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z0-9_-]+' + INDEX
MODULE_PREFIX = r'(?:module\.[A-Za-z_][A-Za-z0-9_-]*' + INDEX + r'\.){0,8}'
ADDRESS = MODULE_PREFIX + ROOT_ADDRESS
ATTRIBUTE = r'[A-Za-z_][A-Za-z0-9_]*'
EXACT = re.compile(r'(?P<address>' + ADDRESS + r')\.(?P<attribute>' + ATTRIBUTE + r')', re.ASCII)
# Structural graphs may retain dependency candidates within templates, but
# policy lookup requires an exact single attribute reference.
DEPENDENCY = re.compile(r'\$\{\s*(' + ADDRESS + r')(?=\.|\s*\})[^}]*\}', re.ASCII)
EXTERNAL = {'var', 'local', 'module', 'data', 'path', 'terraform', 'count', 'each'}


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
