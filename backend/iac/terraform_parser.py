import ipaddress
import itertools
import json
import math
import re

from backend.models.infrastructure import InfrastructureResource
from backend.iac.resource_address import ipv4_cidr_instance_suffix

RESOURCE_CATEGORIES = {
    "aws_vpc": ("network", "vpc"),
    "aws_subnet": ("network", "subnet"),
    "aws_internet_gateway": ("network", "internet_gateway"),
    "aws_route_table": ("network", "route_table"),
    "aws_main_route_table_association": ("network", "main_route_table_association"),
    "aws_default_route_table": ("network", "default_route_table"),
    "aws_route": ("network", "route"),
    "aws_nat_gateway": ("network", "nat_gateway"),
    "aws_security_group": ("security", "security_group"),
    "aws_network_acl": ("security", "network_acl"),
    "aws_default_network_acl": ("security", "default_network_acl"),
    "aws_network_interface": ("network", "network_interface"),
    "aws_instance": ("compute", "instance"),
    "aws_route_table_association": ("network", "route_table_association")
}


def clean_value(value):
    """
    HCL 파서에서 반환한 문자열의 불필요한 따옴표 제거.
    참조 표현식은 그대로 유지한다.
    """
    if isinstance(value, str):
        if len(value) >= 2 and value[0] == value[-1] == '"':
            return value[1:-1]
        return value

    if isinstance(value, list):
        return [clean_value(item) for item in value]

    if isinstance(value, dict):
        return {
            key: clean_value(item)
            for key, item in value.items()
            if key != "__is_block__"
        }

    return value


def normalize_provider_requirement_keys(document):
    """Normalize only literal required_providers object keys from parsed HCL.

    The pinned parser retains quotes on object keys. Do not normalize general
    HCL maps, evaluate expressions, or infer provider identity. Reject collisions
    rather than selecting one of two declarations. Parsed input is not mutated.
    """
    from copy import deepcopy
    doc = deepcopy(document)
    if type(doc) is not dict or type(doc.get('terraform', [])) is not list:
        return doc
    for block in doc.get('terraform', []):
        if type(block) is not dict or type(block.get('required_providers', [])) is not list:
            continue
        for group in block.get('required_providers', []):
            if type(group) is not dict:
                continue
            for name, spec in list(group.items()):
                if name == '__is_block__' or type(spec) is not dict:
                    continue
                normalized = {}
                for key, value in spec.items():
                    # Only these exact literal keys are part of the supported
                    # provider declaration contract. Unknown keys stay unknown.
                    if key in ('"source"', '"version"', '"configuration_aliases"'):
                        key = key[1:-1]
                    if key in normalized:
                        raise ValueError('Duplicate provider requirement object key')
                    normalized[key] = value
                group[name] = normalized
    return doc


# HCL quoted-string subset, not a JSON/Plan fallback. The pinned parser retains
# lexical quotes and escapes; generic clean_value strips quotes without decoding.
# Exclude HCL templates, non-HCL JSON escapes, surrogate code points and other
# unsupported expressions. A rejected quoted value stays quoted, so it cannot
# be mistaken for a JSON array by the ECS evaluator.
_ECS_QUOTED_LITERAL = re.compile(r'"(?:[^"\\\r\n]|\\(?:["\\nrt]|u[0-9a-fA-F]{4}))*"')


def _ecs_container_literal(raw):
    if not isinstance(raw, str) or not raw.startswith('"'):
        return raw
    if len(raw) > 262144 or '${' in raw or '%{' in raw or not _ECS_QUOTED_LITERAL.fullmatch(raw):
        return raw
    try:
        value = json.loads(raw)
        if type(value) is not str or '${' in value or '%{' in value:
            return raw
        if len(value.encode('utf8')) > 262144:
            return raw
        # HCL supports Unicode scalar values, not JSON surrogate-pair syntax.
        if re.search(r'\\u[dD][89a-fA-F][0-9a-fA-F]{2}', raw):
            return raw
        return value
    except (ValueError, UnicodeError, RecursionError):
        return raw


def parse_terraform(file_path):
    """
    Terraform HCL 파일을 공통 인프라 모델로 변환한다.
    """

    import hcl2
    with open(file_path, "r", encoding="utf-8") as file:
        terraform_data = hcl2.load(file)
    return resources_from_document(terraform_data)


def resources_from_document(terraform_data):
    """Convert an already parsed root document without reading any other file."""
    resources = []

    resource_blocks = terraform_data.get("resource", [])

    for resource_block in resource_blocks:
        for resource_type, instances in resource_block.items():

            resource_type = clean_value(resource_type)

            for resource_name, attributes in instances.items():

                resource_name = clean_value(resource_name)

                category, normalized_type = RESOURCE_CATEGORIES.get(
                    resource_type,
                    ("unknown", resource_type)
                )

                normalized_attributes = clean_value(attributes)
                if resource_type == "aws_ecs_task_definition" and isinstance(attributes.get("container_definitions"), str):
                    normalized_attributes["container_definitions"] = _ecs_container_literal(attributes["container_definitions"])

                resource = InfrastructureResource(
                    id=f"{resource_type}.{resource_name}",
                    provider=resource_type.split("_")[0],
                    type=category,
                    resource_type=normalized_type,
                    name=resource_name,
                    attributes=normalized_attributes
                )

                resources.append(resource)

    return resources


# H2a: deliberately small literal subset. Do not execute HCL expressions,
# invoke Terraform/providers, interpolate text or resolve filesystem paths.
_VAR = re.compile(r'\$\{\s*var\.([A-Za-z_][\w-]*)\s*\}', re.ASCII)
_EACH_VALUE = re.compile(r'\$\{\s*each\.value\s*\}', re.ASCII)
_MISSING = object()
_VAR_KEYS = {'default', 'type', 'description', 'sensitive', 'nullable', '__is_block__'}
_NETWORK_TYPES = set(RESOURCE_CATEGORIES) | {
    'aws_security_group_rule', 'aws_vpc_security_group_ingress_rule',
    'aws_vpc_security_group_egress_rule', 'aws_network_acl_rule',
    'aws_network_acl_association',
}
_RULE_BLOCKS = {'ingress', 'egress', 'route'}


def _scalar(raw):
    if type(raw) is bool or type(raw) is int:
        return raw
    if type(raw) is float:
        return raw if math.isfinite(raw) else _MISSING
    if isinstance(raw, str):
        value = clean_value(raw)
        # No unescaping, templates, symbolic references or special strings.
        if any(x in value for x in ('${', '%{', '\\', '"', '\n', '\r')) or len(value) > 256:
            return _MISSING
        return value
    return _MISSING


# H2b: bounded, pure expression subset. No Python eval, Terraform execution,
# provider/data lookups, template evaluation, host files, or environment access.
_MAX_COLLECTION = 128
_MAX_INT = 2**53 - 1
_IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_-]*', re.ASCII)
_TOKEN = re.compile(r'\s*(?:([A-Za-z_][A-Za-z0-9_-]*)|([0-9]{1,16})|("[^"\\\r\n]*")|(=>|==|!=|<=|>=|&&|\|\||[.(),\[\]{}:=+*\-!?<>%]))', re.ASCII)


class _Unresolved(Exception):
    pass


def _require(condition):
    if not condition:
        raise _Unresolved()


def _bounded(value, depth=0, budget=None, *, typed_null=False):
    """Copy/validate a literal tree; reject ambiguous keys and unsafe templates."""
    if budget is None:
        budget = [2048]
    budget[0] -= 1
    _require(depth <= 12 and budget[0] >= 0)
    if typed_null and value is None:
        return None
    if type(value) is frozenset:
        _require(len(value) <= _MAX_COLLECTION and all(type(x) is str and _scalar(x) is not _MISSING for x in value))
        return value
    if type(value) is list:
        _require(len(value) <= _MAX_COLLECTION)
        return [_bounded(x, depth+1, budget, typed_null=typed_null) for x in value]
    if type(value) is dict:
        _require(len(value) <= _MAX_COLLECTION)
        result = {}
        for k, v in value.items():
            key = _scalar(k)
            _require(type(key) is str and key not in result and key != '__is_block__')
            result[key] = _bounded(v, depth+1, budget, typed_null=typed_null)
        return result
    value = _scalar(value)
    _require(value is not _MISSING and (type(value) is not int or abs(value) <= _MAX_INT))
    return value


def _literal_string(value):
    # Explicitly avoid Python's True/False spelling and lossy float formatting.
    _require(type(value) in (str, int, bool))
    return ('true' if value else 'false') if type(value) is bool else str(value)


def _network_literal(prefix):
    # Exact canonical network prefixes only; legacy leading zero octets,
    # host bits and scoped IPv6 addresses remain unsupported.
    _require(type(prefix) is str and re.fullmatch(r'[0-9A-Fa-f:.]+/(?:0|[1-9][0-9]{0,2})', prefix))
    try:
        return ipaddress.ip_network(prefix, strict=True)
    except ValueError:
        raise _Unresolved() from None


def _matchkey_indices(keys, search):
    # Keys must be known, homogeneous primitives; never compare runtime IDs.
    _require(type(keys) is list and type(search) in (list, frozenset))
    _require(all(type(k) in (str, int, bool) for k in keys) and
             all(type(k) in (str, int, bool) for k in search))
    _require(len({type(k) for k in [*keys, *search]}) <= 1)
    wanted = set(search)
    return [i for i,k in enumerate(keys) if k in wanted]


def _function(name, args):
    # Address allocation, selection and naming of declared resources. No
    # address allocation against a live network; all operands are literals.
    if name in ('cidrhost', 'cidrnetmask', 'cidrsubnets'):
        args = [_bounded(x) for x in args]
        _require(len(args) >= 1)
        net = _network_literal(args[0])
        if name == 'cidrnetmask':
            _require(len(args) == 1 and net.version == 4)
            return str(net.netmask)
        if name == 'cidrhost':
            _require(len(args) == 2 and type(args[1]) is int)
            offset = args[1]
            _require(-net.num_addresses <= offset < net.num_addresses)
            return str(net.network_address + (offset % net.num_addresses))
        _require(2 <= len(args) <= 16)
        result = []
        cursor = int(net.network_address)
        end = cursor + net.num_addresses
        for bits in args[1:]:
            _require(type(bits) is int and 1 <= bits <= min(32, net.max_prefixlen-net.prefixlen))
            prefixlen = net.prefixlen + bits
            size = 1 << (net.max_prefixlen-prefixlen)
            cursor = ((cursor + size - 1) // size) * size
            _require(cursor + size <= end)
            result.append(str(type(net)((cursor, prefixlen))))
            cursor += size
        return _bounded(result)
    if name in ('startswith', 'endswith', 'strcontains', 'trimprefix', 'trimsuffix', 'trimspace'):
        args = [_bounded(x) for x in args]
        _require(len(args) == (1 if name == 'trimspace' else 2) and
                 all(type(x) is str and (not x or x.isascii()) for x in args))
        text = args[0]
        if name == 'trimspace': return _bounded(text.strip(" \t\n\v\f\r"))
        part = args[1]
        if name == 'startswith': return text.startswith(part)
        if name == 'endswith': return text.endswith(part)
        if name == 'strcontains': return part in text
        if name == 'trimprefix': return _bounded(text.removeprefix(part))
        return _bounded(text.removesuffix(part))
    if name in ('setproduct', 'matchkeys'):
        args = [_bounded(x) for x in args]
        if name == 'matchkeys':
            _require(len(args)==3 and type(args[0]) is list and type(args[1]) is list
                     and len(args[0])==len(args[1]))
            values, keys, search = args
            _require(all(type(v) in (str,int,bool) for v in values) and len({type(v) for v in values})<=1)
            return [values[i] for i in _matchkey_indices(keys,search)]
        # List inputs preserve ordering. Set-valued tuple results and implicit
        # element coercions are outside this evaluator's type contract.
        _require(2 <= len(args) <= 16 and all(type(x) is list for x in args))
        _require(all(all(type(v) in (str,int,bool) for v in x) and len({type(v) for v in x})<=1 for x in args))
        total = math.prod(len(x) for x in args)
        _require(total <= _MAX_COLLECTION and total*(len(args)+1)+1<=2048)
        return _bounded([list(row) for row in itertools.product(*args)])
    # Closed deterministic functions for generated instances and policy values.
    # Strict types and existing bounds prevent guessing provider/runtime values.
    if name in ('range', 'contains', 'index', 'element', 'setunion',
                'setintersection', 'setsubtract', 'alltrue', 'anytrue',
                'join', 'split', 'lower', 'upper', 'min', 'max', 'sum'):
        args = [_bounded(x) for x in args]
        if name == 'range':
            _require(1 <= len(args) <= 3 and all(type(x) is int for x in args))
            start, end = (0, args[0]) if len(args) == 1 else args[:2]
            step = args[2] if len(args) == 3 else (1 if end >= start else -1)
            _require(step != 0 and (start == end or (end > start) == (step > 0)))
            seq = range(start, end, step)
            _require(len(seq) <= _MAX_COLLECTION)
            return list(seq)
        if name in ('contains', 'index', 'element'):
            _require(len(args) == 2 and type(args[0]) in ((list, frozenset) if name == 'contains' else (list,)))
            items, key = args
            _require(all(type(x) in (str, int, bool) for x in items))
            if name == 'element':
                _require(type(key) is int and key >= 0 and bool(items))
                return items[key % len(items)]
            _require(type(key) in (str, int, bool))
            matches = [i for i, x in enumerate(items) if type(x) is type(key) and x == key]
            if name == 'contains':
                return bool(matches)
            _require(bool(matches))
            return matches[0]
        if name in ('setunion', 'setintersection', 'setsubtract'):
            _require(len(args) == 2 if name == 'setsubtract' else 1 <= len(args) <= 16)
            _require(all(type(x) in (list, frozenset) and all(type(v) is str for v in x) for x in args))
            result = set(args[0])
            for seq in args[1:]:
                if name == 'setunion': result.update(seq)
                elif name == 'setintersection': result.intersection_update(seq)
                else: result.difference_update(seq)
                _require(len(result) <= _MAX_COLLECTION)
            return _bounded(frozenset(result))
        if name in ('alltrue', 'anytrue'):
            _require(len(args) == 1 and type(args[0]) is list)
            _require(all(type(x) is bool or (type(x) is str and x in ('true','false')) for x in args[0]))
            flags = [x is True or x == 'true' for x in args[0]]
            return all(flags) if name == 'alltrue' else any(flags)
        if name in ('join', 'split'):
            _require(len(args) == 2 and type(args[0]) is str and args[0].isascii())
            sep, items = args
            if name == 'join':
                _require(type(items) is list and all(type(x) is str and x.isascii() for x in items))
                return _bounded(sep.join(items))
            _require(bool(sep) and type(items) is str and items.isascii())
            return _bounded(items.split(sep))
        if name in ('lower', 'upper'):
            _require(len(args) == 1 and type(args[0]) is str and args[0].isascii())
            return _bounded(args[0].lower() if name == 'lower' else args[0].upper())
        if name == 'sum':
            _require(len(args) == 1 and type(args[0]) is list and bool(args[0]))
            args = args[0]
        _require(bool(args) and all(type(x) is int for x in args))
        return _bounded(sum(args) if name == 'sum' else min(args) if name == 'min' else max(args))
    if name in ('flatten', 'zipmap', 'compact', 'slice', 'chunklist'):
        # Validate all operands, including discarded entries. Preserve the
        # existing bounded literal contract; never resolve symbolic IDs here.
        args = [_bounded(x) for x in args]
        _require(len(args) == {'flatten': 1, 'zipmap': 2, 'compact': 1,
                               'slice': 3, 'chunklist': 2}[name])
        items = args[0]
        _require(type(items) is list)
        if name == 'flatten':
            result = []
            def visit(seq):
                for item in seq:
                    if type(item) is list:
                        visit(item)
                    else:
                        # Maps are leaves: do not flatten lists inside them.
                        _require(type(item) is not frozenset and len(result) < _MAX_COLLECTION)
                        result.append(item)
            visit(items)
            return _bounded(result)
        if name == 'zipmap':
            values = args[1]
            _require(type(values) is list and len(items) == len(values)
                     and all(type(k) is str and k != '__is_block__' for k in items)
                     and all(type(v) in (str, int, bool) for v in values)
                     and len({type(v) for v in values}) <= 1)
            return dict(zip(items, values))
        if name == 'compact':
            _require(all(type(v) is str for v in items))
            return [v for v in items if v != '']
        if name == 'slice':
            start, end = args[1:]
            _require(type(start) is int and type(end) is int
                     and 0 <= start <= end <= len(items))
            return items[start:end]
        size = args[1]
        _require(type(size) is int and 1 <= size <= _MAX_INT
                 and all(type(v) in (str, int, bool) for v in items)
                 and len({type(v) for v in items}) <= 1)
        return _bounded([items[i:i+size] for i in range(0, len(items), size)])
    if name in ('tostring', 'tonumber', 'tobool', 'tolist', 'tomap'):
        _require(len(args) == 1)
        value = _bounded(args[0])
        if name == 'tostring':
            return _literal_string(value)
        if name == 'tonumber':
            if type(value) is int:
                return value
            # Only canonical decimal integers within the existing exact range.
            _require(type(value) is str and re.fullmatch(r'0|-?[1-9][0-9]{0,15}', value))
            number = int(value)
            _require(abs(number) <= _MAX_INT)
            return number
        if name == 'tobool':
            if type(value) is bool:
                return value
            _require(type(value) is str and value in ('true', 'false'))
            return value == 'true'
        _require(type(value) is (list if name == 'tolist' else dict))
        items = value if name == 'tolist' else list(value.values())
        kinds = {type(item) for item in items}
        _require(kinds <= {str, int, bool})
        # Only unification with an explicit string operand is supported.
        # No arbitrary nested type inference or unordered set-to-list indexing.
        if len(kinds) > 1:
            _require(str in kinds)
            return ([_literal_string(x) for x in value] if name == 'tolist'
                    else {k: _literal_string(v) for k, v in value.items()})
        return value
    # Closed literal collection operations. Validate the entire operand even
    # where the operation would discard values; do not inspect unknown IDs.
    if name in ('keys', 'values', 'sort', 'reverse', 'distinct', 'concat'):
        args = [_bounded(x) for x in args]
        if name in ('keys', 'values'):
            _require(len(args) == 1 and type(args[0]) is dict)
            mapping = args[0]
            keys = sorted(mapping)
            _require(all(k.isascii() for k in keys))
            if name == 'keys':
                return keys
            items = [mapping[k] for k in keys]
        else:
            _require((1 <= len(args) <= 16 if name == 'concat' else len(args) == 1)
                     and all(type(x) is list for x in args))
            items = [v for arg in args for v in arg]
        # Avoid implicit collection element coercion, numeric precision loss,
        # and equality/order on provider-dependent symbolic identifiers.
        _require(len(items) <= _MAX_COLLECTION and len({type(x) for x in items}) <= 1
                 and all(type(x) in (str, int, bool) for x in items))
        if name == 'sort':
            _require(all(type(x) is str and x.isascii() for x in items))
            return sorted(items)
        if name == 'reverse':
            return list(reversed(items))
        if name == 'distinct':
            return list(dict.fromkeys(items))
        return items
    if name == 'cidrsubnet':
        _require(len(args) == 3 and type(args[0]) is str and all(type(x) is int for x in args[1:]))
        prefix, bits, index = args
        _require('/' in prefix)
        net = ipaddress.ip_network(prefix, strict=True)
        _require(net.version == 4 and 0 <= bits <= 32-net.prefixlen and 0 <= index < 2**bits)
        length = net.prefixlen + bits
        return str(ipaddress.IPv4Network((int(net.network_address)+(index << (32-length)), length)))
    if name == 'lookup':
        _require(len(args) == 3 and type(args[0]) is dict and type(args[1]) is str)
        mapping, key, default = args
        # Avoid Terraform implicit conversions and heterogeneous map ambiguity.
        _require(type(default) in (str, int, bool) and all(type(v) is type(default) for v in mapping.values()))
        return mapping.get(key, default)
    if name == 'merge':
        _require(1 <= len(args) <= 16 and all(type(x) is dict for x in args))
        result = {}
        for arg in args:
            result.update(arg)
        _require(len(result) <= _MAX_COLLECTION)
        return result
    if name == 'toset':
        _require(len(args) == 1 and type(args[0]) in (list, frozenset))
        _require(len(args[0]) <= _MAX_COLLECTION and all(type(x) is str for x in args[0]))
        return frozenset(args[0])
    if name == 'length':
        _require(len(args) == 1 and (type(args[0]) in (list, dict, frozenset) or (type(args[0]) is str and args[0].isascii())))
        return len(args[0])
    raise _Unresolved()


def _literal_conditional_shape(value):
    # Exact tuple/object shape only; no implicit conversion of branches.
    if type(value) is list:
        return (list, tuple(_literal_conditional_shape(x) for x in value))
    if type(value) is dict:
        return (dict, tuple((k, _literal_conditional_shape(value[k])) for k in sorted(value)))
    _require(type(value) in (str, int, bool))
    return type(value)


class _Expression:
    """Small recursive descent evaluator over a closed token grammar."""
    def __init__(self, text, lookup, work=None):
        _require(len(text) <= 2048)
        self.tokens = []
        text = text.strip()
        pos = 0
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            _require(m is not None and len(self.tokens) < 256)
            self.tokens.append(next((i, x) for i, x in enumerate(m.groups()) if x is not None))
            pos = m.end()
        self.i = 0
        self.lookup = lookup
        self.bindings = {}
        self.for_depth = 0
        self.work = work if work is not None else [10000]

    def word(self, word):
        return self.i < len(self.tokens) and self.tokens[self.i] == (0, word)

    def subexpression(self, tokens, bindings):
        _require(bool(tokens))
        self.work[0] -= 1
        _require(self.work[0] >= 0)
        child = object.__new__(_Expression)
        child.tokens, child.i, child.lookup = tokens, 0, self.lookup
        child.bindings, child.for_depth, child.work = bindings, self.for_depth + 1, self.work
        return child.parse()

    def segment(self, delimiters):
        start, stack = self.i, []
        pairs = {'(':')', '[':']', '{':'}'}
        while self.i < len(self.tokens):
            tok = self.tokens[self.i]
            if not stack and tok in delimiters:
                return self.tokens[start:self.i]
            if tok[0] == 3:
                if tok[1] in pairs:
                    stack.append(pairs[tok[1]])
                elif tok[1] in pairs.values():
                    _require(bool(stack) and stack.pop() == tok[1])
            self.i += 1
        raise _Unresolved()

    def comprehension(self, closing):
        # Bounded nested comprehensions. No grouping or implicit coercion.
        _require(self.for_depth < 4 and self.take() == (0, 'for'))
        names = []
        while True:
            kind, name = self.take()
            _require(kind == 0 and name not in names and name not in self.bindings and name not in {'var','local','count','each','module','data','self','path','terraform','true','false','null','for','in','if'} and not name.startswith('aws_'))
            names.append(name)
            if not self.peek(','):
                break
            self.take(','); _require(len(names) < 2)
        _require(self.take() == (0, 'in'))
        source = self.segment({(3, ':')}); self.take(':')
        collection = self.subexpression(source, self.bindings)
        _require(type(collection) in (list, dict, frozenset) and len(collection) <= _MAX_COLLECTION)
        choices = (sorted(collection.items()) if type(collection) is dict else
                   [(v,v) for v in sorted(collection)] if type(collection) is frozenset else list(enumerate(collection)))
        first = self.segment({(3, '=>'), (3, closing), (0, 'if')})
        second = None
        if closing == '}':
            self.take('=>')
            second = self.segment({(3, closing), (0, 'if')})
        predicate = None
        if self.word('if'):
            self.take(); predicate = self.segment({(3, closing)})
        self.take(closing)
        _require(bool(first) and (second is None or bool(second)) and (predicate is None or bool(predicate)))
        result = [] if closing == ']' else {}
        if not choices:
            # Without values we cannot validate arbitrary bodies. Only a bare
            # identity projection is admitted; unknown/external functions stay blocked.
            _require(closing == ']' and predicate is None and first == [(0, names[-1])])
            return result
        for key, value in choices:
            bindings = {**self.bindings, names[-1]: value}
            if len(names) == 2:
                bindings[names[0]] = key
            # Evaluate even filtered-out bodies conservatively: no hidden invalid
            # or unsupported expression can be mistaken for a supported one.
            a = _bounded(self.subexpression(first, bindings))
            b = _bounded(self.subexpression(second, bindings)) if second is not None else None
            if predicate is not None:
                flag = self.subexpression(predicate, bindings)
                _require(type(flag) is bool)
                if not flag:
                    continue
            if closing == ']':
                result.append(a)
            else:
                _require(type(a) is str and a not in result)
                result[a] = b
            _bounded(result)
        return result

    def peek(self, char):
        return self.i < len(self.tokens) and self.tokens[self.i] == (3, char)

    def take(self, char=None):
        _require(self.i < len(self.tokens))
        tok = self.tokens[self.i]
        if char is not None:
            _require(tok == (3, char))
        self.i += 1
        return tok

    def parse(self):
        value = self.expr(0)
        _require(self.i == len(self.tokens))
        return value

    def expr(self, depth, minimum=0):
        _require(depth <= 24)
        if self.peek('-') or self.peek('!'):
            _, op = self.take()
            value = self.expr(depth+1, 7)
            if op == '-':
                _require(type(value) is int)
                value = -value
            else:
                _require(type(value) is bool)
                value = not value
        else:
            value = self.atom(depth+1)
        while self.i < len(self.tokens):
            kind, op = self.tokens[self.i]
            precedence = {'||':1, '&&':2, '==':3, '!=':3,
                          '<':4, '<=':4, '>':4, '>=':4,
                          '+':5, '-':5, '*':6, '%':6}.get(op, 0) if kind == 3 else 0
            if not precedence or precedence < minimum:
                break
            self.take()
            other = self.expr(depth+1, precedence+1)
            if op in ('&&', '||'):
                _require(type(value) is bool and type(other) is bool)
                value = (value and other) if op == '&&' else (value or other)
            elif op in ('==', '!='):
                _require(type(value) in (int, str, bool) and type(other) is type(value))
                value, other = _bounded(value), _bounded(other)
                value = (value == other) if op == '==' else (value != other)
            elif op in ('<', '<=', '>', '>='):
                _require(type(value) is int and type(other) is int)
                value = {'<': value < other, '<=': value <= other,
                         '>': value > other, '>=': value >= other}[op]
            else:
                _require(type(value) is int and type(other) is int)
                if op == '%':
                    _require(value >= 0 and other > 0)
                    value %= other
                else:
                    value = value+other if op=='+' else value-other if op=='-' else value*other
                _require(abs(value) <= _MAX_INT)
        if minimum == 0 and self.peek('?'):
            self.take('?')
            _require(type(value) is bool)
            yes = self.expr(depth+1)
            self.take(':')
            no = self.expr(depth+1)
            # Both branches must be independently known, with identical
            # exact primitive/tuple/object shape. No implicit conversion or
            # unknown suppression; unequal collection shapes stay unresolved.
            yes, no = _bounded(yes), _bounded(no)
            _require(_literal_conditional_shape(yes) == _literal_conditional_shape(no))
            value = yes if value else no
        return value

    def atom(self, depth):
        _require(depth <= 24)
        kind, token = self.take()
        if kind == 3 and token == '(':
            value = self.expr(depth+1)
            self.take(')')
        elif kind == 3 and token in ('[', '{'):
            closing = ']' if token == '[' else '}'
            if self.word('for'):
                value = self.comprehension(closing)
            else:
                if token == '[':
                    value = []
                    while not self.peek(']'):
                        _require(len(value) < _MAX_COLLECTION)
                        value.append(self.expr(depth+1))
                        if not self.peek(','):
                            break
                        self.take(',')
                    self.take(']')
                else:
                    value = {}
                    while not self.peek('}'):
                        _require(len(value) < _MAX_COLLECTION)
                        k, key = self.take()
                        _require(k in (0, 2))
                        key = _scalar(key)
                        _require(type(key) is str and key != '__is_block__' and key not in value)
                        _require(self.take() in ((3, '='), (3, ':')))
                        value[key] = self.expr(depth+1)
                        if not self.peek(','):
                            break
                        self.take(',')
                    self.take('}')
                value = _bounded(value)
        elif kind == 1:
            # Leading zeros are deliberately unsupported, as are floats and exponents.
            _require(token == '0' or not token.startswith('0'))
            value = int(token)
            _require(value <= _MAX_INT)
        elif kind == 2:
            value = _scalar(token)
            _require(type(value) is str)
        elif kind == 0:
            if token in ('true', 'false'):
                value = token == 'true'
            elif token in self.bindings:
                value = self.bindings[token]
            elif self.peek('.'):
                self.take('.')
                k, name = self.take()
                _require(k == 0)
                value = self.lookup(token, name)
                _require(value is not _MISSING)
            elif self.peek('('):
                self.take('(')
                args = []
                if not self.peek(')'):
                    while True:
                        _require(len(args) < 16)
                        args.append(self.expr(depth+1))
                        if not self.peek(','):
                            break
                        self.take(',')
                self.take(')')
                value = _function(token, args)
            else:
                raise _Unresolved()
        else:
            raise _Unresolved()
        legacy_projected = False
        while self.peek('.') or self.peek('['):
            if self.peek('.'):
                self.take('.')
                if self.peek('*'):
                    self.take('*')
                    _require(not legacy_projected and type(value) is list and len(value) <= _MAX_COLLECTION)
                    legacy_projected = True
                    while self.peek('.'):
                        self.take('.')
                        kind, name = self.take()
                        self.work[0] -= len(value)
                        _require(kind == 0 and self.work[0] >= 0 and
                                 all(type(item) is dict and name in item for item in value))
                        value = [item[name] for item in value]
                    continue
                k, index = self.take()
                _require(k == 0)
            else:
                self.take('[')
                index = self.expr(depth+1)
                self.take(']')
            if type(value) is dict:
                _require(type(index) is str and index in value)
            elif type(value) is list:
                _require(type(index) is int and 0 <= index < len(value))
            else:
                raise _Unresolved()
            value = value[index]
        return value


def _reference_steps(tail):
    """Parse a bounded exact traversal, retaining bracket expressions as tokens.

    Preserve the legacy attribute-only projection separately from full splat.
    Mixed splat forms and arbitrary operators outside brackets are unsupported.
    """
    expr = _Expression(tail, lambda *_: _MISSING)
    result = []
    while expr.i < len(expr.tokens):
        _require(len(result) < 16)
        if expr.peek('.'):
            expr.take('.')
            if expr.peek('*'):
                expr.take('*')
                result.append(('legacy_splat', None))
                continue
            kind, name = expr.take()
            _require(kind == 0)
            result.append(('attr', name))
        else:
            expr.take('[')
            if expr.peek('*'):
                expr.take('*'); expr.take(']')
                result.append(('splat', None))
            else:
                tokens = expr.segment({(3, ']')})
                expr.take(']')
                _require(bool(tokens))
                value = ' '.join(t[1] for t in tokens)
                _require(len(value) <= 256)
                result.append(('index', value))
    _require(sum(k == 'splat' for k, _ in result) <= 3)
    if any(k == 'legacy_splat' for k, _ in result):
        _require(sum(k == 'legacy_splat' for k, _ in result) == 1 and
                 not any(k == 'splat' for k, _ in result))
    return result


def _splat_tail(steps):
    """Return the element traversal and the traversal on the projected list."""
    if steps[0][0] == 'splat':
        return steps[1:], []
    end = 1
    while end < len(steps) and steps[end][0] == 'attr':
        end += 1
    return steps[1:end], steps[end:]


def _canonical_reference_tail(tail, evaluate):
    """Freeze known indices while repetition context is still available."""
    try:
        parts = []
        for kind, value in _reference_steps(tail):
            if kind == 'attr': parts.append('.' + value)
            elif kind == 'splat': parts.append('[*]')
            elif kind == 'legacy_splat': parts.append('.*')
            else:
                key = evaluate('${' + value + '}')
                if type(key) is int and 0 <= key < _MAX_COLLECTION:
                    parts.append(f'[{key}]')
                elif type(key) is str and _scalar(key) is not _MISSING:
                    parts.append('[' + json.dumps(key, ensure_ascii=False) + ']')
                else: return None
        return ''.join(parts)
    except _Unresolved:
        return None


def _evaluate(raw, lookup, depth=0, budget=None, work=None):
    if budget is None:
        budget = [2048]
    budget[0] -= 1
    _require(depth <= 12 and budget[0] >= 0)
    if type(raw) is list:
        _require(len(raw) <= _MAX_COLLECTION)
        return [_evaluate(x, lookup, depth+1, budget, work) for x in raw]
    if type(raw) is dict:
        _require(len(raw) <= _MAX_COLLECTION)
        result = {}
        for k, v in raw.items():
            key = _scalar(k)
            _require(type(key) is str and key not in result and key != '__is_block__')
            result[key] = _evaluate(v, lookup, depth+1, budget, work)
        return result
    if type(raw) is str and raw.startswith('${') and raw.endswith('}'):
        return _Expression(raw[2:-1], lookup, work).parse()
    return _bounded(raw)


def _convert_composite_type(constraint, value):
    """Bounded composite types and explicitly defaulted optional fields.

    Canonical integer strings may convert to number; known extra object
    fields may be dropped. Optional fields without a non-null default preserve a typed null.
    Unknown values are never replaced. Defaults are closed literals.
    """
    if not isinstance(constraint, str) or len(constraint) > 2048:
        return _MISSING
    text = constraint.strip()
    if text.startswith('${') and text.endswith('}'):
        text = text[2:-1].strip()
    token = re.compile(r'\s*([A-Za-z_][A-Za-z0-9_-]*|"[^"\\\r\n]*"|-?[0-9]{1,16}|[(){}\[\],=:])', re.ASCII)
    tokens = []; pos = 0
    while pos < len(text):
        m = token.match(text, pos)
        if not m or len(tokens) >= 512:
            return _MISSING
        tokens.append(m[1]); pos = m.end()
    def take(expected=None):
        _require(bool(tokens))
        got = tokens.pop(0)
        _require(expected is None or got == expected)
        return got
    def sequence(close, item):
        items = []
        while tokens and tokens[0] != close:
            _require(len(items) < _MAX_COLLECTION)
            items.append(item())
            if tokens and tokens[0] == ',': take(',')
            elif tokens and tokens[0] != close: raise _Unresolved()
        take(close)
        return items
    def literal(depth=0):
        _require(depth <= 12)
        t = take()
        if t == '[': return sequence(']', lambda: literal(depth+1))
        if t == '{':
            def field():
                key = take().strip('"')
                _require(_IDENT.fullmatch(key) and take() in ('=', ':'))
                return key, literal(depth+1)
            pairs = sequence('}', field)
            result = dict(pairs); _require(len(result) == len(pairs))
            return result
        if t == 'true': return True
        if t == 'false': return False
        if t.startswith('"'): return _bounded(t)
        if re.fullmatch(r'-?(?:0|[1-9][0-9]*)', t): return _bounded(int(t))
        raise _Unresolved()
    def parse(depth=0, optional_allowed=False):
        _require(depth <= 12)
        name = take()
        if name in ('string', 'number', 'bool'): return name
        if name in ('list', 'map'):
            take('('); child = parse(depth+1); take(')'); return (name, child)
        if name == 'tuple':
            take('('); take('['); children = sequence(']', lambda: parse(depth+1)); take(')')
            return (name, children)
        if name == 'optional':
            _require(optional_allowed)
            take('('); child = parse(depth+1)
            default = None
            if tokens and tokens[0] == ',':
                take(',')
                # Only the explicit null token, never the string or an unresolved expression.
                if tokens and tokens[0] == 'null': take('null')
                else: default = convert(child, literal(depth+1))
            take(')')
            return (name, child, default)
        if name == 'object':
            take('('); take('{')
            def field():
                k = take().strip('"')
                _require(_IDENT.fullmatch(k) and take() in ('=', ':'))
                return k, parse(depth+1, optional_allowed=True)
            pairs = sequence('}', field); fields = dict(pairs)
            _require(len(fields) == len(pairs)); take(')'); return (name, fields)
        raise _Unresolved()
    def convert(schema, v):
        if schema == 'string': _require(type(v) is str); return v
        if schema == 'number':
            if type(v) is str and re.fullmatch(r'-?(?:0|[1-9][0-9]{0,15})', v):
                v = int(v)
            _require(type(v) in (int, float) and (type(v) is not int or abs(v) <= _MAX_INT)); return v
        if schema == 'bool': _require(type(v) is bool); return v
        name, child = schema[:2]
        if name == 'optional': return schema[2] if v is None else convert(child, v)
        if name == 'list':
            _require(type(v) is list); return [convert(child, x) for x in v]
        if name == 'map':
            _require(type(v) is dict); return {k: convert(child, x) for k, x in v.items()}
        if name == 'tuple':
            _require(type(v) is list and len(v) == len(child))
            return [convert(t, x) for t, x in zip(child, v)]
        _require(name == 'object' and type(v) is dict)
        out = {}
        for k, t in child.items():
            if k in v: out[k] = convert(t, v[k])
            else:
                _require(isinstance(t, tuple) and t[0] == 'optional')
                out[k] = t[2]
        return out
    try:
        schema = parse(); _require(not tokens)
        return _bounded(convert(schema, value), typed_null=True)
    except (_Unresolved, RecursionError, ValueError, TypeError):
        return _MISSING


def _matches_type(constraint, value):
    return _convert_composite_type(constraint, value) is not _MISSING


def _var_value(spec, raw):
    # Validation/ephemeral/unsupported type constraints are not implemented; never
    # treat their defaults as verified. Never expand a sensitive declaration.
    if not isinstance(spec, dict) or set(spec) - _VAR_KEYS:
        return _MISSING
    if spec.get('sensitive', False) is not False or type(spec.get('nullable', True)) is not bool:
        return _MISSING
    # An explicit null for a non-nullable variable with a declared default
    # selects that default. Do not substitute a default for unknown/sensitive
    # inputs, nullable values, missing values, or an invalid/null default.
    if raw is None and spec.get('nullable', True) is False:
        raw = spec.get('default', _MISSING)
        if raw is None: return _MISSING
    try:
        value = _bounded(raw, typed_null=isinstance(spec.get('type'), str))
    except _Unresolved:
        return _MISSING
    constraint = spec.get('type')
    if constraint is None and 'type' not in spec:
        return value
    if not isinstance(constraint, str):
        return _MISSING
    # python-hcl2 represents a primitive type traversal as ${string} (or bare
    # string in older serializers). Bounded integer coercion via composite fallback.
    name = constraint.strip()
    if name.startswith('${') and name.endswith('}'):
        name = name[2:-1].strip()
    if name == 'any':
        # Keep the resolved Terraform input shape without type conversion.
        return value
    matches = {'string': type(value) is str, 'number': type(value) in (int, float),
               'bool': type(value) is bool}
    if matches.get(name, False):
        return value
    if re.fullmatch(r'set\s*\(\s*string\s*\)', name) and type(value) is list and all(type(x) is str for x in value):
        return frozenset(value)
    if (re.fullmatch(r'map\s*\(\s*any\s*\)', name) and type(value) is dict and value
            and all(type(item) is str for item in value.values())):
        return value
    if (re.fullmatch(r'list(?:\s*\(\s*any\s*\))?', name) and type(value) is list and value
            and all(type(item) is str for item in value)):
        return value
    collection = re.fullmatch(r'(list|map)\s*\(\s*(string|number|bool)\s*\)', name)
    if collection:
        kind, primitive = collection.groups()
        if (kind == 'list' and type(value) is list) or (kind == 'map' and type(value) is dict):
            items = value if kind == 'list' else value.values()
            types = {'string': (str,), 'number': (int, float), 'bool': (bool,)}[primitive]
            if all(type(x) in types for x in items):
                return value
    return _convert_composite_type(constraint, value)


def _allowed_value(resource_type, path, value):
    """Expand only allowlisted configuration literals."""
    if not path:
        return False
    # Prefix lists are declaration evidence only. Do not add them to the
    # repeated/direct network profile or infer deployed list membership.
    if resource_type in ('aws_ec2_managed_prefix_list','aws_ec2_managed_prefix_list_entry'):
        if resource_type == 'aws_ec2_managed_prefix_list':
            if path == ('address_family',): return type(value) is str and value in ('IPv4','IPv6')
            if path == ('max_entries',): return type(value) is int and 1 <= value <= 512
            if len(path)!=3 or path[0]!='entry' or type(path[1]) is not int or path[2]!='cidr': return False
        elif path!=('cidr',): return False
        try: return type(value) is str and '/' in value and '%' not in value and bool(ipaddress.ip_network(value,strict=True))
        except ValueError: return False
    if resource_type not in _NETWORK_TYPES:
        from backend.iac.managed_service_config import allowed_hcl_config_value
        return allowed_hcl_config_value(resource_type, path, value)
    if len(path) >= 3 and path[0] in _RULE_BLOCKS and type(path[1]) is int:
        slot = path[2:]
    else:
        slot = path
    field = slot[0]
    if not isinstance(field, str):
        return False
    # Scalar inside a single list is supported; nested collections and
    # whole-list evaluation are later work.
    if field in ('cidr_blocks', 'ipv6_cidr_blocks', 'private_ips'):
        if len(slot) != 2 or type(slot[1]) is not int:
            return False
    elif len(slot) != 1:
        return False
    if field in ('cidr_block', 'cidr_blocks', 'destination_cidr_block', 'cidr_ipv4'):
        try:
            return type(value) is str and ipaddress.ip_network(value, strict=True).version == 4 and '/' in value
        except ValueError:
            return False
    if field in ('ipv6_cidr_block','ipv6_cidr_blocks','destination_ipv6_cidr_block','cidr_ipv6'):
        # Policy declarations only; do not create IPv6 endpoint/IPAM support.
        if resource_type not in ('aws_security_group','aws_security_group_rule','aws_vpc_security_group_ingress_rule','aws_vpc_security_group_egress_rule','aws_network_acl','aws_default_network_acl','aws_network_acl_rule','aws_route','aws_route_table','aws_default_route_table'):
            return False
        try: return type(value) is str and '/' in value and '%' not in value and ipaddress.ip_network(value,strict=True).version==6
        except ValueError: return False
    if field in ('icmp_type','icmp_code'):
        return resource_type in ('aws_network_acl','aws_default_network_acl','aws_network_acl_rule') and type(value) is int and -1<=value<=255
    if field in ('private_ip', 'private_ips'):
        try:
            return type(value) is str and ipaddress.ip_address(value).version == 4
        except ValueError:
            return False
    if field in ('from_port', 'to_port'):
        return type(value) is int and -1 <= value <= 65535
    if field in ('rule_no', 'rule_number'):
        return type(value) is int and 1 <= value <= 32766
    if field in ('protocol', 'ip_protocol'):
        return type(value) is str and (value in ('-1', 'tcp', 'udp', 'icmp', 'icmpv6', 'all') or
                                      (re.fullmatch(r'[0-9]{1,3}', value) is not None and int(value) <= 255))
    if field in ('action', 'rule_action'):
        return type(value) is str and value in ('allow', 'deny')
    if field in ('egress', 'self', 'map_public_ip_on_launch', 'associate_public_ip_address'):
        return type(value) is bool
    if field == 'availability_zone':
        return type(value) is str and re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9][a-z]', value) is not None
    if resource_type == 'aws_instance' and field == 'ami':
        return type(value) is str and re.fullmatch(r'ami-[0-9a-f]{8,17}', value) is not None
    if resource_type == 'aws_instance' and field == 'instance_type':
        return type(value) is str and re.fullmatch(r'[a-z0-9]+\.[a-z0-9]+', value) is not None
    return False


def resolve_root_documents(documents, overrides=None, *, expand_repetitions=False, _scope_export=None,
                           _inactive_export=None, _association_subnet_keys=None):
    """Resolve a bounded pure expression subset in a submitted root document set.

    Pure transformation: returned documents are new objects, inputs untouched.
    An optional explicitly selected tfvars mapping overrides defaults; no
    environment, automatic discovery, secret expansion or external lookup.
    Unresolved expressions remain intact for the existing restriction gate.
    """
    if not isinstance(documents, list) or not documents or not all(isinstance(d, dict) for d in documents):
        raise ValueError('Invalid root document set')
    definitions = {}
    for doc in documents:
        for block in doc.get('variable', []):
            for name, spec in block.items():
                if name == '__is_block__':
                    continue
                name = clean_value(name)
                if name in definitions:
                    raise ValueError('Duplicate Terraform variable declarations')
                definitions[name] = spec
    if overrides is not None:
        if not isinstance(overrides, dict) or any(k not in definitions for k in overrides):
            raise ValueError('tfvars contains undeclared variables or unsupported entries')
    values = {}
    for name, spec in definitions.items():
        raw = (overrides or {}).get(name, spec.get('default', _MISSING) if isinstance(spec, dict) else _MISSING)
        values[name] = _var_value(spec, raw)
        if isinstance(spec, dict) and 'default' in spec and _var_value(spec, spec['default']) is _MISSING:
            # An explicit override must not legitimize an invalid/unsupported default.
            values[name] = _MISSING
    locals_raw = {}
    for doc in documents:
        for block in doc.get('locals', []):
            for raw_name, spec in block.items():
                if raw_name == '__is_block__':
                    continue
                name = clean_value(raw_name)
                if name in locals_raw:
                    raise ValueError('Duplicate Terraform local declarations')
                locals_raw[name] = spec
    if len(locals_raw) > 512 or len(definitions) > 512:
        raise ValueError('Terraform variable/local declaration limit exceeded')
    cache, active = {}, set()
    iteration = {}
    # Bound total expression evaluations across a root to avoid repeated work.
    remaining = [10000]
    comprehension_work = [10000]
    def lookup(scope, name):
        if scope == 'var':
            return values.get(name, _MISSING)
        if scope != 'local':
            return iteration.get((scope, name), _MISSING)
        if name in cache:
            return cache[name]
        if name not in locals_raw or name in active or len(active) >= 32:
            return _MISSING
        active.add(name)
        try:
            saved = dict(iteration)
            iteration.clear()
            try:
                result = safe_evaluate(locals_raw[name])
            finally:
                iteration.update(saved)
            cache[name] = result
            return result
        finally:
            active.remove(name)
    def safe_evaluate(value):
        remaining[0] -= 1
        if remaining[0] < 0:
            return _MISSING
        try:
            # Revalidate the result tree: prevents shared collection expansion
            # beyond the bounded shape and rejects unsupported values.
            return _bounded(_evaluate(value, lookup, work=comprehension_work))
        except (_Unresolved, ValueError, OverflowError, RecursionError):
            return _MISSING
    count = 0
    def walk(value, typ, path=(), depth=0):
        nonlocal count
        if depth > 64:
            raise ValueError('Terraform value nesting exceeds supported limit')
        if isinstance(value, dict):
            return {k: walk(v, typ, (*path, clean_value(k)), depth+1) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v, typ, (*path, i), depth+1) for i, v in enumerate(value)]
        if isinstance(value, str):
            # Only unquoted whole expressions; never expand arbitrary strings.
            if value.startswith('${') and value.endswith('}'):
                # Resolve a single indexed symbolic reference without substituting a real ID.
                if expand_repetitions:
                    match = re.fullmatch(r'\$\{\s*(aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*)\[([^\[\]{}]{1,256})\]\.([A-Za-z_][A-Za-z0-9_]*)\s*\}', value)
                    if match:
                        address, expression, attribute = match.groups()
                        key = safe_evaluate('${' + expression + '}')
                        suffix = instance_suffix(key, address.split('.', 1)[0])
                        # References are still symbolic; never claim runtime values.
                        if suffix is not None:
                            return '${' + address + suffix + '.' + attribute + '}'
                # Preserve symbolic traversals, but freeze every literal index
                # while the resource/dynamic iteration context is available.
                if expand_repetitions and _scope_export is not None and len(value) <= 2048:
                    match = re.fullmatch(r'\$\{\s*((?:module|var|local|aws_[A-Za-z0-9_]+)\.[A-Za-z_][A-Za-z0-9_-]*)(.*?)\s*\}', value, re.ASCII)
                    if match:
                        address, tail = match.groups()
                        canonical = _canonical_reference_tail(tail, safe_evaluate)
                        # Ordinary literal var expressions must still go through
                        # the field-specific literal evaluator below.
                        if canonical is not None and not address.startswith('var.'):
                            return '${' + address + canonical + '}'
                        if canonical is not None:
                            value = '${' + address + canonical + '}'
                candidate = safe_evaluate(value)
                allowed = candidate is not _MISSING and _allowed_value(typ, path, candidate)
                # Whole lists only at the existing bounded network-list slots.
                if type(candidate) is list and candidate:
                    allowed = all(_allowed_value(typ, (*path, i), item) for i, item in enumerate(candidate))
                if allowed:
                    count += 1
                    return candidate
        return value
    def instance_suffix(key, resource_type):
        if type(key) is int and 0 <= key < 300:
            return f'[{key}]'
        if type(key) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key, re.ASCII):
            return '["' + key + '"]'
        if resource_type in ('aws_subnet', 'aws_route_table_association') and _scope_export is not None:
            return ipv4_cidr_instance_suffix(key)
        return None

    # Dynamic blocks are atomic per resource: leave the original marker if any
    # block cannot be proven. Never drop a partially evaluated policy.
    dynamic_budget = [3000, 5 * 1024 * 1024]
    def expand_dynamic(attrs, typ):
        if not isinstance(attrs, dict) or 'dynamic' not in attrs:
            return walk(attrs, typ)
        supported = {
            'aws_security_group': {'ingress', 'egress'},
            'aws_network_acl': {'ingress', 'egress'},
            'aws_default_network_acl': {'ingress', 'egress'},
            'aws_route_table': {'route'},
            'aws_default_route_table': {'route'},
        }.get(typ, set())
        raw = attrs['dynamic']
        if not supported or type(raw) is not list or not raw:
            return walk(attrs, typ)
        base = {k:v for k,v in attrs.items() if k != 'dynamic'}
        generated = {}
        saved = dict(iteration)
        try:
            for block in raw:
                from backend.iac.dynamic_declaration import dynamic_spec
                label, iterator, expression, body = dynamic_spec(block)
                _require(label in supported and label not in generated)
                collection = safe_evaluate(expression)
                _require(type(collection) in (dict,list,frozenset))
                choices = sorted(collection.items()) if type(collection) is dict else [(v,v) for v in sorted(collection)] if type(collection) is frozenset else enumerate(collection)
                fields = ({'protocol','from_port','to_port','cidr_blocks','security_groups','self','description'} if typ == 'aws_security_group' else
                          {'protocol','from_port','to_port','cidr_block','rule_no','action'} if label != 'route' else
                          {'cidr_block','gateway_id','nat_gateway_id','network_interface_id','transit_gateway_id','vpc_peering_connection_id'})
                _require(bool(body) and set(body) <= fields)
                existing = base.get(label, [])
                _require(type(existing) is list and all(type(v) is dict for v in existing))
                rows = []
                for key, item in choices:
                    dynamic_budget[0] -= 1
                    if dynamic_budget[0] < 0:
                        raise ValueError('Expanded dynamic block limit: 3000')
                    iteration[(iterator,'key')] = key
                    iteration[(iterator,'value')] = item
                    row = clean_value(walk(body, typ, (label, len(existing)+len(rows))))
                    # Only known network literals and exact symbolic IDs may survive.
                    from backend.iac.resource_address import parse_reference
                    for field, value in row.items():
                        path = (label,0,field)
                        if field == 'description':
                            _require(type(value) is str and '${' not in value and '%{' not in value)
                        elif field == 'self':
                            _require(type(value) is bool)
                        elif field == 'security_groups':
                            _require(type(value) is list and all(parse_reference(x, attribute='id', wrapped_only=True, aws_only=True) for x in value))
                        elif field.endswith('_id'):
                            _require((field == 'gateway_id' and value == 'local') or bool(parse_reference(value, attribute='id', wrapped_only=True, aws_only=True)))
                        elif field == 'cidr_blocks':
                            _require(type(value) is list and all(_allowed_value(typ,(*path,i),x) for i,x in enumerate(value)))
                        else:
                            _require(_allowed_value(typ,path,value))
                    required = {'protocol','from_port','to_port'} if typ == 'aws_security_group' else {'protocol','from_port','to_port','rule_no','action','cidr_block'} if label != 'route' else {'cidr_block'}
                    _require(required <= set(row))
                    if typ == 'aws_security_group':
                        _require(bool(row.get('cidr_blocks') or row.get('security_groups') or row.get('self') is True))
                    if label == 'route':
                        _require(sum(k.endswith('_id') for k in row)==1)
                    dynamic_budget[1] -= len(json.dumps(row, ensure_ascii=True))
                    if dynamic_budget[1] < 0:
                        raise ValueError('Expanded dynamic attributes exceed 5 MiB')
                    rows.append(row)
                    iteration.clear(); iteration.update(saved)
                generated[label] = rows
            # A zero-iteration block is absent, not an explicit empty attribute.
            # Keep gate for empty-only directions to avoid assuming provider defaults.
            if any(not rows and not base.get(label) for label,rows in generated.items()):
                raise _Unresolved()
            result = walk(base, typ)
            for label,rows in generated.items():
                if rows:
                    result[label] = result.get(label, []) + rows
            return result
        except _Unresolved:
            iteration.clear(); iteration.update(saved)
            return walk(attrs, typ)
        finally:
            iteration.clear(); iteration.update(saved)

    resolved = []
    declarations = set()
    total_instances = 0
    expanded_bytes = 0
    for doc in documents:
        blocks = []
        for block in doc.get('resource', []):
            for typ, instances in block.items():
                for name, attrs in instances.items():
                    base = (clean_value(typ), clean_value(name))
                    if expand_repetitions and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', base[1], re.ASCII):
                        raise ValueError('Unsupported Terraform declaration name')
                    if expand_repetitions and base in declarations:
                        raise ValueError('Duplicate Terraform resource IDs (declarations)')
                    declarations.add(base)
                    choices = None
                    association_input = None
                    if expand_repetitions and isinstance(attrs, dict) and base[0] in _NETWORK_TYPES:
                        if 'count' in attrs and 'for_each' not in attrs:
                            n = safe_evaluate(attrs['count'])
                            if type(n) is int and 0 <= n <= _MAX_COLLECTION:
                                choices = [(i, {('count', 'index'): i}) for i in range(n)]
                        elif 'for_each' in attrs and 'count' not in attrs:
                            mapping = safe_evaluate(attrs['for_each'])
                            if type(mapping) is frozenset:
                                mapping = {v:v for v in mapping}
                            if type(mapping) is dict and all(instance_suffix(k, base[0]) is not None for k in mapping):
                                choices = [(k, {('each', 'key'): k, ('each', 'value'): mapping[k]}) for k in sorted(mapping)]
                            elif (mapping is _MISSING and _association_subnet_keys
                                  and base[0] == 'aws_route_table_association'
                                  and type(attrs['for_each']) is str and type(attrs.get('subnet_id')) is str
                                  and _EACH_VALUE.fullmatch(attrs['subnet_id'])):
                                argument = _VAR.fullmatch(attrs['for_each'])
                                keys = _association_subnet_keys.get(argument[1]) if argument else None
                                if keys and all(instance_suffix(key, base[0]) is not None for key in keys):
                                    association_input = argument[1]
                                    choices = [(key, {('each', 'key'): key}) for key in sorted(keys)]
                    if choices is None:
                        blocks.append({typ: {name: expand_dynamic(attrs, base[0]) if expand_repetitions and isinstance(attrs, dict) and not any(k in attrs for k in ('count','for_each')) else walk(attrs, base[0])}})
                        total_instances += 1
                    else:
                        if not choices and _inactive_export is not None:
                            # Keep fixed-code syntax findings for zero instances; do not
                            # invent an instance, evaluate its body, or expose values.
                            from backend.iac.dynamic_declaration import inspect_inactive_resource
                            _inactive_export.extend(inspect_inactive_resource(attrs, declared_variables=set(definitions), declared_locals=set(locals_raw)))
                            if 'provider' in attrs:
                                _inactive_export.append('INACTIVE_PROVIDER_BINDING_NOT_MODELED')
                        # Bound expansion before cloning. Preserve source declarations separately
                        # via input digest and caller's mandatory packet-analysis restriction.
                        if total_instances + len(choices) > 300:
                            raise ValueError('Expanded Terraform resource limit: 300')
                        body = {k:v for k,v in attrs.items() if k not in ('count','for_each')}
                        if association_input is not None:
                            # Freeze the key in scope, then let the module pass
                            # bind the opaque subnet ID in its typed field.
                            body['subnet_id'] = '${var.' + association_input + '[each.key]}'
                        if expanded_bytes + len(json.dumps(body, ensure_ascii=True)) * len(choices) > 5 * 1024 * 1024:
                            raise ValueError('Expanded Terraform attributes exceed 5 MiB')
                        for key, scope in choices:
                            iteration.update(scope)
                            try:
                                result = expand_dynamic(body, base[0])
                                expanded_bytes += len(json.dumps(result, ensure_ascii=True))
                                if expanded_bytes > 5 * 1024 * 1024:
                                    raise ValueError('Expanded Terraform attributes exceed 5 MiB')
                                blocks.append({typ: {base[1]+instance_suffix(key, base[0]): result}})
                            finally:
                                iteration.clear()
                        total_instances += len(choices)
                        count += 1
                    if expand_repetitions and total_instances > 300:
                        raise ValueError('Expanded Terraform resource limit: 300')
        resolved.append({**doc, 'resource': blocks} if 'resource' in doc else dict(doc))
    if _scope_export is not None:
        def evaluate_in_scope(value, context=None):
            saved = dict(iteration)
            iteration.clear()
            iteration.update(context or {})
            try:
                return safe_evaluate(value)
            finally:
                iteration.clear()
                iteration.update(saved)
        _scope_export.append(evaluate_in_scope)
    return resolved, count
