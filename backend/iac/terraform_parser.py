import ipaddress
import json
import math
import re

from backend.models.infrastructure import InfrastructureResource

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
_TOKEN = re.compile(r'\s*(?:([A-Za-z_][A-Za-z0-9_-]*)|([0-9]{1,16})|("[^"\\\r\n]*")|(=>|[.(),\[\]{}:+*\-]))', re.ASCII)


class _Unresolved(Exception):
    pass


def _require(condition):
    if not condition:
        raise _Unresolved()


def _bounded(value, depth=0, budget=None):
    """Copy/validate a literal tree; reject ambiguous keys and unsafe templates."""
    if budget is None:
        budget = [2048]
    budget[0] -= 1
    _require(depth <= 12 and budget[0] >= 0)
    if type(value) is frozenset:
        _require(len(value) <= _MAX_COLLECTION and all(type(x) is str and _scalar(x) is not _MISSING for x in value))
        return value
    if type(value) is list:
        _require(len(value) <= _MAX_COLLECTION)
        return [_bounded(x, depth+1, budget) for x in value]
    if type(value) is dict:
        _require(len(value) <= _MAX_COLLECTION)
        result = {}
        for k, v in value.items():
            key = _scalar(k)
            _require(type(key) is str and key not in result and key != '__is_block__')
            result[key] = _bounded(v, depth+1, budget)
        return result
    value = _scalar(value)
    _require(value is not _MISSING and (type(value) is not int or abs(value) <= _MAX_INT))
    return value


def _function(name, args):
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
        self.allow_for = True
        self.work = work if work is not None else [10000]

    def word(self, word):
        return self.i < len(self.tokens) and self.tokens[self.i] == (0, word)

    def subexpression(self, tokens, bindings):
        _require(bool(tokens))
        self.work[0] -= 1
        _require(self.work[0] >= 0)
        child = object.__new__(_Expression)
        child.tokens, child.i, child.lookup = tokens, 0, self.lookup
        child.bindings, child.allow_for, child.work = bindings, False, self.work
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
        # Single-level tuple/object for. No grouping or implicit coercion.
        _require(self.allow_for and self.take() == (0, 'for'))
        names = []
        while True:
            kind, name = self.take()
            _require(kind == 0 and name not in names and name not in {'var','local','count','each','module','data','self','path','terraform','true','false','null','for','in','if'} and not name.startswith('aws_'))
            names.append(name)
            if not self.peek(','):
                break
            self.take(','); _require(len(names) < 2)
        _require(self.take() == (0, 'in'))
        source = self.segment({(3, ':')}); self.take(':')
        collection = self.subexpression(source, self.bindings)
        _require(type(collection) in (list, dict, frozenset) and 0 < len(collection) <= _MAX_COLLECTION)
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
        if self.peek('-'):
            self.take('-')
            value = self.atom(depth+1)
            _require(type(value) is int)
            value = -value
        else:
            value = self.atom(depth+1)
        while self.i < len(self.tokens):
            kind, op = self.tokens[self.i]
            precedence = {'+':1, '-':1, '*':2}.get(op, 0) if kind == 3 else 0
            if not precedence or precedence < minimum:
                break
            self.take()
            other = self.expr(depth+1, precedence+1)
            _require(type(value) is int and type(other) is int)
            value = value+other if op=='+' else value-other if op=='-' else value*other
            _require(abs(value) <= _MAX_INT)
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
                _require(token == '[')
                value = []
                while not self.peek(']'):
                    _require(len(value) < _MAX_COLLECTION)
                    value.append(self.expr(depth+1))
                    if not self.peek(','):
                        break
                    self.take(',')
                self.take(']')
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
        while self.peek('.') or self.peek('['):
            if self.peek('.'):
                self.take('.')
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

    Nested indices are allowed; templates, legacy dot-splat and arbitrary
    operators outside brackets are not. Full splat is a distinct step.
    """
    expr = _Expression(tail, lambda *_: _MISSING)
    result = []
    while expr.i < len(expr.tokens):
        _require(len(result) < 16)
        if expr.peek('.'):
            expr.take('.')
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
    _require(sum(k == 'splat' for k, _ in result) <= 1)
    return result


def _canonical_reference_tail(tail, evaluate):
    """Freeze known indices while repetition context is still available."""
    try:
        parts = []
        for kind, value in _reference_steps(tail):
            if kind == 'attr': parts.append('.' + value)
            elif kind == 'splat': parts.append('[*]')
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


def _matches_type(constraint, value):
    """Bounded exact object/list/map primitive subset; no Terraform coercions."""
    if not isinstance(constraint,str) or len(constraint)>2048: return False
    text = constraint.strip()
    if text.startswith('${') and text.endswith('}'): text=text[2:-1].strip()
    token = re.compile(r'\s*([A-Za-z_][A-Za-z0-9_-]*|"[A-Za-z_][A-Za-z0-9_-]*"|[(){},=:])',re.ASCII)
    tokens=[]; pos=0
    while pos<len(text):
        m=token.match(text,pos)
        if not m or len(tokens)>=512: return False
        tokens.append(m[1]); pos=m.end()
    def take(expected=None):
        if not tokens: raise _Unresolved()
        got=tokens.pop(0)
        if expected is not None and got!=expected: raise _Unresolved()
        return got
    def parse(depth=0):
        if depth>12: raise _Unresolved()
        name=take()
        if name in ('string','number','bool'): return name
        if name in ('list','map'):
            take('('); child=parse(depth+1); take(')'); return (name,child)
        if name=='object':
            take('('); take('{'); fields={}
            while tokens and tokens[0]!='}':
                k=take().strip('"')
                if not _IDENT.fullmatch(k) or k in fields or take() not in ('=',':'): raise _Unresolved()
                fields[k]=parse(depth+1)
                if tokens and tokens[0]==',': take(',')
                elif tokens and tokens[0]!='}': raise _Unresolved()
            take('}'); take(')'); return (name,fields)
        raise _Unresolved()
    def matches(schema,v):
        if schema=='string': return type(v) is str
        if schema=='number': return type(v) in (int,float)
        if schema=='bool': return type(v) is bool
        if not isinstance(schema,tuple): return False
        name,child=schema
        if name=='list': return type(v) is list and all(matches(child,x) for x in v)
        if name=='map': return type(v) is dict and all(matches(child,x) for x in v.values())
        return type(v) is dict and set(v)==set(child) and all(matches(t,v[k]) for k,t in child.items())
    try:
        schema=parse(); return not tokens and matches(schema,value)
    except _Unresolved: return False


def _var_value(spec, raw):
    # Validation/ephemeral/unsupported type constraints are not implemented; never
    # treat their defaults as verified. Never expand a sensitive declaration.
    if not isinstance(spec, dict) or set(spec) - _VAR_KEYS:
        return _MISSING
    if spec.get('sensitive', False) is not False or type(spec.get('nullable', True)) is not bool:
        return _MISSING
    try:
        value = _bounded(raw)
    except _Unresolved:
        return _MISSING
    constraint = spec.get('type')
    if constraint is None and 'type' not in spec:
        return value
    if not isinstance(constraint, str):
        return _MISSING
    # python-hcl2 represents a primitive type traversal as ${string} (or bare
    # string in older serializers). No coercion; bounded exact composite subset.
    name = constraint.strip()
    if name.startswith('${') and name.endswith('}'):
        name = name[2:-1].strip()
    matches = {'string': type(value) is str, 'number': type(value) in (int, float),
               'bool': type(value) is bool}
    if matches.get(name, False):
        return value
    if re.fullmatch(r'set\s*\(\s*string\s*\)', name) and type(value) is list and all(type(x) is str for x in value):
        return frozenset(value)
    collection = re.fullmatch(r'(list|map)\s*\(\s*(string|number|bool)\s*\)', name)
    if collection:
        kind, primitive = collection.groups()
        if (kind == 'list' and type(value) is list) or (kind == 'map' and type(value) is dict):
            items = value if kind == 'list' else value.values()
            types = {'string': (str,), 'number': (int, float), 'bool': (bool,)}[primitive]
            if all(type(x) in types for x in items):
                return value
    if _matches_type(constraint, value):
        return value
    return _MISSING


def _allowed_value(resource_type, path, value):
    """Expand only bounded network literals, not arbitrary/secret attributes."""
    if resource_type not in _NETWORK_TYPES or not path:
        return False
    if len(path) >= 3 and path[0] in _RULE_BLOCKS and type(path[1]) is int:
        slot = path[2:]
    else:
        slot = path
    field = slot[0]
    if not isinstance(field, str):
        return False
    # Scalar inside a single list is supported; nested collections and
    # whole-list evaluation are later work.
    if field in ('cidr_blocks', 'private_ips'):
        if len(slot) != 2 or type(slot[1]) is not int:
            return False
    elif len(slot) != 1:
        return False
    if field in ('cidr_block', 'cidr_blocks', 'destination_cidr_block', 'cidr_ipv4'):
        try:
            return type(value) is str and ipaddress.ip_network(value, strict=True).version == 4 and '/' in value
        except ValueError:
            return False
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


def resolve_root_documents(documents, overrides=None, *, expand_repetitions=False, _scope_export=None):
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
                        suffix = instance_suffix(key)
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
    def instance_suffix(key):
        if type(key) is int and 0 <= key < 300:
            return f'[{key}]'
        if type(key) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key, re.ASCII):
            return '["' + key + '"]'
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
                _require(type(block) is dict)
                labels = [(clean_value(k), v) for k,v in block.items() if k != '__is_block__']
                _require(len(labels) == 1)
                label, spec = labels[0]
                _require(label in supported and label not in generated and type(spec) is dict)
                _require(set(spec) <= {'for_each','iterator','content','__is_block__'} and {'for_each','content'} <= set(spec))
                iterator = spec.get('iterator', label)
                if isinstance(iterator, str) and iterator.startswith('${') and iterator.endswith('}'):
                    iterator = iterator[2:-1].strip()
                _require(type(iterator) is str and _IDENT.fullmatch(iterator) and not iterator.startswith('aws_') and iterator not in {'var','local','count','each','true','false','null','aws','module','data','self','path','terraform'})
                collection = safe_evaluate(spec['for_each'])
                _require(type(collection) in (dict,list,frozenset))
                choices = sorted(collection.items()) if type(collection) is dict else [(v,v) for v in sorted(collection)] if type(collection) is frozenset else enumerate(collection)
                content = spec['content']
                _require(type(content) is list and len(content) == 1 and type(content[0]) is dict)
                body = {k:v for k,v in content[0].items() if k != '__is_block__'}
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
                    if expand_repetitions and isinstance(attrs, dict) and base[0] in _NETWORK_TYPES:
                        if 'count' in attrs and 'for_each' not in attrs:
                            n = safe_evaluate(attrs['count'])
                            if type(n) is int and 0 <= n <= _MAX_COLLECTION:
                                choices = [(i, {('count', 'index'): i}) for i in range(n)]
                        elif 'for_each' in attrs and 'count' not in attrs:
                            mapping = safe_evaluate(attrs['for_each'])
                            if type(mapping) is frozenset:
                                mapping = {v:v for v in mapping}
                            if type(mapping) is dict and all(instance_suffix(k) is not None for k in mapping):
                                choices = [(k, {('each', 'key'): k, ('each', 'value'): mapping[k]}) for k in sorted(mapping)]
                    if choices is None:
                        blocks.append({typ: {name: expand_dynamic(attrs, base[0]) if expand_repetitions and isinstance(attrs, dict) and not any(k in attrs for k in ('count','for_each')) else walk(attrs, base[0])}})
                        total_instances += 1
                    else:
                        # Bound expansion before cloning. Preserve source declarations separately
                        # via input digest and caller's mandatory packet-analysis restriction.
                        if total_instances + len(choices) > 300:
                            raise ValueError('Expanded Terraform resource limit: 300')
                        body = {k:v for k,v in attrs.items() if k not in ('count','for_each')}
                        if expanded_bytes + len(json.dumps(body, ensure_ascii=True)) * len(choices) > 5 * 1024 * 1024:
                            raise ValueError('Expanded Terraform attributes exceed 5 MiB')
                        for key, scope in choices:
                            iteration.update(scope)
                            try:
                                result = expand_dynamic(body, base[0])
                                expanded_bytes += len(json.dumps(result, ensure_ascii=True))
                                if expanded_bytes > 5 * 1024 * 1024:
                                    raise ValueError('Expanded Terraform attributes exceed 5 MiB')
                                blocks.append({typ: {base[1]+instance_suffix(key): result}})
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
