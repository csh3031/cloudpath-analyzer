"""Bounded HCL dynamic declaration evidence; never admits a network session.

Only explicitly supplied block schema and parsed HCL are used. No provider,
Terraform, filesystem, network or credential access. Values are not reported.
"""

_RESERVED = {'var','local','count','each','true','false','null','aws','module','data','self','path','terraform'}
_META = {'count','for_each','provider','depends_on','lifecycle','connection','provisioner','__is_block__'}


def dynamic_spec(block):
    """Shared syntax subset, independent of iteration count or provider type."""
    from backend.iac.terraform_parser import clean_value, _IDENT, _require
    _require(type(block) is dict)
    labels = [(clean_value(k), v) for k,v in block.items() if k != '__is_block__']
    _require(len(labels) == 1)
    label, spec = labels[0]
    _require(type(label) is str and _IDENT.fullmatch(label) and label not in _META and label != 'dynamic')
    _require(type(spec) is dict and set(spec) <= {'for_each','iterator','content','__is_block__'} and {'for_each','content'} <= set(spec))
    iterator = spec.get('iterator', label)
    if isinstance(iterator,str) and iterator.startswith('${') and iterator.endswith('}'):
        iterator = iterator[2:-1].strip()
    _require(type(iterator) is str and _IDENT.fullmatch(iterator) and not iterator.startswith('aws_') and iterator not in _RESERVED)
    content = spec['content']
    _require(type(content) is list and len(content) == 1 and type(content[0]) is dict)
    return label, iterator, spec['for_each'], {k:v for k,v in content[0].items() if k != '__is_block__'}


def inspect_inactive_resource(attrs, *, declared_variables=None, declared_locals=None):
    """Check declaration syntax even when no instance exists, not its values."""
    from backend.iac.terraform_parser import _Expression, _Unresolved

    scopes = {'var': declared_variables, 'local': declared_locals}
    findings = set(); budget = [10000]

    def inspect_expression(raw):
        if all(names is None for names in scopes.values()):
            return
        if not (raw.startswith('${') and raw.endswith('}')):
            if '${' in raw or '%{' in raw:
                findings.add('INACTIVE_EXPRESSION_UNVERIFIED')
            return
        try:
            tokens = _Expression(raw[2:-1], None).tokens
        except _Unresolved:
            findings.add('INACTIVE_EXPRESSION_UNVERIFIED')
            return
        # Lexical bindings can shadow a namespace. Avoid diagnosing a
        # reference whose scope is not established by this syntax-only audit.
        shadowed = set()
        for i, tok in enumerate(tokens[:-1]):
            if tok == (0, 'for'):
                shadowed.add(tokens[i+1])
                if tokens[i+2:i+3] == [(3, ',')] and i+3 < len(tokens):
                    shadowed.add(tokens[i+3])
        for i, (kind, scope) in enumerate(tokens[:-2]):
            if (kind != 0 or scope not in scopes or scopes[scope] is None or
                    (i and tokens[i-1] == (3, '.')) or tokens[i+1] != (3, '.') or tokens[i+2][0] != 0):
                continue
            if (kind, scope) in shadowed:
                findings.add('INACTIVE_EXPRESSION_UNVERIFIED')
            elif tokens[i+2][1] not in scopes[scope]:
                findings.add('UNDECLARED_INACTIVE_VARIABLE' if scope == 'var' else 'UNDECLARED_INACTIVE_LOCAL')

    def visit(obj, depth=0):
        budget[0] -= 1
        if depth > 24 or budget[0] < 0:
            raise ValueError('Inactive declaration inspection limit')
        if type(obj) is dict:
            if 'dynamic' in obj:
                raw = obj['dynamic']
                if type(raw) is not list or not raw:
                    findings.add('DYNAMIC_DECLARATION_UNSUPPORTED')
                else:
                    for block in raw:
                        try: _, _, collection, body = dynamic_spec(block)
                        except _Unresolved:
                            findings.add('DYNAMIC_DECLARATION_UNSUPPORTED'); continue
                        visit(collection, depth+1)
                        visit(body, depth+1)
            for k,v in obj.items():
                if k != 'dynamic': visit(v, depth+1)
        elif type(obj) is list:
            for v in obj: visit(v, depth+1)
        elif type(obj) is str:
            inspect_expression(obj)
    if 'count' in attrs and 'for_each' in attrs:
        findings.add('CONFLICTING_REPETITION')
    if 'count' in attrs:
        v = attrs['count']
        if v is None or type(v) in (int,float,bool) and (type(v) is not int or v < 0):
            findings.add('INVALID_LITERAL_COUNT')
    if 'for_each' in attrs and (attrs['for_each'] is None or type(attrs['for_each']) in (list,int,float,bool)):
        findings.add('INVALID_LITERAL_FOR_EACH')
    try: visit(attrs)
    except ValueError: findings.add('DECLARATION_INSPECTION_LIMIT')
    return sorted(findings)


def _incompatible_literal(value, constraint, tick, depth):
    """Only reject definite shape mismatches under Terraform conversions."""
    tick(depth)
    if value is None or (type(value) is str and ('${' in value or '%{' in value)):
        return False
    if type(constraint) is str:
        return constraint in ('string', 'number', 'bool') and type(value) in (dict, list)
    if type(constraint) is not list or len(constraint) != 2:
        return False
    kind, nested = constraint
    if kind in ('list', 'set', 'tuple'):
        if type(value) is not list:
            return True
        if kind == 'tuple':
            if type(nested) is not list:
                return False
            return len(value) != len(nested) or any(
                _incompatible_literal(item, spec, tick, depth+1) for item, spec in zip(value, nested))
        return any(_incompatible_literal(item, nested, tick, depth+1) for item in value)
    if kind in ('map', 'object'):
        if type(value) is not dict:
            return True
        if kind == 'map':
            return any(_incompatible_literal(item, nested, tick, depth+1) for item in value.values())
        if type(nested) is dict:
            from backend.iac.terraform_parser import clean_value
            keys = {clean_value(key): item for key, item in value.items() if key != '__is_block__'}
            return any(_incompatible_literal(keys[key], nested[key], tick, depth+1) for key in keys.keys() & nested.keys())
    return False


def audit_hcl_dynamic_blocks(attrs, schema, evaluate, *, inactive=False, declared_variables=None, declared_locals=None):
    """Inspect templates and count bounded emitted blocks, without exposing values.

    `evaluate(raw, context)` is the existing closed evaluator from
    resolve_root_documents. `schema` is one explicitly supplied provider block.
    Empty/inactive templates are structurally inspected, never instantiated.
    Nested map/labeled blocks and provider-specific validation remain unsupported.
    Counts describe block occurrences, not resource instances or policy validity.
    """
    from backend.iac.terraform_parser import _Unresolved, _MAX_COLLECTION
    findings = set(); work = [10000]; emitted = 0; empty = 0
    def tick(depth):
        work[0] -= 1
        if depth > 12 or work[0] < 0: raise ValueError('Dynamic declaration evidence limit')
    def visit(body, block, ctx, depth, *, template=False):
        nonlocal emitted, empty
        tick(depth)
        if type(body) is not dict or type(block) is not dict:
            findings.add('BLOCK_SHAPE_UNSUPPORTED'); return
        attributes, blocks = block.get('attributes',{}), block.get('block_types',{})
        if type(attributes) is not dict or type(blocks) is not dict or max(len(attributes),len(blocks),len(body)) > 1024:
            findings.add('SCHEMA_SHAPE_UNSUPPORTED'); return
        if set(body)-set(attributes)-set(blocks)-({'dynamic','__is_block__'} | (_META if depth==0 else set())):
            findings.add('UNRECOGNIZED_FIELD')
        for name,a in attributes.items():
            if type(a) is not dict or any(k in a and type(a[k]) is not bool for k in ('required','optional','computed','sensitive')):
                findings.add('SCHEMA_SHAPE_UNSUPPORTED'); continue
            if a.get('required') is True and name not in body: findings.add('REQUIRED_ATTRIBUTE_MISSING')
            if name in body and a.get('computed') is True and not a.get('optional') and not a.get('required'):
                findings.add('COMPUTED_ONLY_FIELD_PRESENT')
            if name in body and 'type' in a and _incompatible_literal(body[name], a['type'], tick, depth+1):
                findings.add('LITERAL_ATTRIBUTE_TYPE_MISMATCH')
        def child(label):
            spec = blocks.get(label)
            if type(spec) is not dict or spec.get('nesting_mode') not in ('single','group','list','set') or type(spec.get('block')) is not dict:
                findings.add('NESTED_SCHEMA_UNSUPPORTED'); return None
            return spec['block']
        counts = {}; unknown = set()
        for label in set(body)&set(blocks):
            sub = child(label); rows = body[label]
            if sub is None: unknown.add(label); continue
            if type(rows) is not list or not all(type(r) is dict for r in rows):
                findings.add('STATIC_BLOCK_SHAPE_UNSUPPORTED'); unknown.add(label); continue
            counts[label] = len(rows)
            for row in rows: visit(row,sub,ctx,depth+1,template=template)
        if 'dynamic' in body:
            raw = body['dynamic']
            if type(raw) is not list or not raw:
                findings.add('DYNAMIC_DECLARATION_UNSUPPORTED'); return
            for item in raw:
                tick(depth)
                try: label, iterator, expr, content = dynamic_spec(item)
                except _Unresolved:
                    findings.add('DYNAMIC_DECLARATION_UNSUPPORTED'); continue
                sub = child(label)
                if sub is None: unknown.add(label); continue
                # Check templates separately even when empty or inactive.
                visit(content,sub,ctx,depth+1,template=True)
                if template: continue
                collection = evaluate(expr,ctx)
                if type(collection) not in (list,dict,frozenset) or len(collection)>_MAX_COLLECTION:
                    findings.add('DYNAMIC_COLLECTION_UNRESOLVED'); unknown.add(label); continue
                if type(collection) is dict: choices = sorted(collection.items())
                elif type(collection) is frozenset: choices = [(v,v) for v in sorted(collection)]
                else: choices = list(enumerate(collection))
                if not choices: empty += 1
                counts[label] = counts.get(label,0)+len(choices)
                for key,value in choices:
                    emitted += 1
                    if emitted > 3000: raise ValueError('Dynamic declaration evidence limit')
                    scope = dict(ctx); scope[(iterator,'key')] = key; scope[(iterator,'value')] = value
                    visit(content,sub,scope,depth+1)
        if not template:
            for label,spec in blocks.items():
                if label in unknown or type(spec) is not dict: continue
                n=counts.get(label,0)
                # Set deduplication depends on values; do not infer cardinality.
                if spec.get('nesting_mode') == 'set': continue
                for k in ('min_items','max_items'):
                    if k not in spec: continue
                    v=spec[k]
                    if type(v) is not int or v<0: findings.add('SCHEMA_SHAPE_UNSUPPORTED')
                    elif k=='min_items' and n<v or k=='max_items' and v>0 and n>v: findings.add('BLOCK_CARDINALITY_MISMATCH')
                if spec.get('nesting_mode') in ('single','group') and n>1: findings.add('BLOCK_CARDINALITY_MISMATCH')
    try:
        findings.update(inspect_inactive_resource(attrs, declared_variables=declared_variables,
                                                  declared_locals=declared_locals))
        visit(attrs,schema,{},0,template=inactive)
    except (ValueError,TypeError,RecursionError):
        findings.add('DECLARATION_INSPECTION_LIMIT')
    return {'status':'PARTIAL_OR_UNRESOLVED' if findings else 'BOUNDED_BLOCK_EVIDENCE_ONLY',
            'activity':'INACTIVE_DECLARATION_ONLY' if inactive else 'NOT_RESOURCE_INSTANCE_VALIDATED',
            'dynamic_blocks_emitted': None if findings else emitted,
            'empty_dynamic_occurrences': None if findings else empty,
            'findings':sorted(findings),'terraform_validation':'NOT_PERFORMED',
            'provider_validation':'NOT_PERFORMED','session_admission_changed':False}


def audit_hcl_dynamic_document(documents, resource_type, resource_name, block_schema, *, inactive=False):
    """One explicit declaration in a supplied HCL module scope, not a plan.

    No module/provider discovery. The caller may identify an inactive parent;
    resource repetition itself is separately checked in the supplied scope.
    """
    from backend.iac.terraform_parser import clean_value, resolve_root_documents
    matches = []
    for doc in documents:
        for block in doc.get('resource',[]):
            for typ, instances in block.items():
                if clean_value(typ) != resource_type: continue
                for name, attrs in instances.items():
                    if clean_value(name) == resource_name: matches.append(attrs)
    if len(matches)!=1 or type(matches[0]) is not dict:
        raise ValueError('Exactly one matching resource declaration required')
    attrs = matches[0]; scope=[]
    from backend.iac.local_modules import _blocks
    variable_names = set(_blocks(documents, 'variable'))
    local_names = {clean_value(k) for d in documents for block in d.get('locals', [])
                   for k in block if k != '__is_block__'}
    # Inactive parent: no evaluation of resource arguments or repetition.
    if inactive:
        result = audit_hcl_dynamic_blocks(attrs,block_schema,None,inactive=True,
                                         declared_variables=variable_names,declared_locals=local_names)
    else:
        resolve_root_documents(documents,_scope_export=scope)
        evaluate=scope[0]; zero=False; repeated=False
        if 'count' in attrs or 'for_each' in attrs:
            if 'count' in attrs and 'for_each' not in attrs:
                v=evaluate(attrs['count']);zero=type(v) is int and v==0
            elif 'for_each' in attrs and 'count' not in attrs:
                v=evaluate(attrs['for_each']);zero=type(v) in (dict,frozenset) and not v
            repeated=not zero
        result = audit_hcl_dynamic_blocks(attrs,block_schema,evaluate,inactive=zero or repeated,
                                         declared_variables=variable_names if zero else None,
                                         declared_locals=local_names if zero else None)
        if repeated:
            result.update(status='PARTIAL_OR_UNRESOLVED',activity='RESOURCE_REPETITION_NOT_EXPANDED',dynamic_blocks_emitted=None,empty_dynamic_occurrences=None)
            result['findings']=sorted(set(result['findings'])|{'RESOURCE_REPETITION_NOT_EXPANDED'})
    result.update(provider_binding='NOT_VERIFIED',attribute_value_validation='NOT_PERFORMED')
    return result
