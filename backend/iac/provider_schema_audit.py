"""Offline declaration evidence audit, not Terraform validation or session admission.

Only supplied Plan configuration and provider schema are inspected. Provider keys
are opaque, and schema versions are not provider package versions. No expression
execution, provider loading, source discovery or network access.
"""
import re

AWS = 'registry.terraform.io/hashicorp/aws'
_IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,127}', re.ASCII)
_VERSION = re.compile(r'1\.[0-9]{1,6}', re.ASCII)


def _mapping(value, message):
    if type(value) is not dict:
        raise ValueError(message)
    return value


def _name(value):
    if type(value) is not str or not _IDENT.fullmatch(value):
        raise ValueError('Invalid declaration identifier')
    return value


def _format(doc):
    version = _mapping(doc, 'Invalid JSON object').get('format_version')
    if type(version) is not str or not _VERSION.fullmatch(version):
        raise ValueError('Unsupported evidence format')


def _literal_zero(obj):
    # Neither absence from planned_values nor unknown count establishes inactivity.
    count = obj.get('count_expression')
    each = obj.get('for_each_expression')
    if 'count_expression' in obj and 'for_each_expression' in obj:
        raise ValueError('Conflicting repetition declarations')
    if type(count) is dict and set(count) == {'constant_value'}:
        v = count['constant_value']
        return type(v) is int and v == 0
    if type(each) is dict and set(each) == {'constant_value'}:
        # Empty object is unambiguously empty; empty list is not a valid for_each.
        v = each['constant_value']
        return type(v) is dict and not v
    return False



def _nested_evidence(expressions, block, findings, budget, depth=0):
    """Inspect visible static block shapes only; dynamic declarations can be omitted.

    Never expose expression values or infer completeness from absent blocks.
    """
    budget[0] -= 1
    if budget[0] < 0 or depth > 12:
        raise ValueError('Nested declaration evidence limit exceeded')
    attrs = _mapping(block.get('attributes', {}), 'Invalid nested attributes')
    blocks = _mapping(block.get('block_types', {}), 'Invalid nested schema')
    if max(len(attrs), len(blocks), len(expressions)) > 4096:
        raise ValueError('Nested declaration evidence size limit')
    for a in attrs.values():
        a = _mapping(a, 'Invalid nested attribute')
        if any(k in a and type(a[k]) is not bool for k in ('required','optional','computed','sensitive')):
            raise ValueError('Invalid nested attribute flag')
    if depth:
        if set(expressions)-set(attrs)-set(blocks):
            findings.add('NESTED_UNRECOGNIZED_FIELD')
        if any(a.get('required') is True and n not in expressions for n,a in attrs.items()):
            findings.add('NESTED_REQUIRED_ATTRIBUTE_NOT_EVIDENCED')
        if any(n in expressions and a.get('computed') is True and not a.get('optional') and not a.get('required') for n,a in attrs.items()):
            findings.add('NESTED_COMPUTED_ONLY_FIELD_PRESENT')
        if any(n in expressions and (type(expressions[n]) is not dict or not expressions[n]) for n in attrs):
            findings.add('NESTED_EXPRESSION_SHAPE_NOT_EVIDENCED')
    for name, spec in blocks.items():
        if name not in expressions:
            # An absent static representation cannot rule out a dynamic block.
            continue
        if type(spec) is not dict or type(spec.get('block')) is not dict:
            findings.add('NESTED_SCHEMA_SHAPE_UNSUPPORTED'); continue
        mode = spec.get('nesting_mode')
        value = expressions[name]
        if mode in ('single','group'):
            rows = [value] if type(value) is dict else None
        elif mode in ('list','set'):
            rows = value if type(value) is list else None
        elif mode == 'map':
            rows = list(value.values()) if type(value) is dict else None
        else:
            findings.add('NESTED_SCHEMA_SHAPE_UNSUPPORTED'); continue
        if rows is None or any(type(row) is not dict for row in rows):
            findings.add('NESTED_BLOCK_SHAPE_NOT_EVIDENCED'); continue
        if len(rows) > 4096:
            raise ValueError('Nested declaration block count limit')
        for row in rows:
            _nested_evidence(row, spec['block'], findings, budget, depth+1)


def audit_provider_declarations(plan, schema):
    _format(plan)
    _format(schema)
    cfg = _mapping(plan.get('configuration'), 'Missing Plan configuration')
    providers = _mapping(cfg.get('provider_config'), 'Missing provider configurations')
    schemas = _mapping(schema.get('provider_schemas'), 'Missing provider schemas')
    if len(providers) > 128 or len(schemas) > 128:
        raise ValueError('Provider limit exceeded')
    aws = _mapping(schemas.get(AWS), 'Missing AWS provider schema')
    tables = {mode: _mapping(aws.get(key, {}), 'Invalid schema table') for mode,key in
              [('managed','resource_schemas'),('data','data_source_schemas')]}
    # Stable ordinal identities preserve equality without disclosing opaque keys.
    identities = {}
    for i,(key,p) in enumerate(providers.items(),1):
        if type(key) is not str or not key or len(key)>1024:
            raise ValueError('Invalid provider key')
        p = _mapping(p,'Invalid provider configuration')
        identities[key] = (i,p)
    rows, seen, modules = [], set(), set()
    nested_budget = [10000]

    def visit(module, prefix='', inactive=False, depth=0):
        module = _mapping(module,'Invalid Module configuration')
        if depth>8 or len(modules)>=64 or prefix in modules:
            raise ValueError('Module declaration limit or duplicate')
        modules.add(prefix)
        resources = module.get('resources',[])
        if type(resources) is not list or len(resources)>300 or len(rows)+len(resources)>300:
            raise ValueError('Resource declaration limit or invalid list')
        for r in resources:
            r = _mapping(r,'Invalid resource declaration')
            mode = r.get('mode')
            if mode not in ('managed','data'):
                raise ValueError('Unsupported declaration mode')
            typ,name = _name(r.get('type')),_name(r.get('name'))
            local = ('data.' if mode=='data' else '')+typ+'.'+name
            address = prefix+local
            # Terraform configuration describes declarations, not instances.
            if r.get('address') not in (local,address) or address in seen:
                raise ValueError('Invalid or duplicate declaration address')
            seen.add(address)
            zero = _literal_zero(r) or inactive
            row = {'address':address,'mode':mode,
                   'activity':'LITERAL_ZERO_DECLARATION' if zero else 'NOT_EVALUATED',
                   'provider_identity':None,'provider_binding':'UNRESOLVED',
                   'schema_comparison':'NOT_COMPARABLE','findings':[]}
            rows.append(row)
            issues = row['findings']
            key = r.get('provider_config_key')
            match = identities.get(key) if type(key) is str else None
            if not match:
                issues.append('PROVIDER_KEY_MISSING_OR_UNKNOWN'); continue
            number,p = match
            row['provider_identity'] = number
            if p.get('full_name') != AWS:
                issues.append('PROVIDER_SOURCE_NOT_AWS'); continue
            row['provider_binding'] = 'DECLARED_AWS_CONFIGURATION'
            row['provider_alias_present'] = bool(p.get('alias'))
            row['provider_module_scoped'] = bool(p.get('module_address'))
            if mode=='data': issues.append('DATA_SOURCE_VALUE_NOT_OBSERVED')
            entry = tables[mode].get(typ)
            if type(entry) is not dict:
                issues.append('RESOURCE_SCHEMA_MISSING'); continue
            version = entry.get('version')
            if type(version) is not int or version<0 or type(r.get('schema_version')) is not int or r['schema_version']!=version:
                issues.append('RESOURCE_SCHEMA_VERSION_UNMATCHED'); continue
            block = _mapping(entry.get('block'),'Invalid schema block')
            attrs = _mapping(block.get('attributes',{}),'Invalid schema attributes')
            blocks = _mapping(block.get('block_types',{}),'Invalid nested block schemas')
            expr = r.get('expressions',{})
            if type(expr) is not dict or len(expr)>1024 or len(attrs)>4096 or len(blocks)>4096:
                raise ValueError('Invalid or oversized declaration/schema block')
            for name in attrs:
                a = _mapping(attrs[name],'Invalid attribute schema')
                if any(k in a and type(a[k]) is not bool for k in ('required','optional','computed','sensitive')):
                    raise ValueError('Invalid schema flag')
            # Only top-level name presence is inspected. Never evaluate values,
            # including constants: Plan configuration can contain secrets.
            if set(expr)-set(attrs)-set(blocks): issues.append('UNRECOGNIZED_EXPRESSION_FIELD')
            if any(a.get('required') is True and name not in expr for name,a in attrs.items()):
                issues.append('REQUIRED_ATTRIBUTE_NOT_EVIDENCED')
            if any(name in expr and a.get('computed') is True and not a.get('optional') and not a.get('required') for name,a in attrs.items()):
                issues.append('COMPUTED_ONLY_FIELD_PRESENT')
            if any(name in expr and (type(expr[name]) is not dict or not expr[name]) for name in expr if name not in blocks):
                issues.append('EXPRESSION_SHAPE_NOT_EVIDENCED')
            if blocks:
                issues.append('NESTED_BLOCK_SEMANTICS_NOT_CHECKED')
                nested_findings = set()
                _nested_evidence(expr, block, nested_findings, nested_budget)
                issues.extend(sorted(nested_findings))
                row['nested_static_evidence'] = ('VISIBLE_BLOCK_FIELDS_INCOMPLETE' if nested_findings else 'NO_VISIBLE_BLOCK_FIELD_ISSUES')
                row['dynamic_completeness'] = 'NOT_EVIDENCED_BY_CONFIGURATION'
            else:
                row['nested_static_evidence'] = 'NO_NESTED_SCHEMA'
            if r.get('provisioners'): issues.append('PROVISIONER_NOT_CHECKED')
            row['schema_comparison'] = ('TOP_LEVEL_FIELD_EVIDENCE_INCOMPLETE' if any(i in issues for i in (
                'UNRECOGNIZED_EXPRESSION_FIELD','REQUIRED_ATTRIBUTE_NOT_EVIDENCED','COMPUTED_ONLY_FIELD_PRESENT','EXPRESSION_SHAPE_NOT_EVIDENCED')) else 'TOP_LEVEL_FIELD_NAMES_MATCH')
        calls = _mapping(module.get('module_calls',{}),'Invalid Module calls')
        if len(calls)>64: raise ValueError('Module call limit')
        for name,call in sorted(calls.items()):
            name = _name(name)
            call = _mapping(call,'Invalid Module call')
            visit(call.get('module'),prefix+'module.'+name+'.',inactive or _literal_zero(call),depth+1)
    visit(cfg.get('root_module'))
    return {'status':'DECLARATION_EVIDENCE_ONLY','provider_package_version':'NOT_VERIFIED',
            'source_authenticity':'NOT_VERIFIED','terraform_validation':'NOT_PERFORMED',
            'account_region_identity':'NOT_VERIFIED','nested_expression_validation':'NOT_PERFORMED',
            'session_admission_changed':False,'actual_aws':'NOT_PERFORMED',
            'dynamic_block_validation':'NOT_PERFORMED',
            'module_declarations':len(modules),'resource_declarations':len(rows),
            'rows':rows}
