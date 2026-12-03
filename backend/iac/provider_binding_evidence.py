"""Root HCL / Plan provider binding declaration comparison. Never executes inputs.

No provider discovery, module inheritance inference, data lookup, or admission.
Only bounded declarations and explicitly supplied schema are inspected.
"""
import re
from backend.iac.provider_schema_audit import AWS, _format, _name, audit_provider_declarations
from backend.iac.terraform_parser import clean_value

_REF = re.compile(r'aws(?:\.([A-Za-z_][A-Za-z0-9_-]{0,127}))?', re.ASCII)


def _labels(blocks):
    if type(blocks) is not list or len(blocks)>300: raise ValueError('Invalid declaration blocks')
    for block in blocks:
        if type(block) is not dict: raise ValueError('Invalid declaration block')
        for k,v in block.items():
            if k=='__is_block__': continue
            if type(v) is not dict: raise ValueError('Invalid declaration body')
            yield _name(clean_value(k)),v


def _reference(raw):
    # Quoted strings are not provider references. Accept only parsed traversal.
    if type(raw) is not str or not raw.startswith('${') or not raw.endswith('}'): return None
    m=_REF.fullmatch(raw[2:-1].strip())
    return (m.group(1) or '') if m else None


def _hcl(documents):
    if type(documents) is not list or not 1<=len(documents)<=64: raise ValueError('Invalid HCL scope')
    providers={}; requirements={}; rows={}; modules=False; unsupported=False
    for doc in documents:
        if type(doc) is not dict: raise ValueError('Invalid HCL document')
        modules=modules or bool(doc.get('module'))
        for t in doc.get('terraform',[]):
            if type(t) is not dict: raise ValueError('Invalid terraform block')
            for rb in t.get('required_providers',[]):
                if type(rb) is not dict: raise ValueError('Invalid provider requirements')
                for raw,spec in rb.items():
                    if raw=='__is_block__': continue
                    name=_name(clean_value(raw))
                    if name in requirements: raise ValueError('Duplicate provider requirement')
                    source=clean_value(spec.get('source')) if type(spec) is dict else None
                    # Noncanonical source or unsupported declaration is not assumed AWS.
                    requirements[name]=AWS if source in ('hashicorp/aws',AWS) and name=='aws' else None
        for name,body in _labels(doc.get('provider',[])):
            if name!='aws': unsupported=True; continue
            alias=clean_value(body.get('alias',''))
            if type(alias) is not str or ('alias' in body and (not alias or not _REF.fullmatch('aws.'+alias))):
                raise ValueError('Invalid provider alias')
            if alias in providers: raise ValueError('Duplicate provider configuration')
            providers[alias]=True
    for doc in documents:
        for kind,mode in [('resource','managed'),('data','data')]:
            for typ,instances in _labels(doc.get(kind,[])):
                for name,attrs in _labels([instances]):
                    address=('data.' if mode=='data' else '')+typ+'.'+name
                    if address in rows or len(rows)>=300: raise ValueError('Duplicate or excessive declarations')
                    alias=_reference(attrs['provider']) if 'provider' in attrs else ''
                    issues=[]
                    if not typ.startswith('aws_'): issues.append('NON_AWS_TYPE_UNSUPPORTED')
                    if 'aws' not in requirements: issues.append('AWS_SOURCE_NOT_EXPLICITLY_DECLARED')
                    elif requirements['aws']!=AWS: issues.append('AWS_SOURCE_UNSUPPORTED')
                    if alias is None: issues.append('PROVIDER_REFERENCE_UNSUPPORTED')
                    elif alias and alias not in providers: issues.append('HCL_ALIAS_NOT_DECLARED')
                    if mode=='data': issues.append('DATA_SOURCE_VALUE_NOT_OBSERVED')
                    rows[address]=(mode,alias,issues)
    return rows, modules, unsupported


def compare_provider_bindings(documents, plan, schema):
    """Compare root declaration identity only; module rows remain unpaired."""
    hcl,modules,unsupported=_hcl(documents)
    evidence=audit_provider_declarations(plan,schema)
    cfg=plan['configuration']; providers=cfg['provider_config']
    # Existing Plan audit validates keys and shapes. Duplicate semantic identities
    # are ambiguous even when opaque keys are different.
    identities={}; duplicates=set()
    for key,p in providers.items():
        alias=p.get('alias',''); scope=p.get('module_address','')
        if p.get('full_name')!=AWS or type(alias) is not str or type(scope) is not str or scope or (alias and not _REF.fullmatch('aws.'+alias)): continue
        if alias in identities: duplicates.add(alias)
        identities[alias]=key
    plan_rows={r['address']:r for r in evidence['rows']}
    plan_root={r['address']:r for r in cfg['root_module'].get('resources',[])}
    rows=[]
    for address in sorted(set(hcl)|set(plan_rows)):
        h=hcl.get(address); p=plan_rows.get(address); findings=[]
        status='NOT_COMPARABLE'; binding='NOT_COMPARABLE'; mode=h[0] if h else p['mode']
        if h: findings.extend(h[2])
        if p: findings.extend(p['findings'])
        if not h: findings.append('HCL_MODULE_SCOPE_NOT_SUPPLIED' if address.startswith('module.') else 'HCL_DECLARATION_MISSING')
        elif not p: findings.append('PLAN_DECLARATION_MISSING')
        elif not any(x!='DATA_SOURCE_VALUE_NOT_OBSERVED' for x in h[2]):
            raw=plan_root.get(address,{}); key=raw.get('provider_config_key'); alias=h[1]
            provider=providers.get(key) if type(key) is str else None
            if not provider or provider.get('full_name')!=AWS or provider.get('module_address','')!='':
                findings.append('PLAN_ROOT_PROVIDER_NOT_EVIDENCED')
            elif type(provider.get('alias','')) is not str or (provider.get('alias','') and not _REF.fullmatch('aws.'+provider['alias'])):
                findings.append('PLAN_ALIAS_UNSUPPORTED')
            elif alias in duplicates or provider.get('alias','') in duplicates:
                findings.append('PLAN_PROVIDER_IDENTITY_AMBIGUOUS')
            elif provider.get('alias','')!=alias:
                binding='DIFFERENT'; status='DIFFERENT'; findings.append('PROVIDER_ALIAS_DIFFERENT')
            elif identities.get(alias)!=key:
                findings.append('PLAN_PROVIDER_IDENTITY_UNRESOLVED')
            else:
                binding='DECLARATION_MATCH'; status='DECLARATION_MATCH'
        rows.append({'address':address,'mode':mode,'status':status,'provider_binding':binding,
                     'plan_activity':p['activity'] if p else 'NOT_EVIDENCED',
                     'schema_comparison':p['schema_comparison'] if p else 'NOT_COMPARABLE',
                     'data_value':'NOT_OBSERVED' if mode=='data' else 'NOT_APPLICABLE',
                     'findings':sorted(set(findings))})
    return {'status':'DECLARATION_EVIDENCE_ONLY','scope':'ROOT_HCL_ONLY','module_scope_pending':modules or any(r['address'].startswith('module.') for r in rows),
            'other_hcl_provider_present':unsupported,'rows':rows,
            'counts':{s:sum(r['status']==s for r in rows) for s in ('DECLARATION_MATCH','DIFFERENT','NOT_COMPARABLE')},
            'provider_package_version':'NOT_VERIFIED','source_authenticity':'NOT_VERIFIED','account_region_identity':'NOT_VERIFIED',
            'terraform_validation':'NOT_PERFORMED','data_lookup':'NOT_PERFORMED','session_admission_changed':False,'actual_aws':'NOT_PERFORMED'}
