"""Transient root HCL data/Plan corroboration; never registers a snapshot.

Exact HCL selectors and typed consumers must agree with an independently
admitted supplied Plan. No Provider execution, native identity creation or
source authentication. The standalone HCL snapshot remains restricted.
"""
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import re
from backend.iac.terraform_parser import clean_value, resolve_root_documents, _var_value, _MISSING
from backend.iac.provider_binding_evidence import _labels, _reference
from backend.iac.explicit_plan_context import ALIAS, DATA_FIELDS, REGION, AWS
from backend.iac.explicit_plan_modules import instances
from backend.iac.common_model import LINKS, LINK_FIELDS
from backend.iac.resource_address import parse_reference
from backend.iac.local_modules import local_directory, expand_project_modules, _blocks as module_blocks
from backend.iac.common_model import project_common_model
from pathlib import PurePosixPath
from backend.iac.upload_snapshot import (validate_files, read_project_zip, select_project_root,
    _load_root_documents, _module_direct_eligible)

_NAME = r'[A-Za-z_][A-Za-z0-9_-]{0,127}'
_INDEX = r'(?:\[(?:0|[1-9][0-9]{0,9}|"[A-Za-z0-9_-]{1,64}")\])?'
_DATA = re.compile(r'\$\{(data\.(aws_vpc|aws_subnet|aws_security_group)\.'+_NAME+_INDEX+r')\.id\}', re.ASCII)
_VAR = re.compile(r'\$\{var\.('+_NAME+r')\}', re.ASCII)
_REGION_REFERENCE = re.compile(r'\$\{((?:var|local)\.' + _NAME + r')\}', re.ASCII)
_ROOT = re.compile(r'aws_[A-Za-z0-9_]+\.'+_NAME, re.ASCII)


def _need(ok):
    if not ok: raise ValueError('Uncorroborated HCL data context')


def _index(rows):
    _need(type(rows) is list and len(rows)<=300)
    out={}
    for row in rows:
        a=row['address'];_need(type(a) is str and a not in out);out[a]=row
    return out


def _blocks(docs,kind):
    result={}
    for doc in docs:
        for typ,body in _labels(doc.get(kind,[])):
            for name,attrs in _labels([body]):
                a=('data.' if kind=='data' else '')+typ+'.'+name
                _need(a not in result and len(result)<300);result[a]=(typ,attrs)
    return result


def _same(a,b):
    if type(a) is not type(b):return False
    if type(a) is dict:return a.keys()==b.keys() and all(_same(a[k],b[k]) for k in a)
    if type(a) is list:return len(a)==len(b) and all(_same(x,y) for x,y in zip(a,b))
    return a==b


def _no_data(value,depth=0):
    _need(depth<=40)
    if type(value) is dict:return all(_no_data(k,depth+1) and _no_data(v,depth+1) for k,v in value.items())
    if type(value) is list:return all(_no_data(x,depth+1) for x in value)
    return type(value) is not str or 'data.' not in value


@dataclass(frozen=True)
class _ManagedSelector:
    kind: str
    identity: str


def _exact_reference(expression, address):
    if type(expression) is not dict or set(expression) != {'references'}:
        return False
    refs = expression['references']
    return (type(refs) is list and all(type(ref) is str for ref in refs) and
            address+'.id' in refs and set(refs) <= {address, address+'.id'})


def _selector_variables(docs, items, doc, selectors):
    """Corroborate declared inputs; selector values must remain strings."""
    names={m.group(1) for v in selectors if type(v) is str and (m:=_VAR.fullmatch(v))}
    variable_files=[raw for name,raw in items if name.endswith('.tfvars')]
    definitions={}
    for d in docs:
        for name,spec in _labels(d.get('variable',[])):
            _need(name not in definitions);definitions[name]=spec
    if not definitions:
        _need(not names and not variable_files and not doc.get('variables') and not doc['configuration']['root_module'].get('variables'))
        return {},None
    _need(names<=set(definitions) and len(definitions)<=32)
    overrides=None
    if variable_files:
        _need(len(variable_files)==1)
        import hcl2
        try: overrides=hcl2.loads(variable_files[0].decode('utf8'))
        except Exception: raise ValueError('Invalid explicit variable input') from None
        _need(type(overrides) is dict and bool(overrides) and set(overrides)<=set(definitions))
    plan_vars=doc.get('variables');cfg_vars=doc['configuration']['root_module'].get('variables')
    _need(type(plan_vars) is dict and set(plan_vars)==set(definitions) and type(cfg_vars) is dict and set(cfg_vars)==set(definitions))
    def json_literal(value, depth=0):
        _need(depth<=12)
        if type(value) is dict:return all(type(k) is str and json_literal(v,depth+1) for k,v in value.items())
        if type(value) is list:return all(json_literal(v,depth+1) for v in value)
        return value is None or type(value) in (str,int,float,bool)
    values={}
    for name,spec in definitions.items():
        _need(not set(spec)-{'type','default','description','sensitive','nullable','__is_block__'} and spec.get('sensitive',False) is False and type(spec.get('nullable',True)) is bool)
        if name in names:_need(spec.get('type') in ('string','${string}'))
        cfg=cfg_vars[name]
        _need(type(cfg) is dict and not set(cfg)-{'default','description','sensitive','nullable'} and cfg.get('sensitive',False) is False and type(cfg.get('nullable',True)) is bool and cfg.get('nullable',True)==spec.get('nullable',True))
        _need(('default' in spec)==('default' in cfg))
        if 'default' in spec:
            default=_var_value(spec,spec['default']);_need(default is not _MISSING and json_literal(default) and _same(default,cfg['default']))
        _need((overrides is not None and name in overrides) or 'default' in spec)
        value=_var_value(spec,(overrides or {}).get(name,spec.get('default')))
        _need(value is not _MISSING and json_literal(value))
        if name in names:_need(type(value) is str and 0<len(value)<=256 and '${' not in value and '%{' not in value)
        _need(type(plan_vars[name]) is dict and set(plan_vars[name])=={'value'} and _same(value,plan_vars[name]['value']))
        values[name]=value
    return values,overrides



def _child_variables(docs, call, cfg_call, parent_values, parent_managed):
    """Match child literals and exact parent-scope managed selectors."""
    definitions={}
    for d in docs:
        for name,spec in _labels(d.get('variable',[])):
            _need(name not in definitions);definitions[name]=spec
    selectors={m.group(1) for _,v in _blocks(docs,'data').values()
               if type(v.get('id')) is str and (m:=_VAR.fullmatch(v['id']))}
    args={k:v for k,v in call.items() if k not in {'source','providers','count','for_each','__is_block__'}}
    cv=cfg_call['module'].get('variables',{})
    expressions=cfg_call.get('expressions',{})
    _need(type(cv) is dict and type(expressions) is dict and set(cv)==set(definitions) and set(args)==set(expressions) and set(args)<=set(definitions) and selectors<=set(definitions) and len(definitions)<=32)
    values={}
    for name,spec in definitions.items():
        _need(not set(spec)-{'type','default','description','sensitive','nullable','__is_block__'} and
              spec.get('sensitive', False) is False and type(spec.get('nullable', True)) is bool)
        cfg=cv[name]
        _need(type(cfg) is dict and not set(cfg)-{'default','description','sensitive','nullable'} and cfg.get('sensitive',False) is False and type(cfg.get('nullable',True)) is bool and cfg.get('nullable',True)==spec.get('nullable',True))
        _need(('default' in spec)==('default' in cfg))
        if 'default' in spec:
            default=_var_value(spec,spec['default']);_need(default is not _MISSING and _same(default,cfg['default']))
        if name in args:
            raw=args[name];ex=expressions[name]
            parent=_VAR.fullmatch(raw) if type(raw) is str else None
            managed=parse_reference(raw,attribute='id',wrapped_only=True,aws_only=True)
            if parent:
                parent_name=parent.group(1)
                _need(parent_name in parent_values and ex=={'references':['var.'+parent_name]})
                raw=parent_values[parent_name]
            elif managed:
                _need(managed in parent_managed and _exact_reference(ex, managed))
                raw=parent_managed[managed]
            else:
                # Only direct literals; avoid comparing a coerced default to an
                # unrelated supplied expression. Compound module inputs remain
                # supported by the existing engine but not this evidence path.
                literal=clean_value(raw)
                _need(type(literal) in (str,int,float,bool) and _same(ex,{'constant_value':literal}))
            if isinstance(raw, _ManagedSelector):
                _need(spec.get('type') in ('string','${string}'))
                value=raw
            else:
                value=_var_value(spec,raw)
        else:
            _need('default' in spec);value=_var_value(spec,spec['default'])
        _need(value is not _MISSING)
        if name in selectors and not isinstance(value, _ManagedSelector):
            _need(spec.get('type') in ('string','${string}') and type(value) is str and 0<len(value)<=256 and '${' not in value and '%{' not in value)
        values[name]=value
    return values


def _literal_repetition(attrs, declaration):
    """Match supported literal count/map exactly, without inferring instances."""
    rep={}
    if 'count' in attrs:rep['count_expression']={'constant_value':attrs['count']}
    if 'for_each' in attrs:
        _need(type(attrs['for_each']) is dict and len(attrs['for_each'])<=300)
        each={}
        for key,value in attrs['for_each'].items():
            k,val=clean_value(key),clean_value(value)
            _need(type(k) is str and k not in each and type(val) in (str,int,bool) and (type(val) is not str or ('${' not in val and '%{' not in val)))
            each[k]=val
        rep['for_each_expression']={'constant_value':each}
    _need(_same(rep,{k:declaration[k] for k in ('count_expression','for_each_expression') if k in declaration}))
    return rep


def _scope_data(docs, root, cr, evidence_rows, prefix, decl_prefix, pk, variable_values, known_managed_ids):
    """Corroborate instances and exact managed selectors passed into this scope."""
    planned={k[len(prefix):]:v for k,v in _index(root.get('resources',[])).items() if k.startswith(prefix)};_need(len(planned)==len(root.get('resources',[])))
    declared=_index(cr.get('resources',[]))
    managed=_blocks(docs,'resource');data=_blocks(docs,'data')
    _need(set(declared)==set(managed)|set(data))
    _need(all(_ROOT.fullmatch(a) and not {'lifecycle','depends_on','provisioner','connection','region'}&set(v) for a,(_,v) in managed.items()))
    _need(all(r.get('provider_config_key')==pk for r in declared.values()))
    managed_instances={}
    for a,(typ,attrs) in managed.items():
        for suffix,_ in instances(_literal_repetition(attrs,declared[a])):
            address=a+suffix
            _need(address not in managed_instances and len(managed_instances)<300)
            managed_instances[address]=(a,typ)
    _need(set(managed_instances)=={a for a,r in planned.items() if r.get('mode')=='managed'})
    parent_inputs = {
        address: _ManagedSelector(kind, identity)
        for address, (_, kind) in managed_instances.items()
        if kind in DATA_FIELDS and prefix+address in known_managed_ids and
        (identity := planned[address]['values'].get('id')) and type(identity) is str
    }
    rows={a:evidence_rows[decl_prefix+a] for a in declared}
    targets={};expected=set()
    for a,(typ,v) in data.items():
        _need(typ in DATA_FIELDS and 'id' in v and not set(v)-{'id','provider','count','for_each','__is_block__'})
        ev=rows[a];_need(ev['hcl_schema_comparison']=='STATIC_TEMPLATE_FIELD_EVIDENCE_ONLY' and not ev['hcl_template_findings'] and ev['schema_comparison']=='TOP_LEVEL_FIELD_NAMES_MATCH')
        d=declared[a];_need(d['mode']=='data' and set(d.get('expressions',{}))=={'id'})
        hrep=_literal_repetition(v,d)
        each=hrep.get('for_each_expression',{}).get('constant_value',{})
        reps=instances(hrep);_need(len(expected)+len(reps)<=300)
        field_counts=ev['plan_data_field_evidence']['field_status_counts']
        _need(all(field_counts.get(f)=={'SUPPLIED_PLAN_VALUE':ev['visible_instance_count']} for f in DATA_FIELDS[typ]))
        selector=v['id'];ex=d['expressions']['id']
        reference=parse_reference(selector,attribute='id',wrapped_only=True,aws_only=True) if type(selector) is str else None
        each_selector=selector=='${each.value}'
        variable=_VAR.fullmatch(selector) if type(selector) is str else None
        managed_selector = None
        if each_selector:
            _need('for_each_expression' in hrep and type(ex) is dict and set(ex)=={'references'} and type(ex['references']) is list and 'each.value' in ex['references'] and set(ex['references'])<={'each','each.value'})
        elif variable:
            name=variable.group(1);literal=variable_values[name]
            _need(ex=={'references':['var.'+name]})
            if isinstance(literal, _ManagedSelector):
                managed_selector = literal
        elif reference:
            _need(reference in managed_instances and managed_instances[reference][1]==typ and _exact_reference(ex, reference))
        else:
            literal=clean_value(selector);_need(type(literal) is str and _same(ex,{'constant_value':literal}))
        for suffix,index in reps:
            address=a+suffix;expected.add(address);r=planned[address]
            _need(r['mode']=='data' and r['type']==typ)
            ident=r['values']['id']
            if managed_selector is not None:
                _need(typ==managed_selector.kind and ident==managed_selector.identity)
                # Keep the symbolic input for the existing Module engine.
                targets[address]=(typ, selector)
            else:
                candidates=[k for k,(_,kind) in managed_instances.items() if kind==typ and planned[k]['values'].get('id')==ident]
                _need(len(candidates)==1 and (ident==each[index] if each_selector else candidates[0]==reference if reference else ident==literal))
                targets[address]=(typ, '${'+candidates[0]+'.id}')
    _need(expected=={a for a,r in planned.items() if r.get('mode')=='data'})
    used=set(); touched_fields=set()
    for a,(typ,attrs) in managed.items():
        _need(declared[a]['mode']=='managed')
        for field in LINK_FIELDS.get(typ,()):
            if field not in attrs:continue
            multi=LINKS[field][1];seq=attrs[field] if multi else [attrs[field]]
            if type(seq) is not list:continue
            converted=[];refs=set()
            for v in seq:
                m=_DATA.fullmatch(v) if type(v) is str else None
                if not m:converted.append(v);continue
                data_addr=m.group(1);kind,target=targets[data_addr]
                _need(kind==LINKS[field][0]);converted.append(target);refs.add(data_addr)
            if refs:
                expr=declared[a].get('expressions',{}).get(field,{})
                _need(type(expr)==dict and type(expr.get('references')) is list and all(x+'.id' in expr['references'] for x in refs))
                actual=converted if multi else converted[0]
                attrs[field]=actual;used.update(refs);touched_fields.add((a,field))
    _need(used==expected)
    for d in docs:d.pop('data',None)
    _need(_no_data(docs))
    return ({prefix+k:(prefix+a,typ) for k,(a,typ) in managed_instances.items()},
            {prefix+a for a in used}, {(prefix+a,field) for a,field in touched_fields},
            {decl_prefix+a for a in declared}, parent_inputs)


def _comparison_provider(docs, doc, overrides):
    """Identify the sole used partition with every root alias corroborated."""
    hcl = {}
    scope = []
    for name, body in (row for d in docs for row in _labels(d.get('provider', []))):
        _need(name == 'aws' and not set(body)-{'region', 'alias', '__is_block__'})
        alias, region = clean_value(body.get('alias', '')), clean_value(body.get('region'))
        reference = _REGION_REFERENCE.fullmatch(region) if type(region) is str else None
        if reference:
            if not scope:
                resolve_root_documents(docs, overrides, _scope_export=scope)
            region = scope[0](region)
        expression = {'references': [reference[1]]} if reference else {'constant_value': region}
        _need(type(alias) is str and alias not in hcl and
              ('alias' not in body or bool(ALIAS.fullmatch(alias))) and
              type(region) is str and len(region) <= 64 and REGION.fullmatch(region))
        hcl[alias] = region, expression
    configuration = doc['configuration']
    providers = configuration['provider_config']
    _need(0 < len(providers) <= 32)
    aliases = {}
    for key, provider in providers.items():
        alias = provider.get('alias', '')
        _need(provider['full_name'] == AWS and provider.get('module_address', '') == '' and
              alias in hcl and alias not in aliases and
              _same(provider['expressions'], {'region': hcl[alias][1]}))
        aliases[alias] = key
    _need(set(hcl) == set(aliases))
    used = set()
    scopes = [configuration['root_module']]
    while scopes:
        scope = scopes.pop()
        used.update(resource['provider_config_key'] for resource in scope.get('resources', []))
        scopes.extend(call['module'] for call in scope.get('module_calls', {}).values())
    _need(len(used) == 1 and used <= set(providers))
    key = next(iter(used))
    alias = providers[key].get('alias', '')
    region, expression = hcl[alias]
    return key, alias, region, 'references' in expression


def project_supplied_root_data(project, selected, entries, plan, raw, doc, evidence, *, tfvars=None):
    """Return evidence and optional transient HCL/Plan comparison snapshots.

    Root and bounded local Module declarations, literal repeated instances, direct ID selections and
    exact typed consumer fields. All input objects and snapshots stay unchanged.
    """
    out={'scope':'SUPPLIED_ROOT_HCL_PLAN_DATA_RELATIONS','status':'RESTRICTED',
         'corroborated_data_instances':0,'corroborated_consumer_fields':0,
         'source_authenticity':'NOT_VERIFIED','account_region_identity':'NOT_VERIFIED',
         'data_lookup':'NOT_PERFORMED','live_observation':False,
         'session_admission_changed':False,'inventory_registration':'NOT_PERFORMED'}
    if not any(row.get('mode')=='data' for row in evidence['rows']):return None,None,None
    stage='ROOT_INPUT_SCOPE'
    try:
        _need(selected in project)
        if len(entries)==1 and entries[0]['name'].endswith('.zip'):
            sources,_=read_project_zip(entries[0]);root,_,items=select_project_root(sources,selected,tfvars)
            # Do not omit automatically selected variables from the evidence.
            from pathlib import PurePosixPath
            _need(not any(str(PurePosixPath(n).parent)==root and (PurePosixPath(n).name=='terraform.tfvars' or n.endswith('.auto.tfvars')) and n!=tfvars for n in sources))
        else:
            _need(selected=='.' and set(project)=={'.'} and tfvars is None)
            items=validate_files(entries,allow_tfvars=True)
        _need(all(n.endswith(('.tf','.tfvars')) for n,_ in items))
        stage='SUPPLIED_PLAN_CONTEXT'
        _need(plan[1]=='sha256-plan-v2:'+hashlib.sha256(raw).hexdigest())
        _need(evidence['instance_evidence']=='VISIBLE_ADDRESS_EVIDENCE_ONLY' and not evidence['unsupported_instance_entries'] and not evidence['module_source_gaps'] and evidence['projected_plan_identity']=='VISIBLE_MANAGED_ADDRESS_SET_MATCH')
        stage='DECLARED_PROVIDER_AND_ADDRESSES'
        docs=project[selected]
        _need(not any(any(k in d for k in ('moved','removed','import','ephemeral','check','action')) for d in docs))
        stage='DATA_SELECTOR_AND_INSTANCE_EVIDENCE'
        variable_values,overrides=_selector_variables(docs,items,doc,[v.get('id') for _,v in _blocks(docs,'data').values()])
        stage='DECLARED_PROVIDER_AND_ADDRESSES'
        pk, alias, region, input_region = _comparison_provider(docs, doc, overrides)
        cfg=doc['configuration']
        unused = len(cfg['provider_config']) - 1
        if unused or input_region:
            # Re-run the normal Plan gates with the corroborated provider and
            # its explicit region from the same submitted HCL and Plan inputs.
            # The original Plan and its standalone admission stay unchanged.
            from backend.iac.plan_adapter import load_plan
            provider = {**cfg['provider_config'][pk], 'expressions': {'region': {'constant_value': region}}}
            scoped = {**doc, 'configuration': {**cfg, 'provider_config': {pk: provider}}}
            scoped_plan = load_plan(json.dumps(scoped).encode('utf-8'))
            _need(scoped_plan[0] == plan[0])
            plan = scoped_plan
        ps=plan[2];context=ps.get('plan_context_evidence',{})
        _need(ps.get('analysis_restricted') is False and context.get('status')=='SUPPLIED_STATIC_CONTEXT_MATCH')
        known_managed_ids = {row['resource'] for row in ps['plan_attribute_status']
                             if row['native_id_status'] == 'PLANNED_VALUE'}
        root=doc['planned_values']['root_module']; cr=cfg['root_module']
        rows={r['address']:r for r in evidence['rows']}
        _need(len(rows)==len(evidence['rows']) and all(r['status']=='DECLARATION_MATCH' and not set(r['findings'])-{'DATA_SOURCE_VALUE_NOT_OBSERVED','NESTED_BLOCK_SEMANTICS_NOT_CHECKED'} and r['hcl_schema_comparison']=='STATIC_TEMPLATE_FIELD_EVIDENCE_ONLY' and not r['hcl_template_findings'] and r['schema_comparison']=='TOP_LEVEL_FIELD_NAMES_MATCH' for r in rows.values()))
        stage='DATA_SELECTOR_AND_INSTANCE_EVIDENCE'
        nested=bool(root.get('child_modules') or cr.get('module_calls') or module_blocks(docs,'module'))
        if nested:
            _need(len(entries)==1 and entries[0]['name'].endswith('.zip') and ps.get('plan_module_evidence',{}).get('status')=='SUPPLIED_STATIC_MODULE_INSTANCE_SET_MATCH')
            out['scope']='SUPPLIED_LOCAL_MODULE_HCL_PLAN_DATA_RELATIONS'
        projected={};managed_instances={};used=set();touched_fields=set();declared_seen=set();scopes=set();selector_count=[0]
        def visit(directory, prefix, decl_prefix, pv, cv, ancestors, scope_values):
            _need(directory in project and directory not in ancestors and len(ancestors)<=8 and len(scopes)<300 and prefix not in scopes)
            scopes.add(prefix)
            local=deepcopy(project[directory]);_need(not any(any(k in d for k in ('moved','removed','import','ephemeral','check','action')) for d in local))
            if prefix:
                _need(not any(d.get('provider') for d in local))
            else:
                if unused or input_region:
                    for document in local:
                        if 'provider' in document:
                            document['provider'] = [
                                {name: {**body, 'region': region}} for name, body in _labels(document['provider'])
                                if clean_value(body.get('alias', '')) == alias
                            ]
                _need(all(((_reference(v['provider']) if 'provider' in v else '')==alias) for _,v in (*_blocks(local,'resource').values(),*_blocks(local,'data').values())))
            selector_count[0]+=len({m.group(1) for _,v in _blocks(local,'data').values() if type(v.get('id')) is str and (m:=_VAR.fullmatch(v['id']))})
            m,u,t,decls,parent_managed=_scope_data(local,pv,cv,rows,prefix,decl_prefix,pk,scope_values,known_managed_ids)
            _need(not (set(m)&set(managed_instances) or u&used) and len(m)+len(managed_instances)<=300 and len(u)+len(used)<=300)
            managed_instances.update(m);used.update(u);touched_fields.update(t);declared_seen.update(decls)
            if directory in projected:_need(_same(local,projected[directory]))
            else:projected[directory]=local
            calls=module_blocks(local,'module');cfg_calls=cv.get('module_calls',{})
            _need(set(calls)==set(cfg_calls))
            children=_index(pv.get('child_modules',[]));expected_children=set()
            for name,call in calls.items():
                cfg_call=cfg_calls[name];source=clean_value(call.get('source'));dest=local_directory(directory,source)
                _need(dest is not None and cfg_call.get('source')==source and not {'version','depends_on','lifecycle'}&set(call))
                for suffix,_ in instances(_literal_repetition(call,cfg_call)):
                    addr=prefix+'module.'+name+suffix;expected_children.add(addr)
                    child_values=_child_variables(project[dest],call,cfg_call,scope_values,parent_managed)
                    visit(dest,addr+'.',decl_prefix+'module.'+name+'.',children[addr],cfg_call['module'],ancestors|{directory},child_values)
            _need(set(children)==expected_children)
        visit(selected,'','',root,cr,set(),variable_values)
        _need(declared_seen==set(rows) and set(managed_instances)=={r.id for r in plan[0]} and len(used)==context['corroborated_data_sources']==context['data_source_count'])
        stage='DERIVED_HCL_STATIC_SCOPE'
        if nested:
            by_name={}
            for directory,local in projected.items():
                names=sorted(n for n in sources if str(PurePosixPath(n).parent)==directory and n.endswith('.tf'))
                _need(len(names)==len(local));by_name.update(zip(names,local))
            resources,_,warnings,calls=expand_project_modules(projected[selected],overrides,sources,selected,lambda n,raw:deepcopy(by_name[n]),context_evidence={})
            _need(not warnings and all(c['status']=='EXPANDED_TOPOLOGY_CANDIDATE' for c in calls))
            derived=(resources,'',{'analysis_restricted':False,'iac_common_model':project_common_model(resources,source='TERRAFORM_HCL')})
        else:
            derived=_load_root_documents(items,projected[selected],overrides)
        _need(derived[2]['analysis_restricted'] is False and _module_direct_eligible(derived[0]) and sum(r.resource_type=='vpc' for r in derived[0])==1 and {r.id for r in derived[0]}==set(managed_instances))
        right={r.id:r for r in plan[0]}
        stage='INSTANCE_CONSUMER_RELATIONS'
        touched=0
        for r in derived[0]:
            a=managed_instances[r.id][0]
            for base,field in touched_fields:
                if base==a:
                    _need(field in r.attributes and _same(r.attributes[field],right[r.id].attributes.get(field)))
                    touched+=1
        _need(touched>=len(touched_fields))
        out.update(status='SUPPLIED_STATIC_RELATIONS_MATCH',corroborated_data_instances=len(used),corroborated_consumer_fields=touched)
        if selector_count[0]:out['corroborated_selector_variables']=selector_count[0]
        if unused:
            out['unused_corroborated_provider_configurations'] = unused
        if input_region:
            out['provider_region_input'] = 'CORROBORATED_DECLARED_INPUT'
        return out,derived,plan
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError):
        out['restriction_stage']=stage
        return out,None,None
