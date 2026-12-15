"""Bounded offline project declaration comparison. Never executes Terraform or inputs."""
import re
from collections import Counter
from backend.iac.provider_binding_evidence import _hcl, _labels, _reference, _REF
from backend.iac.provider_schema_audit import AWS, audit_provider_declarations, _name
from backend.iac.local_modules import local_directory
from backend.iac.terraform_parser import clean_value
from backend.iac.dynamic_declaration import audit_hcl_dynamic_blocks, inspect_inactive_resource

_IDENT = r'[A-Za-z_][A-Za-z0-9_-]{0,127}'
_INDEX = r'(?:\[(?:0|[1-9][0-9]{0,9}|"[A-Za-z0-9_-]{1,64}")\])?'
_MODULE = r'(?:module\.' + _IDENT + _INDEX + r'\.){0,8}'
_INSTANCE = re.compile(_MODULE + r'(?:data\.)?' + _IDENT + r'\.' + _IDENT + _INDEX, re.ASCII)
_SCOPE = re.compile(r'(?:module\.' + _IDENT + _INDEX + r'\.){1,8}', re.ASCII)


def declaration_address(address):
    """Restricted instance grammar; unsupported keys never guessed or echoed."""
    if type(address) is not str or len(address)>4096 or not _INSTANCE.fullmatch(address):
        return None
    return re.sub(r'\[[^\]]*\]', '', address)


def _scope(docs):
    rows, _, other = _hcl(docs)
    providers=set(); aliases=set(); calls={}; explicit=False
    for doc in docs:
        for name, body in _labels(doc.get('provider', [])):
            if name=='aws': providers.add(clean_value(body.get('alias','')))
        for t in doc.get('terraform', []):
            for req in t.get('required_providers', []):
                for k, spec in req.items():
                    if clean_value(k)!='aws' or type(spec) is not dict: continue
                    explicit=clean_value(spec.get('source')) in ('hashicorp/aws',AWS)
                    raw=spec.get('configuration_aliases',[])
                    if type(raw) is not list or len(raw)>128: raise ValueError('Invalid aliases')
                    for v in raw:
                        a=_reference(v)
                        if not a or a in aliases: raise ValueError('Invalid configuration alias')
                        aliases.add(a)
        for n, body in _labels(doc.get('module', [])):
            if n in calls: raise ValueError('Duplicate module call')
            calls[n]=body
    return rows,providers,aliases,calls,explicit,other


def _remap(call, parent, allowed):
    if 'providers' not in call:
        return {'':parent['']} if '' in parent else {}, []
    raw=call['providers']; out={}; issues=[]; seen=set()
    if type(raw) is not dict or len(raw)>128: return {},['MODULE_PROVIDER_MAP_UNSUPPORTED']
    for k,v in raw.items():
        if k=='__is_block__': continue
        # python-hcl2 represents bare keys as text or interpolation traversals.
        a=_reference(k) if type(k) is str and k.startswith('${') else (_reference('${'+k+'}') if type(k) is str and _REF.fullmatch(k) else None)
        b=_reference(v)
        # Some parser versions return bare default traversal as 'aws'.
        if v=='aws': b=''
        if a is None or b is None or a not in allowed or a in seen:
            issues.append('MODULE_PROVIDER_MAP_UNSUPPORTED');continue
        seen.add(a)
        if b not in parent: issues.append('PARENT_PROVIDER_UNRESOLVED');continue
        out[a]=parent[b]
    if issues: return {}, sorted(set(issues))
    return out, []


def _literal_activity(spec, ancestor_zero=False):
    """Only literal zero is proof of inactivity; never evaluate data or inputs."""
    findings=inspect_inactive_resource(spec)
    zero=False
    if not ('count' in spec and 'for_each' in spec):
        if 'count' in spec:
            v=spec['count']; zero=type(v) is int and v==0
        elif 'for_each' in spec:
            v=spec['for_each']; zero=type(v) is dict and not v
    return ('LITERAL_ZERO_DECLARATION' if ancestor_zero or zero else 'NOT_EVALUATED'), findings


def _schema_template(mode, address, attrs, schema):
    """Check the HCL template itself, not Plan expressions or evaluated values."""
    typ=address.split('.')[-2]
    table=schema['provider_schemas'][AWS].get('data_source_schemas' if mode=='data' else 'resource_schemas',{})
    entry=table.get(typ)
    if type(entry) is not dict or type(entry.get('block')) is not dict:
        return 'NOT_COMPARABLE',['HCL_SCHEMA_MISSING']
    result=audit_hcl_dynamic_blocks(attrs,entry['block'],None,inactive=True)
    return ('STATIC_TEMPLATE_FIELD_EVIDENCE_ONLY' if not result['findings'] else 'STATIC_TEMPLATE_FIELD_GAPS',result['findings'])


def _instances(plan, declarations):
    if 'planned_values' not in plan: return {},'NOT_SUPPLIED',0,set(),{}
    root=plan['planned_values']; counts=Counter(); seen=set(); managed=set(); data={}; unsupported=0; visited=0; entries=0
    if type(root) is not dict: raise ValueError('Invalid planned values')
    def visit(mod, prefix='', depth=0):
        nonlocal unsupported,visited,entries
        visited+=1
        if depth>8 or visited>4096 or type(mod) is not dict: raise ValueError('Invalid instance tree')
        rs=mod.get('resources',[]); children=mod.get('child_modules',[])
        if type(rs) is not list or type(children) is not list or len(rs)+len(children)>10000: raise ValueError('Invalid instance list')
        entries+=len(rs)+len(children)
        if entries>10000: raise ValueError('Instance entry limit')
        for r in rs:
            if type(r) is not dict: raise ValueError('Invalid instance')
            a=r.get('address'); d=declaration_address(a)
            if d is None: unsupported+=1;continue
            if a in seen: raise ValueError('Duplicate instance')
            seen.add(a)
            if len(seen)>10000: raise ValueError('Instance limit')
            if not a.startswith(prefix) or not _INSTANCE.fullmatch(a[len(prefix):]) or a[len(prefix):].startswith('module.') or d not in declarations:
                unsupported+=1;continue
            mode='data' if a[len(prefix):].startswith('data.') else 'managed'
            if 'mode' in r and r['mode']!=mode:
                unsupported+=1;continue
            # Check redundant identity fields if supplied; do not guess from them.
            typ,name=d.split('.')[-2:]
            if any(k in r and r[k]!=v for k,v in [('type',typ),('name',name),('provider_name',AWS)]):
                unsupported+=1;continue
            counts[d]+=1
            if mode=='managed': managed.add(a)
            else: data.setdefault(d,[]).append(r)
        for child in children:
            if type(child) is not dict: raise ValueError('Invalid child instance')
            a=child.get('address')
            if type(a) is not str or not _SCOPE.fullmatch(a+'.') or not a.startswith(prefix) or not re.fullmatch(r'module\.'+_IDENT+_INDEX,a[len(prefix):]):
                unsupported+=1;continue
            if a in seen: raise ValueError('Duplicate module instance')
            seen.add(a);visit(child,a+'.',depth+1)
    if 'root_module' in root: visit(root['root_module'])
    return counts,'PARTIAL_ADDRESS_EVIDENCE' if unsupported else 'VISIBLE_ADDRESS_EVIDENCE_ONLY',unsupported,managed,data


def compare_module_providers(project, plan, schema, *, root=".", projected_plan_addresses=None):
    """project maps virtual directories to explicitly supplied HCL document lists."""
    if type(project) is not dict or type(root) is not str or root not in project or len(project)>64: raise ValueError('Invalid project')
    if any(type(k) is not str or (k!='.' and local_directory('.', './'+k)!=k) for k in project): raise ValueError('Invalid directory')
    if any(type(v) is not list for v in project.values()) or sum(map(len,project.values()))>256: raise ValueError('Document limit')
    evidence=audit_provider_declarations(plan,schema)
    cfg=plan['configuration']; ps=cfg['provider_config']; plan_rows={r['address']:r for r in evidence['rows']}; raw={}; plan_calls={}
    def collect(m,prefix=''):
        for r in m.get('resources',[]):
            a=prefix+('data.' if r['mode']=='data' else '')+r['type']+'.'+r['name'];raw[a]=r
        for n,c in m.get('module_calls',{}).items():
            scope=prefix+'module.'+n+'.';plan_calls[scope]=c;collect(c['module'],scope)
    collect(cfg['root_module'])
    counts,instance_status,unsupported,managed,data=_instances(plan,plan_rows)
    from backend.iac.data_source_evidence import summarize_data_values
    data_evidence=summarize_data_values(plan,schema,data,plan_rows)
    projection='NOT_CHECKED'
    if projected_plan_addresses is not None:
        if not isinstance(projected_plan_addresses,(list,set,tuple)) or len(projected_plan_addresses)>300 or any(type(x) is not str for x in projected_plan_addresses):
            raise ValueError('Invalid projected addresses')
        projection=('VISIBLE_MANAGED_ADDRESS_SET_MATCH' if instance_status=='VISIBLE_ADDRESS_EVIDENCE_ONLY' and len(projected_plan_addresses)==len(set(projected_plan_addresses)) and set(projected_plan_addresses)==managed else 'MANAGED_ADDRESS_SET_NOT_MATCHED')
    identities={}; duplicate=set()
    for k,p in ps.items():
        a=p.get('alias','')
        if p.get('full_name')!=AWS or p.get('module_address','')!='' or type(a) is not str or not _REF.fullmatch('aws'+('.'+a if a else '')): continue
        if a in identities: duplicate.add(a)
        identities[a]=k
    hcl={}; gaps={}; scopes=0; visited_dirs=set()
    def visit(directory,prefix,parent,call,ancestors,depth,ancestor_zero=False,ancestor_findings=()):
        nonlocal scopes
        scopes+=1
        if depth>8 or scopes>64: raise ValueError('Module scope limit')
        if directory is None or directory not in project or directory in ancestors:
            gaps[prefix]='MODULE_SOURCE_NOT_EVIDENCED';return
        if call is not None and 'source' in plan_calls.get(prefix,{}):
            if clean_value(call.get('source'))!=plan_calls[prefix]['source']:
                gaps[prefix]='MODULE_SOURCE_DIFFERENT';return
        visited_dirs.add(directory)
        rows,providers,aliases,calls,explicit,other=_scope(project[directory])
        problems=[]
        if other: problems.append('HCL_NON_AWS_PROVIDER_PRESENT')
        if not explicit: problems.append('AWS_SOURCE_NOT_EXPLICITLY_DECLARED')
        if depth==0:
            env={a:a for a in providers|{''}}
            if aliases: problems.append('ROOT_CONFIGURATION_ALIASES_UNSUPPORTED')
        else:
            env,problems2=_remap(call,parent,aliases|{''});problems+=problems2
            if providers: problems.append('LEGACY_CHILD_PROVIDER_UNSUPPORTED')
            if aliases-set(env): problems.append('CHILD_ALIAS_NOT_MAPPED')
        if problems: env={}
        bodies={}
        for doc in project[directory]:
            for kind,mode in [('resource','managed'),('data','data')]:
                for typ,instances in _labels(doc.get(kind,[])):
                    for name,attrs in _labels([instances]):
                        bodies[('data.' if mode=='data' else '')+typ+'.'+name]=attrs
        for a,(mode,alias,issues) in rows.items():
            if len(hcl)>=300: raise ValueError('Declaration limit')
            findings=[x for x in issues if x!='HCL_ALIAS_NOT_DECLARED']+problems
            if alias is not None and alias not in env: findings.append('HCL_PROVIDER_UNRESOLVED')
            activity,repeat_findings=_literal_activity(bodies[a],ancestor_zero)
            schema_status,schema_findings=_schema_template(mode,a,bodies[a],schema)
            if activity=='LITERAL_ZERO_DECLARATION':
                # Reuse the inactive syntax audit; no resource instance or provider execution.
                from backend.iac.dynamic_declaration import inspect_inactive_resource
                from backend.iac.local_modules import _blocks
                try:
                    declared_vars=set(_blocks(project[directory],'variable'))
                    declared_locals={clean_value(k) for d in project[directory] for b in d.get('locals',[]) for k in b if k!='__is_block__'}
                    static_findings=inspect_inactive_resource(bodies[a],declared_variables=declared_vars,declared_locals=declared_locals)
                except (ValueError,TypeError,AttributeError):
                    static_findings=['INACTIVE_DECLARATION_SCOPE_UNSUPPORTED']
                if static_findings:
                    schema_findings=sorted(set(schema_findings)|set(static_findings))
                    if schema_status!='NOT_COMPARABLE': schema_status='STATIC_TEMPLATE_FIELD_GAPS'
            hcl[prefix+a]=(mode,env.get(alias),findings,activity,schema_status,sorted(set(schema_findings+repeat_findings+list(ancestor_findings))))
        for n,c in calls.items():
            dest=local_directory(directory,clean_value(c.get('source')))
            activity,repeat_findings=_literal_activity(c,ancestor_zero)
            visit(dest,prefix+'module.'+n+'.',env,c,ancestors|{directory},depth+1,activity=='LITERAL_ZERO_DECLARATION',tuple(set(ancestor_findings)|set(repeat_findings)))
    visit(root,'',{},None,set(),0)
    rows=[]
    for a in sorted(set(hcl)|set(plan_rows)):
        h=hcl.get(a); p=plan_rows.get(a); findings=[]; status='NOT_COMPARABLE'; mode=h[0] if h else p['mode']
        if h: findings+=h[2]
        if p: findings+=p['findings']
        if not h: findings.append(next((reason for x,reason in gaps.items() if a.startswith(x)), 'HCL_DECLARATION_MISSING'))
        elif not p: findings.append('PLAN_DECLARATION_MISSING')
        elif not any(x!='DATA_SOURCE_VALUE_NOT_OBSERVED' for x in h[2]):
            k=raw[a].get('provider_config_key'); provider=ps.get(k) if type(k) is str else None
            alias=h[1]; pa=provider.get('alias','') if provider else None
            if not provider or provider.get('full_name')!=AWS or provider.get('module_address','')!='' or type(pa) is not str or not _REF.fullmatch('aws'+('.'+pa if pa else '')): findings.append('PLAN_ROOT_PROVIDER_NOT_EVIDENCED')
            elif alias in duplicate or pa in duplicate: findings.append('PLAN_PROVIDER_IDENTITY_AMBIGUOUS')
            elif alias!=pa: status='DIFFERENT';findings.append('PROVIDER_ALIAS_DIFFERENT')
            elif identities.get(alias)==k: status='DECLARATION_MATCH'
            else: findings.append('PLAN_PROVIDER_IDENTITY_UNRESOLVED')
        if h and h[3]=='LITERAL_ZERO_DECLARATION' and counts.get(a,0):
            findings.append('HCL_ZERO_WITH_VISIBLE_INSTANCE');status='NOT_COMPARABLE'
        if p and p['activity']=='LITERAL_ZERO_DECLARATION' and counts.get(a,0):
            findings.append('PLAN_ZERO_WITH_VISIBLE_INSTANCE');status='NOT_COMPARABLE'
        rows.append({'address':a,'mode':mode,'status':status,'plan_activity':p['activity'] if p else 'NOT_EVIDENCED','hcl_activity':h[3] if h else 'NOT_EVIDENCED','hcl_schema_comparison':h[4] if h else 'NOT_COMPARABLE','hcl_template_findings':h[5] if h else [],'visible_instance_count':counts.get(a,0) if instance_status!='NOT_SUPPLIED' else None,'schema_comparison':p['schema_comparison'] if p else 'NOT_COMPARABLE','findings':sorted(set(findings)),'data_value':'NOT_OBSERVED' if mode=='data' else 'NOT_APPLICABLE',
                     'provider_partition':p.get('provider_identity') if p and status=='DECLARATION_MATCH' else None,
                     'provider_scope':'DECLARED_ALIAS' if p and status=='DECLARATION_MATCH' and p.get('provider_alias_present') else 'DECLARED_DEFAULT' if p and status=='DECLARATION_MATCH' else 'UNRESOLVED',
                     'plan_data_field_evidence':data_evidence.get(a) if mode=='data' else None})
    return {'status':'DECLARATION_EVIDENCE_ONLY','rows':rows,'counts':{s:sum(r['status']==s for r in rows) for s in ('DECLARATION_MATCH','DIFFERENT','NOT_COMPARABLE')},'module_source_gaps':len(gaps),'unused_supplied_directories':len(set(project)-visited_dirs),'instance_evidence':instance_status,'projected_plan_identity':projection,'unsupported_instance_entries':unsupported,'hcl_scope_completeness':'NOT_VERIFIED','provider_package_version':'NOT_VERIFIED','instance_coverage':'NOT_VERIFIED','source_authenticity':'NOT_VERIFIED','account_region_identity':'NOT_VERIFIED','terraform_validation':'NOT_PERFORMED','data_lookup':'NOT_PERFORMED','session_admission_changed':False,'actual_aws':'NOT_PERFORMED'}
