"""Narrow static context proof for one declared Provider and matched data IDs.

No AWS identity proof, schema inference, new managed resource, or data lookup.
A supplied no-op data value may corroborate an already managed typed relation;
it cannot supply an otherwise missing identity or policy field.
"""
import re
from backend.iac.common_model import LINKS, LINK_FIELDS
from backend.iac.resource_address import resource_kind
from backend.analyzer.network_acl_analyzer import ref

AWS='registry.terraform.io/hashicorp/aws'
DATA_FIELDS={'aws_vpc':('id','cidr_block'), 'aws_subnet':('id','vpc_id','cidr_block'), 'aws_security_group':('id','vpc_id')}
REGION=re.compile(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',re.ASCII)
ALIAS=re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,127}',re.ASCII)
ADDRESS=re.compile(r'data\.(aws_vpc|aws_subnet|aws_security_group)\.([A-Za-z_][A-Za-z0-9_-]{0,127})',re.ASCII)


def validate_explicit_context(doc, parsed, resources, cfg, provider_key, declared_region, alias, *, modules=None):
    from backend.iac.plan_adapter import _after_agrees, _has_mask, _mask_at, _mask_valid
    from backend.iac.data_source_evidence import _valid
    from backend.iac.explicit_plan_policy import complete_network_evidence
    root=doc.get('planned_values',{}).get('root_module',{})
    data_rows=modules['data_rows'] if modules is not None else [r for r in root.get('resources',[]) if isinstance(r,dict) and r.get('mode')=='data']
    data_changes=[r for r in doc['resource_changes'] if r.get('mode')=='data' and not r.get('deposed')]
    data_cfg={a:r for a,r in cfg.items() if r.get('mode')=='data'}
    requested=bool(modules is not None or alias or data_rows or data_changes or data_cfg)
    if not requested:return None,set()
    reasons=set()
    def bad(s):reasons.add(s)
    report={'scope':'SUPPLIED_SINGLE_DECLARED_PROVIDER_CONTEXT', 'provider_alias_present':bool(alias),
            'data_source_count':len(data_rows),'corroborated_data_sources':0,
            'account_region_identity':'NOT_VERIFIED','source_authenticity':'NOT_VERIFIED','data_lookup':'NOT_PERFORMED','live_observation':False,
            'status':'RESTRICTED'}
    if not provider_key or type(declared_region) is not str or not REGION.fullmatch(declared_region):bad('Explicit context requires literal provider region')
    if alias and (type(alias) is not str or not ALIAS.fullmatch(alias)):bad('Invalid provider alias declaration')
    if len(data_rows)>300 or len(data_changes)>300 or len(data_cfg)>300:bad('Explicit data source limit');return report,reasons
    changes={r['address']:r for r in doc['resource_changes'] if r.get('mode')=='managed' and not r.get('deposed')}
    def fully_known(row, change_row, fields):
        if type(change_row) is not dict or any(k in change_row and change_row[k]!=row.get(k) for k in ('type','name','provider_name')):return False
        c=change_row.get('change'); values=row.get('values')
        if type(c) is not dict or type(values) is not dict or type(c.get('after')) is not dict:return False
        if c.get('actions') not in (['no-op'],['create'],['update'],['delete','create'],['create','delete']):return False
        masks=(row.get('sensitive_values'),c.get('after_sensitive'),c.get('after_unknown'))
        if any(type(m) not in (dict,bool) or not _mask_valid(m) for m in masks):return False
        return all(k in values and all(type(_mask_at(m,k)) is bool and not _has_mask(_mask_at(m,k)) for m in masks) and _after_agrees(values,c,k,row.get('type')) for k in fields)
    managed_by_id={}; duplicates=set(); managed_rows={r.id:r for r in resources}
    for row,rid,values,*_ in parsed:
        c=changes.get(row['address']); decl=cfg.get(row['address'],{})
        if row['address']!=rid or decl.get('mode')!='managed' or any(k in decl and decl[k]!=row.get(k) for k in ('type','name')) or decl.get('provider_config_key')!=provider_key or not fully_known(row,c,('region',)) or not complete_network_evidence(row,c.get('change')) or values.get('region')!=declared_region:
            bad('Managed provider region or change evidence not established')
        if row['type'] in DATA_FIELDS:
            fields=DATA_FIELDS[row['type']]
            if fully_known(row,c,fields+('region',)) and all(_valid(row['type'],k,values[k]) for k in fields):
                key=values['id']
                if key in managed_by_id:duplicates.add(key)
                managed_by_id[key]=(row,rid)
    for key in duplicates:managed_by_id.pop(key,None)
    # Strictly require one exact root unindexed declaration, instance and
    # active change per data source, with no cross-provider inference.
    change_map={}
    for row in data_changes:
        address=row.get('address')
        if type(address) is not str or address in change_map:bad('Duplicate or invalid data change evidence');continue
        change_map[address]=row
    seen=set()
    for row in data_rows:
        address=row.get('address'); scope=modules['scopes'].get(address, '') if modules is not None else ''
        prefix=scope+'.' if scope else ''
        local_address=address[len(prefix):] if type(address) is str and address.startswith(prefix) else None
        # Only an independently certified instance set can admit indexed data.
        # Keep exact indexed reference hints; never infer a key from value or order.
        index = modules['indices'].get(address) if modules is not None else None
        suffix = f'[{index}]' if type(index) is int else f'["{index}"]' if type(index) is str else ''
        base_address = local_address[:-len(suffix)] if suffix and local_address and local_address.endswith(suffix) else local_address if not suffix else None
        match=ADDRESS.fullmatch(base_address) if base_address is not None else None
        if not match or address in seen:bad('Unsupported or duplicate data instance');continue
        seen.add(address);typ,name=match.groups(); c=change_map.get(address,{}); decl=data_cfg.get(address,{})
        if (row.get('type')!=typ or row.get('name')!=name or row.get('provider_name')!=AWS or
            decl.get('provider_config_key')!=provider_key or (index is None and ('count_expression' in decl or 'for_each_expression' in decl)) or
            any(k in decl and decl[k]!=v for k,v in (('type',typ),('name',name))) or
            not fully_known(row,c,DATA_FIELDS[typ]+('region',)) or c.get('change',{}).get('actions')!=['no-op']):
            bad('Data source declaration or supplied no-op evidence incomplete');continue
        values=row['values']
        if values['region']!=declared_region or not all(_valid(typ,k,values[k]) for k in DATA_FIELDS[typ]):bad('Data source field or region invalid');continue
        target=managed_by_id.get(values['id'])
        if target is None or target[0]['type']!=typ or any(target[0]['values'][k]!=values[k] for k in DATA_FIELDS[typ]) or target[0]['values']['region']!=declared_region:
            bad('Data source has no consistent managed identity');continue
        target_id=target[1]; target_resource=managed_rows.get(target_id)
        if target_resource is None:bad('Data source managed projection missing');continue
        # Require explicit configuration dependency and a corresponding known
        # typed value in the normalized managed projection. This is corroboration,
        # not a claim that configuration.references evaluates an expression.
        corroborated=False
        for managed in resources:
            if modules is not None and modules['scopes'].get(managed.id) != scope:continue
            kind=resource_kind(managed.id); mcfg=cfg.get(managed.id,{})
            expressions=mcfg.get('expressions',{})
            if type(expressions) is not dict:continue
            for field in LINK_FIELDS.get(kind,()):
                if LINKS[field][0]!=typ:continue
                expr=expressions.get(field,{})
                refs=expr.get('references',[]) if isinstance(expr,dict) else []
                if type(refs) is not list or len(refs)>300 or local_address+'.id' not in refs:continue
                value=managed.attributes.get(field); seq=value if LINKS[field][1] else [value]
                if isinstance(seq,list) and target_id in [ref(v) for v in seq]:corroborated=True
        if not corroborated:bad('Data source typed managed relation not corroborated');continue
        report['corroborated_data_sources']+=1
    if seen!=set(data_cfg) or seen!=set(change_map):bad('Data source declaration instance and change sets differ')
    if root.get('child_modules') and modules is None:bad('Nested provider/data contexts not supported')
    if not reasons:report['status']='SUPPLIED_STATIC_CONTEXT_MATCH'
    return report,reasons
