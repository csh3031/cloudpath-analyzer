"""Bounded, scope-aware Plan relationship evidence; never a graph or policy input.

Configuration references are dependencies, not proof of an attribute's value.
An unindexed declaration can correspond to multiple planned instances.
"""
import re
from collections import defaultdict
from backend.iac.resource_address import INDEX, resource_kind, parse_reference

MAX_WORK = 4096
MAX_ROWS = 300
MAX_TARGETS = 300
_SCOPE = re.compile(r'module\.([A-Za-z_][A-Za-z0-9_-]*)' + INDEX + r'\.', re.ASCII)


def relationship_evidence(doc, parsed, resources, provenance, kinds, ref_fields):
    """Only export canonical planned addresses and allowlisted direct fields.

    Module output/data/variable references, nested rule expressions and opaque
    addresses are not interpreted. Configuration tree paths are declarations;
    planned instance scopes retain their indexes. No sibling index guessing.
    """
    work = MAX_WORK
    incomplete = False

    def spend():
        nonlocal work, incomplete
        if work <= 0:
            incomplete = True
            return False
        work -= 1
        return True

    def scope_parts(address):
        pos = 0
        names = []
        while (m := _SCOPE.match(address, pos)):
            names.append(m.group(1))
            pos = m.end()
        return address[:pos], tuple(names), address[pos:]

    configs = {}
    def walk(node, path=()):
        nonlocal incomplete
        if not spend(): return
        if not isinstance(node, dict) or len(path) > 8:
            incomplete = True
            return
        rows = node.get('resources', [])
        if not isinstance(rows, list):
            incomplete = True
            return
        unique = {}; duplicate = set()
        for c in rows:
            if not spend(): return
            if not isinstance(c, dict):
                incomplete = True; continue
            a = c.get('address')
            if not isinstance(a, str) or len(a) > 1000:
                incomplete = True; continue
            if c.get('mode') != 'managed' or not resource_kind(a) or a.startswith('module.') or '[' in a:
                continue
            if a in unique: duplicate.add(a); incomplete = True
            unique[a] = c
        configs[path] = {a:c for a,c in unique.items() if a not in duplicate}
        calls = node.get('module_calls', {})
        if not isinstance(calls, dict):
            incomplete = True; return
        for name, call in calls.items():
            if not spend(): return
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', name, re.ASCII) or not isinstance(call, dict):
                incomplete = True; continue
            walk(call.get('module'), path+(name,))

    configuration = doc.get('configuration')
    if isinstance(configuration, dict):
        walk(configuration.get('root_module'))
    else:
        incomplete = True
    by_id = {r.id:r for r in resources}
    states = {p['resource']:p['attributes'] for p in provenance}
    declared = defaultdict(list)
    instance_info = []
    for row,rid,*_ in parsed:
        if rid != row['address'] or not resource_kind(rid):
            incomplete = True; continue
        scope,path,local = scope_parts(rid)
        decl = row['type']+'.'+row['name']
        declared[(scope,decl)].append(rid)
        instance_info.append((rid,scope,path,decl))
    out = []; target_count = 0
    for rid,scope,path,decl in instance_info:
        if not spend(): break
        c = configs.get(path,{}).get(decl)
        if c is None: incomplete = True
        expressions = c.get('expressions', {}) if c else {}
        if not isinstance(expressions, dict):
            incomplete = True; expressions = {}
        for field in sorted(set(kinds.get(resource_kind(rid), ('','',''))[2].split()) & ref_fields):
            if not spend(): break
            state = states[rid].get(field, 'NOT_PROVIDED')
            if state == 'SENSITIVE': continue
            value = by_id[rid].attributes.get(field)
            expr = expressions.get(field)
            if expr is None and value is None: continue
            resolved = set()
            if state == 'PLANNED_VALUE':
                for v in (value if isinstance(value,list) else [value]):
                    if not spend(): return {'rows':out,'detail_incomplete':True}
                    a = parse_reference(v, attribute='id', wrapped_only=True, aws_only=True)
                    if a in by_id and resource_kind(a): resolved.add(a)
            candidates = set(); ambiguous = False; unsupported = False
            if expr is not None:
                refs = expr.get('references',[]) if isinstance(expr,dict) else None
                if not isinstance(refs,list):
                    incomplete = unsupported = True
                else:
                    for v in refs:
                        if not spend(): return {'rows':out,'detail_incomplete':True}
                        a = parse_reference(v, attribute='id', aws_only=True) if isinstance(v,str) and len(v)<=1000 and not v.startswith('${') else None
                        if not a or a.startswith('module.'):
                            unsupported = True; continue
                        if '[' in a:
                            targets = [scope+a] if scope+a in by_id else []
                        else:
                            targets = declared.get((scope,a), [])
                        if not targets: unsupported = True
                        if len(targets)>1: ambiguous = True
                        candidates.update(targets)
            if not resolved and not candidates and expr is None: continue
            if len(out)>=MAX_ROWS or target_count+len(resolved)+len(candidates)>MAX_TARGETS:
                incomplete = True
                return {'rows':out,'detail_incomplete':incomplete}
            if not resolved: comparison = 'NO_RESOLVED_ID'
            elif not candidates: comparison = 'NO_SUPPORTED_CANDIDATE'
            elif resolved & candidates: comparison = 'CANDIDATE_OVERLAP'
            else: comparison = 'NO_CANDIDATE_OVERLAP'
            out.append({'resource':rid,'field':field,'value_status':state,
                        'resolved_targets':sorted(resolved),'candidate_targets':sorted(candidates),
                        'multiple_instances':ambiguous,'unsupported_reference_present':unsupported,
                        'comparison':comparison,'kind':'PLAN_RELATIONSHIP_EVIDENCE',
                        'connectivity_status':'NOT_EVALUATED'})
            target_count += len(resolved)+len(candidates)
    return {'rows':out,'detail_incomplete':incomplete}
