"""Correlate explicitly supplied declarations with existing static projections.

Diagnostic-only: no account/region identity, effective policy or new admission.
"""
from collections import Counter
from pathlib import PurePosixPath
from backend.iac.module_provider_evidence import compare_module_providers, declaration_address
from backend.iac.upload_snapshot import validate_files, read_project_zip, select_project_root
from backend.iac.plan_adapter import _read
from backend.iac.cross_input_audit import compare_snapshots
from backend.iac.session_projection import compare_direct_sessions


def correlate(hcl, plan, evidence):
    """Counts per declaration are not a replacement for exact instance identity."""
    indexes=[]; counts=[]; unsupported=[]
    for snapshot in (hcl,plan):
        ids=set(); c=Counter(); unknown=0
        for r in snapshot[0]:
            if r.id in ids: raise ValueError('Duplicate projection identity')
            ids.add(r.id)
            address=declaration_address(r.id)
            if address is None or r.provider!='aws': unknown+=1; continue
            c[address]+=1
        indexes.append(ids); counts.append(c); unsupported.append(unknown)
    rows=[]; gaps=[]; declared={r['address']:r for r in evidence['rows']}
    for address in sorted(set(declared)|set(counts[0])|set(counts[1])):
        item=declared.get(address); h,p=(c[address] for c in counts); reasons=[]
        visible=item['visible_instance_count'] if item else None
        if not item: reasons.append('DECLARATION_EVIDENCE_MISSING')
        else:
            if item['status']!='DECLARATION_MATCH': reasons.append('PROVIDER_DECLARATION_NOT_MATCHED')
            if item['schema_comparison']!='TOP_LEVEL_FIELD_NAMES_MATCH': reasons.append('SCHEMA_FIELDS_NOT_MATCHED')
            if set(item['findings'])-{'NESTED_BLOCK_SEMANTICS_NOT_CHECKED'}: reasons.append('DECLARATION_FINDINGS_PRESENT')
            if item.get('hcl_schema_comparison')!='STATIC_TEMPLATE_FIELD_EVIDENCE_ONLY' or item.get('hcl_template_findings'):
                reasons.append('HCL_TEMPLATE_FIELD_EVIDENCE_INCOMPLETE')
            if item.get('hcl_activity')=='LITERAL_ZERO_DECLARATION':
                reasons.append('INACTIVE_HCL_DECLARATION_VALIDATION_PENDING')
                if h: reasons.append('HCL_ZERO_WITH_PROJECTED_INSTANCE')
            if item['mode']!='managed': reasons.append('DATA_VALUE_NOT_OBSERVED')
            elif item.get('provider_scope')=='DECLARED_ALIAS': reasons.append('PROVIDER_EFFECTIVE_CONTEXT_UNVERIFIED')
            if item['plan_activity']=='LITERAL_ZERO_DECLARATION': reasons.append('INACTIVE_DECLARATION_VALIDATION_PENDING')
        if visible is None or visible!=p: reasons.append('VISIBLE_PLAN_COUNT_NOT_MATCHED')
        if not h or h!=p: reasons.append('PROJECTED_COUNT_NOT_MATCHED')
        rows.append({'address':address,'hcl_projected_count':h,'plan_projected_count':p,'plan_visible_count':visible,'status':'DECLARATION_PROJECTION_MATCH' if not reasons else 'NOT_COMPARABLE','reasons':reasons,'provider_partition':item.get('provider_partition') if item else None,'provider_scope':item.get('provider_scope','UNRESOLVED') if item else 'UNRESOLVED'})
    if not rows or any(r['reasons'] for r in rows): gaps.append('DECLARATION_PROJECTION_GAPS')
    if indexes[0]!=indexes[1]: gaps.append('PROJECTED_INSTANCE_IDENTITIES_DIFFER')
    if any(unsupported): gaps.append('UNSUPPORTED_PROJECTED_ADDRESSES')
    if evidence['instance_evidence']!='VISIBLE_ADDRESS_EVIDENCE_ONLY' or evidence['unsupported_instance_entries']: gaps.append('PLAN_INSTANCE_EVIDENCE_INCOMPLETE')
    if evidence.get('projected_plan_identity')=='MANAGED_ADDRESS_SET_NOT_MATCHED': gaps.append('VISIBLE_PLAN_PROJECTED_ADDRESS_SET_DIFFER')
    if evidence['module_source_gaps']: gaps.append('MODULE_SOURCE_GAPS')
    return {'status':'DECLARATION_PROJECTION_GAPS' if gaps else 'VISIBLE_DECLARATION_PROJECTION_MATCH', 'rows':rows,'reasons':gaps,'unsupported_hcl_count':unsupported[0],'unsupported_plan_count':unsupported[1], 'exact_projected_address_sets_match':indexes[0]==indexes[1], 'instance_coverage':'NOT_VERIFIED','source_authenticity':'NOT_VERIFIED','account_region_identity':'NOT_VERIFIED','terraform_validation':'NOT_PERFORMED','session_admission_changed':False,'actual_aws':'NOT_PERFORMED'}


def project_documents(entries, root=None, tfvars=None):
    import hcl2
    from backend.iac.terraform_parser import normalize_provider_requirement_keys
    if len(entries)==1 and entries[0]['name'].endswith('.zip'):
        sources,_=read_project_zip(entries[0]); selected,_,_=select_project_root(sources,root,tfvars)
    else:
        if root is not None or tfvars is not None: raise ValueError('ZIP required')
        sources=dict(validate_files(entries,allow_tfvars=True)); selected='.'
    project={}
    for name,raw in sorted(sources.items()):
        if name.endswith('.tf'):
            project.setdefault(str(PurePosixPath(name).parent),[]).append(normalize_provider_requirement_keys(hcl2.loads(raw.decode('utf8'))))
    return project, selected


def integrated_comparison(hcl,plan,entries,plan_raw,schema,*,root=None,tfvars=None,session=None):
    """CLI supplies the same immutable input bytes as the snapshot loaders."""
    result=compare_snapshots(hcl,plan)
    project,selected=project_documents(entries,root,tfvars)
    doc=_read(plan_raw)
    evidence=compare_module_providers(project,doc,schema,root=selected,projected_plan_addresses=[r.id for r in plan[0]])
    projection=correlate(hcl,plan,evidence)
    result['provider_declarations']=evidence
    result['declaration_projection']=projection
    from backend.iac.hcl_data_projection import project_supplied_root_data
    data_context, derived, comparison_plan=project_supplied_root_data(project,selected,entries,plan,plan_raw,doc,evidence,tfvars=tfvars)
    if data_context is not None:
        result['supplied_hcl_data_projection']=data_context
        if derived is not None:
            # Separate conditional comparison, never replace the standalone HCL
            # diagnostic or its admission/identity. Use existing session engine.
            data_context['comparison']=compare_snapshots(derived,comparison_plan)
            if session is not None:
                data_context['direct_session']=compare_direct_sessions(derived,comparison_plan,session)
    if session is not None:
        if projection['reasons']:
            result['direct_session']={'schema':'cloudpath-direct-session-comparison-v1','status':'NOT_COMPARABLE','reason':'DECLARATION_PROJECTION_GAPS','hcl':None,'plan':None,'source_authenticity':'NOT_VERIFIED','live_observation':False,'effective_policy_equivalence':'NOT_EVALUATED'}
        else:
            result['direct_session']=compare_direct_sessions(hcl,plan,session)
    return result
