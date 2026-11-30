"""Offline correlation of planned IAM declarations with submitted IAM registration.

Explicit mappings are assertions, never discovered identities. No raw ARN or
policy content in output; no automatic registration or permission evaluation.
"""
import hashlib
from backend.aws.iam_inventory import register_iam_inventory, _load, _canonical, _fields, _require
from backend.iac.resource_address import resource_kind
from backend.iac.iam_projection import FIELDS

KINDS = {'aws_iam_role': 'ROLE', 'aws_iam_user': 'USER', 'aws_iam_group': 'GROUP',
         'aws_iam_policy': 'MANAGED'}
ATTACH = {f'aws_iam_{k}_policy_attachment': (k, f'aws_iam_{k}') for k in ('role','user','group')}
SOURCES = ('TERRAFORM_HCL', 'TERRAFORM_PLAN_JSON')
MAX_ROWS = 300


def declaration_identity(projection):
    return 'sha256-iac-iam-declarations-v1:' + hashlib.sha256(_canonical(projection).encode()).hexdigest()


def correlate_iam_declarations(projection, base_raw, mapping_raw):
    """Compare typed declaration candidates to BASE_ONLY registered records.

    Missing or conflicting evidence remains unknown, even for a complete
    inventory assertion. No trust, group, workload, inline or policy verdict.
    """
    _require(isinstance(projection, dict) and projection.get('schema') == 'cloudpath-iac-iam-declarations-v1'
             and projection.get('source') in SOURCES and projection.get('layer') == 'PLANNED'
             and projection.get('authorization_status') == 'NOT_EVALUATED', 'Invalid declaration projection')
    rows = projection.get('resources')
    _require(isinstance(rows, list) and len(rows) <= MAX_ROWS, 'Invalid declaration rows')
    index = {}
    for row in rows:
        _require(isinstance(row, dict), 'Invalid declaration row')
        a = row.get('address')
        _require(isinstance(a, str) and len(a) <= 1000 and resource_kind(a) in FIELDS
                 and row.get('kind') == resource_kind(a) and a not in index, 'Invalid declaration address')
        index[a] = row
    identity = declaration_identity(projection)
    model = register_iam_inventory(base_raw)
    mapping = _load(mapping_raw)
    _fields(mapping, ('schema', 'declaration_identity', 'base_identity', 'bindings'))
    _require(mapping['schema'] == 'cloudpath-iac-iam-correlation-map-v1'
             and mapping['declaration_identity'] == identity
             and mapping['base_identity'] == model['base_identity'], 'Correlation evidence identity mismatch')
    bindings = mapping['bindings']
    _require(isinstance(bindings, list) and len(bindings) <= MAX_ROWS, 'Invalid bindings')
    records = {x['record']['arn']: x['record']['kind'] for x in model['effective']['identities']}
    records.update({x['record']['ref']: x['record']['kind'] for x in model['effective']['policies']})
    mapped, refs = {}, set()
    for binding in bindings:
        _fields(binding, ('address', 'registered_ref'))
        a, ref = binding['address'], binding['registered_ref']
        _require(isinstance(a,str) and a in index and isinstance(ref,str) and len(ref)<=900
                 and a not in mapped and ref not in refs and index[a]['kind'] in KINDS
                 and records.get(ref) == KINDS[index[a]['kind']], 'Invalid or ambiguous explicit binding')
        mapped[a] = ref
        refs.add(ref)
    attachments = {(r['record']['identity_arn'], r['record']['kind'], r['record']['policy_ref'])
                   for r in model['effective']['attachments']}
    plan = projection['source'] == 'TERRAFORM_PLAN_JSON'

    def target(row, field, kind):
        states = row.get('field_status', {})
        expected = ('PLANNED_VALUE', 'UNKNOWN_AFTER_APPLY') if plan else ('HCL_PRESENT_UNVERIFIED',)
        if not isinstance(states,dict) or states.get(field) not in expected:
            return None
        links = row.get('plan_relationship_detail' if plan else 'relationship_candidates', [])
        if not isinstance(links,list) or len(links)>MAX_ROWS:
            return None
        matches = [r for r in links if isinstance(r,dict) and r.get('field') == field]
        if len(matches)!=1:
            return None
        link=matches[0]
        if plan:
            if (link.get('evidence') != 'PLAN_CONFIGURATION_DEPENDENCY_CANDIDATE'
                or link.get('multiple_instances') is not False
                or link.get('unsupported_reference_present') is not False
                or link.get('authorization_status') != 'NOT_EVALUATED'
                or link.get('value_status') != states[field]):
                return None
            targets=link.get('candidate_targets')
        else:
            if link.get('evidence') != 'HCL_DECLARATION_CANDIDATE':
                return None
            targets=[link.get('target')]
        if not isinstance(targets,list) or len(targets)!=1 or not isinstance(targets[0],str):
            return None
        a=targets[0]
        return a if a in index and index[a]['kind']==kind else None

    result=[]
    for a,row in sorted(index.items()):
        kind=row['kind']
        if kind in ATTACH:
            field, principal_kind=ATTACH[kind]
            principal=target(row,field,principal_kind)
            policy=target(row,'policy_arn','aws_iam_policy')
            attachment_kind='IDENTITY_POLICY'
        elif kind in ('aws_iam_role','aws_iam_user'):
            # Only emit a boundary row when declared; absence is not a finding.
            if isinstance(row.get('field_status'),dict) and row['field_status'].get('permissions_boundary') == 'NOT_PROVIDED':
                continue
            principal=a
            policy=target(row,'permissions_boundary','aws_iam_policy')
            attachment_kind='PERMISSIONS_BOUNDARY'
        else:
            continue
        status='UNRESOLVED_DECLARATION_CANDIDATE'
        if principal is not None and policy is not None:
            status='EXPLICIT_BINDING_REQUIRED'
            if principal in mapped and policy in mapped:
                status=('SUBMITTED_ATTACHMENT_MATCH_CANDIDATE' if
                        (mapped[principal],attachment_kind,mapped[policy]) in attachments
                        else 'NO_MATCH_IN_SUBMITTED_ATTACHMENTS')
        result.append({'address':a,'principal_address':principal,'policy_address':policy,
                       'attachment_kind':attachment_kind,'status':status})
    return {'schema':'cloudpath-iac-iam-correlation-v1','source':projection['source'],
            'declaration_identity':identity,'base_identity':model['base_identity'],
            'base_layer':model['base_layer'],'binding_basis':'EXPLICIT_USER_ASSERTION',
            'inventory_registration_status':model['registration_status'],
            'inventory_issue_count':len(model['issues']), 'rows':result,
            'complete':False,'authorization_status':'NOT_EVALUATED',
            'runtime_identity_status':'UNKNOWN','live_observation':False}
