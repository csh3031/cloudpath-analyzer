"""Transient, diagnostic-only HCL/Plan/schema comparison from explicit uploads."""
import base64
import hashlib
from backend.iac.upload_snapshot import validate_files, load_snapshot, MAX_BYTES
from backend.iac.plan_adapter import _read, load_plan
from backend.iac.integrated_declaration_evidence import integrated_comparison
from backend.iac.inventory_relationship_comparison import compare_inventory_relationships
from backend.iac.inventory_session_comparison import compare_inventory_session


def compare_declaration_upload(body, current_identity):
    required = {'input_identity', 'hcl_files', 'plan_file', 'schema_file'}
    inventory_fields = {'inventory_file', 'relationship_map_file'}
    if (type(body) is not dict or not required <= set(body) <= required | {'root', 'tfvars', 'session'} | inventory_fields
            or body['input_identity'] != current_identity
            or len(inventory_fields & set(body)) == 1
            or ('session' in body and not inventory_fields <= set(body))):
        raise ValueError('Invalid request or stale context')
    entries = body['hcl_files']
    options = {k: body[k] for k in ('root', 'tfvars') if k in body}
    if any(type(v) is not str or not v or len(v) > 512 for v in options.values()):
        raise ValueError('Invalid project selection')
    is_zip = isinstance(entries, list) and len(entries) == 1 and isinstance(entries[0], dict) and isinstance(entries[0].get('name'), str) and entries[0]['name'].endswith('.zip')
    hcl_inputs = None
    if not is_zip:
        hcl_inputs = validate_files(entries, allow_tfvars=True)
        if options:
            raise ValueError('Project selection requires ZIP')
    # Bound aggregate encoded bytes before parsing; individual loaders enforce decoded limits.
    plan_entry, schema_entry = body['plan_file'], body['schema_file']
    supplied_inventory = inventory_fields <= set(body)
    all_entries = [*entries, plan_entry, schema_entry, *(body[f] for f in sorted(inventory_fields) if f in body)]
    if any(type(e) is not dict or type(e.get('content_base64')) is not str for e in all_entries):
        raise ValueError('Invalid file entry')
    if sum(len(e['content_base64']) for e in all_entries) > 4*((MAX_BYTES+2)//3):
        raise ValueError('Aggregate upload limit')
    def json_file(entry):
        [(name, raw)] = validate_files([entry], allow_plan=True)
        if not name.endswith('.json'):
            raise ValueError('JSON file required')
        return name, raw
    plan_name, plan_raw = json_file(plan_entry)
    _, schema_raw = json_file(schema_entry)
    schema = _read(schema_raw)
    plan = load_plan(plan_raw, plan_name)
    hcl = load_snapshot(entries, **options)
    result = integrated_comparison(hcl, plan, entries, plan_raw, schema, **options)
    if supplied_inventory:
        inv_entry = body['inventory_file']
        _, inventory_raw = json_file(inv_entry)
        _, mapping_raw = json_file(body['relationship_map_file'])
        # The original ZIP bytes are fingerprinted after load_snapshot has validated them.
        if is_zip:
            hcl_inputs = [(entries[0]['name'],base64.b64decode(entries[0]['content_base64'],validate=True))]
        fingerprints = {'hcl': {name: hashlib.sha256(raw).hexdigest() for name,raw in hcl_inputs},
                        'project_selection': options,
                        'plan': hashlib.sha256(plan_raw).hexdigest(),
                        'inventory': hashlib.sha256(inventory_raw).hexdigest()}
        inventory = load_snapshot([inv_entry])
        assertion = _read(mapping_raw)
        relationships = compare_inventory_relationships(hcl, plan, inventory, assertion, file_fingerprints=fingerprints)
        result['inventory_relationships'] = relationships
        if 'session' in body:
            result['inventory_session'] = compare_inventory_session(
                hcl, plan, inventory, inventory_raw, assertion['addresses'], relationships, body['session'])
    return {'schema': 'cloudpath-declaration-comparison-web-v1', 'input_identity': current_identity,
            'inventory_registration': 'NOT_PERFORMED', 'session_admission_changed': False,
            'provider_schema_sha256': hashlib.sha256(schema_raw).hexdigest(), 'comparison': result}
