"""In-memory synthetic artifacts only. No filesystem, AWS, or snapshot import.
Private inventory and its hashes are never included in the shareable mock audit.
A digest checks bytes, not provenance, consent, or real security measurements.
"""
import hashlib
import json
from scripts.collector_plan import validate_plan
from scripts.collector_mock_pipeline import simulate_projected


def _encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def _bundle(name, doc, *, visibility):
    data = _encode(doc)
    manifest = _encode({'schema': 'cloudpath-collector-mock-manifest-v1',
                        'mode': 'MOCK_ONLY', 'visibility': visibility,
                        'actual_dispatch': False, 'security_measurements': 'NOT_PERFORMED',
                        'files': {name: {'bytes': len(data),
                                         'sha256': hashlib.sha256(data).hexdigest()}}})
    return {name: data, 'manifest.json': manifest}


def build_mock_bundles(plan, receipt, identity, start, fixtures):
    """Produce two independent byte mappings from the bounded synthetic pipeline.

    Nothing is written to disk. No caller-supplied arbitrary projection/audit is
    accepted. A completed fixture is not observed inventory, and the artifact
    deliberately does not have the legacy snapshot format or import contract.
    """
    p = validate_plan(plan)
    result = simulate_projected(p, receipt, identity, start, fixtures)
    audit = result['mock_audit']
    complete = all(x == 'MOCK_COMPLETE' for x in audit['results'].values()) and audit['stop'] is None
    status = 'MOCK_PLAN_COMPLETE' if complete else 'MOCK_PLAN_INCOMPLETE'
    common = {'mode': 'MOCK_ONLY', 'status': status, 'actual_dispatch': False,
              'security_measurements': 'NOT_PERFORMED', 'observed_inventory': False}
    private = {**common, 'schema': 'cloudpath-collector-mock-private-v1',
               'visibility': 'PRIVATE', 'region': p['region'], 'vpc_id': p['vpc_id'],
               'operations': audit['results'], 'projection': result['private_projection'],
               'import_supported': False}
    shared = {**common, 'schema': 'cloudpath-collector-mock-audit-v1',
              'visibility': 'SHAREABLE_SYNTHETIC_ONLY', 'audit': audit}
    return {'private': _bundle('mock-private.json', private, visibility='PRIVATE'),
            'audit': _bundle('mock-audit.json', shared, visibility='SHAREABLE_SYNTHETIC_ONLY')}
