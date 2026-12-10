"""Phase 8 browser timing evidence binds the fixed inputs and raw rendering samples."""

from copy import deepcopy
from pathlib import Path

import pytest

from scripts.phase8_browser_render import MEASURE, METRICS, SCHEMA, inputs, validate_report
from scripts.phase8_local_performance import summarize

SAMPLE = Path('samples/terraform/session_demo.tf').read_bytes()


@pytest.fixture(scope='module')
def measured():
    cases = []
    for profile, _ in inputs(SAMPLE):
        values = [dict(run=idx, navigation_to_render_ms=20+idx, render_ms=9,
                       navigation_to_frame_ms=50+idx, render_to_frame_ms=30,
                       subnet_regions=profile['subnet_count']) for idx in range(6)]
        cases.append(dict(**profile, first=values[0], samples=values[1:],
                          timing={name:summarize([item[name] for item in values[1:]]) for name in METRICS}))
    return dict(schema=SCHEMA, scope='LINUX_DEVELOPMENT', headless=True, outcome='MEASURED',
                target='NOT_APPROVED', measure=MEASURE, viewport=dict(width=1500,height=1100), cases=cases)


def test_accepts_raw_evidence_for_all_fixed_profiles(measured):
    assert validate_report(measured,SAMPLE,'LINUX_DEVELOPMENT') == measured
    assert [case['subnet_count'] for case in measured['cases']] == [2,68,287]


@pytest.mark.parametrize('change,message', [
    ('scope','범위'), ('input','지문'), ('regions','서브넷'), ('order','순서'),
    ('nonfinite','유효하지'), ('aggregation','집계'), ('sequence','반복'),
])
def test_rejects_inconsistent_render_evidence(measured, change, message):
    modified=deepcopy(measured)
    row=modified['cases'][0]
    if change=='scope':
        modified['scope']='WINDOWS_NATIVE'
    elif change=='input':
        row['input_identity']='old'
    elif change=='regions':
        row['samples'][0]['subnet_regions']=1
    elif change=='order':
        row['first']['navigation_to_frame_ms']=1
    elif change=='nonfinite':
        row['first']['render_ms']=float('nan')
    elif change=='aggregation':
        row['timing']['render_ms']['p95_ms']=0
    else:
        row['samples'][1]['run']=4
    with pytest.raises(ValueError,match=message):
        validate_report(modified,SAMPLE,'LINUX_DEVELOPMENT')
