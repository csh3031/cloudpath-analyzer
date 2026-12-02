import copy
from collections import Counter
import pytest
from scripts.browser_transport_gate import CHAIN, validate_transport


def sample():
    rows=[]
    for e in CHAIN:
        row={'seq':len(rows)+1,'ms':len(rows),'event':e,'path':'OTHER','checkpoint':'synthetic'}
        if e in ('browser_request','route_continue_start','route_continue_ok','server_received','server_status','browser_response'):
            row.update(path='/api/iac-services',method='POST')
        if e in ('server_status','browser_response'):
            row['status']=400
        rows.append(row)
    return {'retained_events':rows,'total_events':len(rows),'max_retained':16000,'dropped_events':0,
            'dropped_failure_events':0,'failure_events':[],'event_counts':dict(Counter(r['event'] for r in rows))}


def test_expected_rejection_without_finished_is_valid():
    assert validate_transport(sample())['requests']==1


def test_normal_response_with_finished():
    t=sample(); rows=t['retained_events']
    for r in rows:
        if 'status' in r:r['status']=200
    rows.append(dict(rows[-1],seq=len(rows)+1,ms=len(rows),event='browser_request_finished'))
    rows[-1].pop('status');t['total_events']+=1;t['event_counts']['browser_request_finished']=1
    assert validate_transport(t)['request_finished']==1


@pytest.mark.parametrize('kind', ['missing','dropped','lost_failure','failure_record','sequence','time','extra_field','event','method','counter','chain','path','status','finished'])
def test_reject_incomplete_or_inconsistent_transport(kind):
    t=copy.deepcopy(sample());r=t['retained_events']
    if kind=='missing':t=None
    elif kind=='dropped':t['dropped_events']=1
    elif kind=='lost_failure':t['dropped_failure_events']=1
    elif kind=='failure_record':t['failure_events']=[{'event':'browser_request_failed'}]
    elif kind=='sequence':r[0]['seq']=2
    elif kind=='time':r[-1]['ms']=-1
    elif kind=='extra_field':r[0]['body']='not allowed'
    elif kind=='event':r[0]['event']='unrecognized'
    elif kind=='method':r[0]['method']='PUT'
    elif kind=='counter':t['event_counts']['browser_request']=2
    elif kind=='chain':r.pop();t['total_events']-=1;del t['event_counts']['browser_response']
    elif kind=='path':r[-1]['path']='/api/context'
    elif kind=='status':r[-1]['status']=200
    elif kind=='finished':
        r.append(dict(r[-1],seq=len(r)+1,ms=len(r),event='browser_request_finished',path='/api/context'));r[-1].pop('status');t['total_events']+=1;t['event_counts']['browser_request_finished']=1
    with pytest.raises(ValueError,match='TRANSPORT_'):
        validate_transport(t)
