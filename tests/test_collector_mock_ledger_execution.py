import multiprocessing
from concurrent.futures import ThreadPoolExecutor
import pytest
from scripts import collector_mock_ledger_execution as execution
from scripts.collector_mock_ledger import transition
from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval
from scripts.collector_mock_store import StoreError


def context():
    p=dict(schema=SCHEMA, mode='MOCK_ONLY', partition='aws', account='000000000000', region='us-east-1', vpc_id='vpc-00000000', operations=['describe-vpcs'], max_attempts=1, expires_at=1100)
    return p, record_mock_approval(p,plan_digest(p),1000), {k:p[k] for k in ('mode','partition','account','region')}


def fixture(outcome='DONE', elapsed=1, cancelled=False, raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}]}'):
    return {'describe-vpcs':[dict(outcome=outcome,elapsed_ms=elapsed,cancelled=cancelled,raw=raw)]}


@pytest.fixture
def root(tmp_path):
    r=tmp_path/'ledger';r.mkdir(mode=0o700);return r


def op(root,action,now=1001):
    return transition(root,*context(),now,action)


def run(root,fixtures=None,start=1001):
    return execution.execute_mock_once(root,*context(),start,fixture() if fixtures is None else fixtures)


def test_complete(root):
    op(root,'REGISTER'); result=run(root); record=op(root,'INSPECT',1002)
    assert result['status']=='MOCK_COMPLETE' and result['attempts']==1
    assert result['ledger_state']==record['state']=='FINISHED'
    assert result['audit_sha256']==record['audit_sha256']
    assert result['actual_dispatch'] is False and result['live_admission']=='DENIED' and result['product_gate']=='OPEN'
    assert 'private_projection' not in result and 'mock_audit' not in result and 'vpc-' not in str(result)
    assert len(list(root.iterdir()))==3


@pytest.mark.parametrize('kind,expected', [('DENIED','DENIED'),('ERROR','ERROR'),('CANCELLED','CANCELLED_OR_INVALID'),('TIMEOUT','MOCK_TIMEOUT'),('EXPIRED','MOCK_EXPIRED'),('MISSING','INCOMPLETE_FIXTURE'),('PROJECTION','INVALID_RESPONSE_JSON'),('MORE','CONTINUATION_MISMATCH')])
def test_stopped_is_not_success(root,kind,expected):
    op(root,'REGISTER'); f=fixture(kind,raw=None) if kind in ('DENIED','ERROR') else fixture(cancelled=True) if kind=='CANCELLED' else fixture(elapsed=120001) if kind=='TIMEOUT' else fixture(elapsed=99000) if kind=='EXPIRED' else {} if kind=='MISSING' else fixture(raw=b'{') if kind=='PROJECTION' else fixture('MORE')
    result=run(root,f)
    assert result['status']=='MOCK_STOPPED' and result['stop']==expected
    assert result['ledger_state']=='FINISHED' and result['results']=={'describe-vpcs':'UNKNOWN'}
    assert op(root,'INSPECT',1300)['audit_sha256']==result['audit_sha256']


@pytest.mark.parametrize('state',['UNREGISTERED','CLAIMED','REVOKED','ABANDONED','FINISHED','EXPIRED'])
def test_no_work_without_fresh_claim(root,state,monkeypatch):
    if state!='UNREGISTERED':op(root,'REGISTER')
    if state=='REVOKED':op(root,'REVOKE')
    if state in ('CLAIMED','ABANDONED'):op(root,'CLAIM')
    if state=='ABANDONED':op(root,'ABANDON')
    if state=='FINISHED':run(root)
    def forbidden(*a,**k):pytest.fail('work before claim')
    monkeypatch.setattr(execution,'MockAdmission',forbidden)
    with pytest.raises(PlanError):run(root,start=1100 if state=='EXPIRED' else 1002)


@pytest.mark.parametrize('bad',[[],{'unexpected':[]},{'describe-vpcs':[{}]}, {'describe-vpcs':[dict(outcome='DONE',elapsed_ms=True,cancelled=False,raw=b'{}')]}])
def test_bad_fixture_consumes_claim(root,bad):
    op(root,'REGISTER')
    with pytest.raises(PlanError,match='MOCK_LEDGER_WORK_FAILED'):run(root,bad)
    assert op(root,'INSPECT')['state']=='ABANDONED'
    with pytest.raises(PlanError,match='LEDGER_STATE_DENIED'):run(root)


@pytest.mark.parametrize('kind',['error','interrupt','exit'])
def test_interruption_abandons(root,monkeypatch,kind):
    exc={'error':ValueError('synthetic private detail'),'interrupt':KeyboardInterrupt(),'exit':SystemExit(7)}[kind]
    op(root,'REGISTER')
    def broken(*a,**k):raise exc
    monkeypatch.setattr(execution,'MockAdmission',broken)
    with pytest.raises(PlanError if isinstance(exc,Exception) else type(exc)) as caught:run(root)
    assert 'private detail' not in str(caught.value) and op(root,'INSPECT')['state']=='ABANDONED'


@pytest.mark.parametrize('after_write',[False,True])
def test_failed_finish_never_retries(root,monkeypatch,after_write):
    op(root,'REGISTER'); calls=[]
    def broken(*a,**k):
        action=a[-1];calls.append(action)
        if action=='FINISH':
            if after_write:transition(*a,**k)
            raise StoreError('synthetic commit fault')
        return transition(*a,**k)
    monkeypatch.setattr(execution,'transition',broken)
    with pytest.raises(PlanError,match='MOCK_LEDGER_TERMINAL_UNCERTAIN'):run(root)
    assert calls==['CLAIM','FINISH']
    assert op(root,'INSPECT',1002)['state']==('FINISHED' if after_write else 'CLAIMED')
    with pytest.raises(PlanError,match='LEDGER_STATE_DENIED'):run(root,start=1002)


def test_failed_abandon_never_retries(root,monkeypatch):
    op(root,'REGISTER')
    def broken(*a,**k):
        if a[-1]=='ABANDON':raise StoreError('synthetic fault')
        return transition(*a,**k)
    monkeypatch.setattr(execution,'transition',broken)
    with pytest.raises(PlanError,match='MOCK_LEDGER_TERMINAL_UNCERTAIN'):run(root,[])
    assert op(root,'INSPECT')['state']=='CLAIMED'


def test_corrupt_audit_abandons(root,monkeypatch):
    op(root,'REGISTER')
    class Bad:
        def __init__(self,*a):pass
        def run(self,*a):return {'mock_audit':{'actual_dispatch':True}}
    monkeypatch.setattr(execution,'MockAdmission',Bad)
    with pytest.raises(PlanError,match='MOCK_LEDGER_WORK_FAILED'):run(root)
    assert op(root,'INSPECT')['state']=='ABANDONED'


def test_thread_race(root):
    op(root,'REGISTER')
    def f(_):
        try:return run(root)['status']
        except PlanError as e:return str(e)
    with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(f,range(8)))
    assert results.count('MOCK_COMPLETE')==1 and len(results)==8
    assert all(x in ('MOCK_COMPLETE','LEDGER_STATE_DENIED','LEDGER_CLOCK_REVERSED') for x in results)


def worker(root,q):
    try:q.put(run(root)['status'])
    except PlanError as e:q.put(str(e))


def test_process_race(root):
    op(root,'REGISTER'); c=multiprocessing.get_context('spawn');q=c.Queue();ps=[c.Process(target=worker,args=(root,q)) for _ in range(4)]
    try:
        for p in ps:p.start()
        for p in ps:p.join(8);assert p.exitcode==0
        results=[q.get(timeout=3) for _ in ps]
        assert results.count('MOCK_COMPLETE')==1 and all(x in ('MOCK_COMPLETE','LEDGER_STATE_DENIED','LEDGER_CLOCK_REVERSED') for x in results)
        assert op(root,'INSPECT',1002)['state']=='FINISHED'
    finally:
        for p in ps:
            if p.is_alive():p.terminate();p.join()
        q.close();q.join_thread()
