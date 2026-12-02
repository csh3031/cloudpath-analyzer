import json
import multiprocessing
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from scripts.collector_mock_ledger import transition
from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval
from scripts.collector_mock_admission import MockAdmission
from scripts.collector_mock_store import StoreError


def context():
    p=dict(schema=SCHEMA,mode='MOCK_ONLY',partition='aws',account='000000000000',region='us-east-1',vpc_id='vpc-00000000',operations=['describe-vpcs'],max_attempts=1,expires_at=1100)
    r=record_mock_approval(p,plan_digest(p),1000)
    i={k:p[k] for k in ('mode','partition','account','region')}
    return p,r,i


@pytest.fixture
def root(tmp_path):
    p=tmp_path/'ledger';p.mkdir(mode=0o700);return p


def op(root, action, now=1001, ctx=None, **kw):
    return transition(root,*(context() if ctx is None else ctx),now,action,**kw)


def good_audit():
    return MockAdmission(*context(),1001).run({'describe-vpcs':[dict(outcome='DONE',elapsed_ms=1,cancelled=False,raw=b'{"Vpcs":[{"VpcId":"vpc-00000000"}]}')]})['mock_audit']


def claim_worker(root, queue):
    try:queue.put(op(root,'CLAIM')['state'])
    except PlanError as exc:queue.put(str(exc))


def test_lifecycle(root):
    assert op(root,'INSPECT')['state']=='UNREGISTERED'
    assert op(root,'REGISTER')['state']=='READY'
    assert op(root,'CLAIM')['state']=='CLAIMED'
    r=op(root,'FINISH',1002,audit=good_audit());assert r['state']=='FINISHED' and len(r['audit_sha256'])==64
    assert r['actual_dispatch'] is False and r['live_admission']=='DENIED' and r['product_gate']=='OPEN'
    assert op(root,'INSPECT',1002)==r
    assert all(p.stat().st_mode & 0o777==0o600 for p in root.iterdir())


@pytest.mark.parametrize('state,actions', [('UNREGISTERED',['CLAIM','REVOKE','ABANDON']),('READY',['REGISTER','ABANDON']),('CLAIMED',['REGISTER','CLAIM','REVOKE']),('REVOKED',['REGISTER','CLAIM','REVOKE','ABANDON']),('ABANDONED',['REGISTER','CLAIM','REVOKE','ABANDON']),('FINISHED',['REGISTER','CLAIM','REVOKE','ABANDON'])])
def test_invalid_transitions(root,state,actions):
    if state!='UNREGISTERED':op(root,'REGISTER')
    if state=='REVOKED':op(root,'REVOKE')
    elif state in ('CLAIMED','ABANDONED','FINISHED'):
        op(root,'CLAIM')
        if state=='ABANDONED':op(root,'ABANDON')
        if state=='FINISHED':op(root,'FINISH',1002,audit=good_audit())
    for a in actions:
        with pytest.raises(PlanError,match='LEDGER_STATE_DENIED'):op(root,a,1003)
    assert op(root,'INSPECT',1003)['state']==state


def test_expired(root):
    op(root,'REGISTER');assert op(root,'INSPECT',1100)['effective_state']=='EXPIRED'
    with pytest.raises(PlanError,match='APPROVAL_EXPIRED'):op(root,'CLAIM',1100)


def test_late_registration(root):
    with pytest.raises(PlanError):op(root,'REGISTER',1100)
    assert not list(root.iterdir())


@pytest.mark.parametrize('clock',[True,-1,999,1000.0])
def test_invalid_clock(root,clock):
    with pytest.raises(PlanError):op(root,'REGISTER',clock)


def test_clock_reverse(root):
    op(root,'REGISTER',1002)
    with pytest.raises(PlanError,match='LEDGER_CLOCK_REVERSED'):op(root,'CLAIM',1001)


def test_concurrent_threads(root):
    op(root,'REGISTER')
    def run():
        try:return op(root,'CLAIM')['state']
        except PlanError as e:return str(e)
    with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(lambda _:run(),range(8)))
    assert results.count('CLAIMED')==1 and results.count('LEDGER_STATE_DENIED')==7


def test_concurrent_processes_and_restart(root):
    op(root,'REGISTER');ctx=multiprocessing.get_context('spawn');q=ctx.Queue();ps=[ctx.Process(target=claim_worker,args=(root,q)) for _ in range(4)]
    try:
        for p in ps:p.start()
        for p in ps:p.join(8);assert p.exitcode==0
        results=[q.get(timeout=3) for _ in ps]
        assert results.count('CLAIMED')==1 and results.count('LEDGER_STATE_DENIED')==3
        assert op(root,'INSPECT')['state']=='CLAIMED'
        assert op(root,'ABANDON')['state']=='ABANDONED'
        with pytest.raises(PlanError):op(root,'CLAIM')
    finally:
        for p in ps:
            if p.is_alive():p.terminate();p.join()
        q.close();q.join_thread()


@pytest.mark.parametrize('mutation',['empty','badjson','wrong_chain','wrong_state','bool_seq','bad_mode','gap','symlink','hardlink','fifo','oversize'])
def test_corrupt_records_fail_closed(root,mutation):
    op(root,'REGISTER');op(root,'CLAIM');a,b=sorted(root.iterdir())
    if mutation=='empty':b.write_bytes(b'')
    elif mutation=='badjson':b.write_bytes(b'{')
    elif mutation=='bad_mode':b.chmod(0o644)
    elif mutation=='gap':a.unlink()
    elif mutation=='symlink':b.unlink();b.symlink_to(a)
    elif mutation=='hardlink':os.link(b,root/'extra')
    elif mutation=='fifo':b.unlink();os.mkfifo(b,0o600)
    elif mutation=='oversize':b.write_bytes(b' '*4097)
    else:
        obj=json.loads(b.read_bytes());k,v={'wrong_chain':('previous','0'*64),'wrong_state':('state','READY'),'bool_seq':('seq',True)}[mutation];obj[k]=v;b.write_bytes(json.dumps(obj,sort_keys=True,separators=(',',':')).encode())
    with pytest.raises((PlanError,StoreError)):op(root,'INSPECT')
    with pytest.raises((PlanError,StoreError)):op(root,'CLAIM')


@pytest.mark.parametrize('kind',['bad_audit','early_finish','unexpected_audit','invalid_action','invalid_identity','invalid_receipt'])
def test_denials(root,kind):
    op(root,'REGISTER');op(root,'CLAIM')
    with pytest.raises(PlanError):
        if kind=='bad_audit':op(root,'FINISH',1002,audit={'actual_dispatch':True})
        elif kind=='early_finish':op(root,'FINISH',1001,audit=good_audit())
        elif kind=='unexpected_audit':op(root,'INSPECT',audit={})
        elif kind=='invalid_action':op(root,'LIVE')
        else:
            p,r,i=context();(i if kind=='invalid_identity' else r)['mode']='LIVE';op(root,'INSPECT',ctx=(p,r,i))
    assert op(root,'INSPECT')['state']=='CLAIMED'


def test_private_root(root):
    root.chmod(0o755)
    with pytest.raises(StoreError):op(root,'REGISTER')


def test_persisted_record_contains_no_identity(root):
    op(root,'REGISTER');raw=next(root.iterdir()).read_bytes()
    for text in (b'000000000000',b'vpc-',b'us-east-1',b'describe-vpcs'):assert text not in raw


def test_different_receipt_key(root):
    p,r,i=context();op(root,'REGISTER');op(root,'CLAIM');r=record_mock_approval(p,plan_digest(p),1001)
    assert op(root,'REGISTER',1002,ctx=(p,r,i))['state']=='READY'


def crash_worker(root):
    op(root,'CLAIM')
    os._exit(17)


def test_abrupt_process_exit(root):
    op(root,'REGISTER')
    p=multiprocessing.get_context('spawn').Process(target=crash_worker,args=(root,))
    p.start();p.join(8)
    if p.is_alive():
        p.terminate();p.join();pytest.fail('child timeout')
    assert p.exitcode==17
    assert op(root,'INSPECT')['state']=='CLAIMED'
    with pytest.raises(PlanError,match='LEDGER_STATE_DENIED'):op(root,'CLAIM')
    assert op(root,'ABANDON')['state']=='ABANDONED'


def test_partial_write_is_not_retried(root,monkeypatch):
    op(root,'REGISTER')
    write=os.write
    with monkeypatch.context() as m:
        # Fail after a single byte, before the claim can be acknowledged.
        def broken(fd,data):
            if not getattr(broken,'started',False):
                broken.started=True;return write(fd,data[:1])
            raise OSError('synthetic failure')
        m.setattr(os,'write',broken)
        with pytest.raises(StoreError,match='LEDGER_IO_FAILED'):op(root,'CLAIM')
    with pytest.raises(PlanError,match='LEDGER_RECORD_INVALID'):op(root,'CLAIM')
    assert len(list(root.iterdir()))==2
