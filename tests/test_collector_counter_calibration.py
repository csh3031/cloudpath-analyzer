import copy
import pytest
from scripts import collector_counter_calibration as p
from scripts import collector_namespace_probe as net


def states():
    parent = {'net':'net:[1]', 'user':'user:[1]'}
    before = {'net':'net:[2]', 'user':'user:[2]', 'ppid':10, 'uids':(1000,)*4,
              'interfaces':{'lo':(0,)*16}}
    after = copy.deepcopy(before)
    a = [0]*16; a[1]=1; a[9]=1
    after['interfaces']['lo'] = tuple(a)
    return parent,before,after


def test_valid_delta():
    parent,before,after = states()
    assert p._delta(parent,before,after,10,1000) == {'isolated_loopback_only':True,'before_rx_packets':0,'before_tx_packets':0,'after_rx_packets':1,'after_tx_packets':1}


@pytest.mark.parametrize('case',['same_net','same_user','wrong_uid','wrong_ppid','extra_interface','before_nonzero','after_net_change','after_user_change','after_extra_interface','after_wrong_uid','after_wrong_ppid','zero_rx','zero_tx'])
def test_rejected_delta(case):
    parent,before,after = states()
    if case=='same_net': before['net']=parent['net']
    if case=='same_user': before['user']=parent['user']
    if case=='wrong_uid': before['uids']=(1001,)*4
    if case=='wrong_ppid': before['ppid']=11
    if case=='extra_interface': before['interfaces']['eth0']=(0,)*16
    if case=='before_nonzero': before['interfaces']['lo']=(1,)*16
    if case=='after_net_change': after['net']='net:[3]'
    if case=='after_user_change': after['user']='user:[3]'
    if case=='after_extra_interface': after['interfaces']['eth0']=(0,)*16
    if case=='after_wrong_uid': after['uids']=(1001,)*4
    if case=='after_wrong_ppid': after['ppid']=11
    if case=='zero_rx': after['interfaces']['lo']=(0,)*9+(1,)+(0,)*6
    if case=='zero_tx': after['interfaces']['lo']=(0,1)+(0,)*14
    with pytest.raises(net.Violation): p._delta(parent,before,after,10,1000)


def test_root_guard(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:0)
    r=p.run_probe()
    assert r['status']=='NOT_VERIFIED' and r['actual_aws'] is False and r['collector_traffic'] is False


def test_tool_missing(monkeypatch,tmp_path):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p,'IP',tmp_path/'missing')
    assert p.run_probe()['reason']=='LOCAL_TOOL_UNAVAILABLE'


@pytest.mark.parametrize('message,expected',[(b'G net:[1] user:[1]\n',True),(b'G net:[2] user:[1]\n',False),(b'G net:[1] user:[2]\n',False),(b'G',False),(b'G net:[1] user:[1]\nextra',False)])
def test_gate_matches(message,expected):
    assert p._gate_matches(message,'net:[2]','user:[2]') is expected
