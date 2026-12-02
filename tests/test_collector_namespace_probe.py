import copy
import os
import subprocess
import sys

import pytest

from scripts import collector_namespace_probe as p


HEADER = 'Inter-| Receive | Transmit\n face | bytes packets | bytes packets\n'
ZEROS = ' '.join(['0'] * 16)


def state(net='net:[1]', user='user:[2]', interfaces=None):
    return {'net': net, 'user': user, 'ppid': 17, 'uids': (1000,) * 4,
            'interfaces': {'lo': (0,) * 16} if interfaces is None else interfaces}


def test_parse_counters():
    result = p._interfaces(HEADER + 'lo: ' + ZEROS + '\neth0: ' + ' '.join(['1'] * 16))
    assert result == {'lo': (0,) * 16, 'eth0': (1,) * 16}


@pytest.mark.parametrize('text', ['', HEADER, HEADER+'lo: 0', HEADER+'lo: '+ZEROS+'\nlo: '+ZEROS,
    HEADER+'lo: -1 '+ ' '.join(['0']*15), HEADER+'lo: x '+ ' '.join(['0']*15),
    HEADER+'lo '+ZEROS, 'bad\nface\nlo: '+ZEROS])
def test_malformed_counters(text):
    with pytest.raises(p.Unavailable):
        p._interfaces(text)


def test_control():
    s = state()
    assert p._compare(s, s, s, False, 17, 1000)['namespace_separate'] is False


def test_isolated():
    parent, child = state(), state('net:[3]', 'user:[4]')
    out = p._compare(parent, child, child, True, 17, 1000)
    assert out == dict(namespace_separate=True, same_host_uid=True, observations=2,
                       only_loopback=True, zero_interface_counters=True, rx_packets_before=0,
                       tx_packets_before=0, rx_packets_after=0, tx_packets_after=0)


@pytest.mark.parametrize('case', ['same_net','same_user','different_uid','different_parent','extra_interface',
                                  'no_interface','nonzero_counter','changed_net','changed_user','control_separate'])
def test_observed_violation(case):
    parent, before = state(), state('net:[3]', 'user:[4]')
    after = copy.deepcopy(before)
    if case == 'same_net': before['net'] = parent['net']
    if case == 'same_user': before['user'] = parent['user']
    if case == 'different_uid': after['uids'] = (1001,)*4
    if case == 'different_parent': after['ppid'] = 18
    if case == 'extra_interface': after['interfaces']['eth0'] = (0,)*16
    if case == 'no_interface': after['interfaces'] = {}
    if case == 'nonzero_counter': after['interfaces']['lo'] = (1,)+(0,)*15
    if case == 'changed_net': after['net'] = 'net:[5]'
    if case == 'changed_user': after['user'] = 'user:[6]'
    with pytest.raises(p.Violation):
        p._compare(parent, before, after, case != 'control_separate', 17, 1000)


def test_missing_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(p, 'UNSHARE', tmp_path/'missing')
    report = p.run_probe()
    assert report['status'] == 'NOT_VERIFIED'
    assert report['reason'] in ('UNSHARE_UNAVAILABLE', 'NONROOT_LINUX_REQUIRED')
    assert report['isolated'] is None and report['actual_aws'] is False


def test_root_guard(monkeypatch):
    monkeypatch.setattr(p.os, 'geteuid', lambda: 0)
    r = p.run_probe()
    assert r['status']=='NOT_VERIFIED' and r['reason']=='NONROOT_LINUX_REQUIRED'


def test_no_automatic_fallback(monkeypatch):
    if not sys.platform.startswith('linux'):
        return
    monkeypatch.setattr(p.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(p, '_snapshot', lambda _: state())
    monkeypatch.setattr(p, '_digest', lambda _: '0'*64)
    monkeypatch.setattr(p, 'UNSHARE', p.WORKER)
    seen = []
    def run(parent, isolated):
        seen.append(isolated)
        if isolated: raise p.Unavailable('CHILD_EARLY_EXIT')
        return {'observations': 2}
    monkeypatch.setattr(p, '_run_one', run)
    r = p.run_probe()
    assert seen == [False, True] and r['status'] == 'NOT_VERIFIED' and r['isolated'] is None


def test_worker_rejects_missing_control():
    child = subprocess.run([sys.executable, '-I', '-S', '-B', str(p.WORKER)],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert child.returncode == 2 and child.stdout == child.stderr == b''



def test_observation_violation_is_not_pass(monkeypatch):
    if not sys.platform.startswith('linux'):
        return
    monkeypatch.setattr(p.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(p, '_snapshot', lambda _: state())
    monkeypatch.setattr(p, '_digest', lambda _: '0'*64)
    monkeypatch.setattr(p, 'UNSHARE', p.WORKER)
    def run(parent, isolated):
        if isolated: raise p.Violation('UNEXPECTED_INTERFACE')
        return {'observations': 2}
    monkeypatch.setattr(p, '_run_one', run)
    r = p.run_probe()
    assert r['status'] == 'FAIL' and r['reason'] == 'UNEXPECTED_INTERFACE'
    assert r['release_approval'] == 'PENDING' and r['file_isolation'] == 'NOT_VERIFIED'
