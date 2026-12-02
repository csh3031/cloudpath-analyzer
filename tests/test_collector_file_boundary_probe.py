import pytest
from scripts import collector_file_boundary_probe as p


def test_expected_pair():
    assert p.validate_pair(dict(p.CONTROL),dict(p.RESTRICTED))


@pytest.mark.parametrize('name',p.CHECKS)
def test_control_is_required(name):
    control=dict(p.CONTROL);control[name]='DENIED'
    assert not p.validate_pair(control,p.RESTRICTED)


@pytest.mark.parametrize('name',p.CHECKS)
def test_restricted_mismatch(name):
    result=dict(p.RESTRICTED);result[name]='ERROR'
    assert not p.validate_pair(p.CONTROL,result)


def test_missing_and_extra_fields():
    assert not p.validate_pair({},p.RESTRICTED)
    assert not p.validate_pair(p.CONTROL,dict(p.RESTRICTED,extra='OK'))


def test_unavailable(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:0)
    assert p.run_probe()['status']=='NOT_VERIFIED'


def test_positive_control_failure(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p,'_one',lambda restricted: (p.CONTROL,None,False))
    assert p.run_probe()['status']=='FAIL'


def test_restriction_unavailable(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p,'_one',lambda restricted: (None,None,False) if restricted else (p.CONTROL,None,True))
    assert p.run_probe()['status']=='NOT_VERIFIED'


def test_write_effect_required(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p,'_one',lambda restricted: (p.RESTRICTED,3,False) if restricted else (p.CONTROL,None,True))
    assert p.run_probe()['status']=='FAIL'


def test_complete_synthetic_pair(monkeypatch):
    monkeypatch.setattr(p.os,'geteuid',lambda:1000)
    monkeypatch.setattr(p,'_one',lambda restricted: (p.RESTRICTED,3,True) if restricted else (p.CONTROL,None,True))
    report=p.run_probe()
    assert report['status']=='FILE_BOUNDARY_PROBE_PASS'
    assert report['actual_aws'] is False and report['release_approval']=='PENDING'
