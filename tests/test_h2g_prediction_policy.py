import copy
import pytest
from backend.iac.prediction_policy import evaluate_policy
from test_h2g_prediction_domain import loaded, req


def sg(cidr='10.0.1.0/28',protocol='TCP',ports=None):
    return dict(cidr=cidr,protocol=protocol,ports=[443,443] if ports is None and protocol!='ALL' else ports)


def acl(number,action,cidr='10.0.1.0/28',**kw):
    return sg(cidr,**kw)|dict(number=number,action=action)


def route(cidr='10.0.1.0/28',state='ACTIVE'):
    return dict(cidr=cidr,state=state)


def policy(**changes):
    return dict(domain=req(),protocol='TCP',port=443,sg=dict(complete_assertion=True,rules=[sg()]),nacl=dict(complete_assertion=True,rules=[acl(100,'ALLOW')]),route=dict(complete_assertion=True,rules=[route()]))|changes


def layer(rules,complete=True):return dict(complete_assertion=complete,rules=rules)


def test_correlated_counts():
    p=policy(sg=layer([sg('10.0.1.4/30'),sg('10.0.1.4/31')]),nacl=layer([acl(200,'ALLOW'),acl(100,'DENY','10.0.1.4/31')]),route=layer([route(),route('10.0.1.4/30','BLACKHOLE')]))
    x=loaded(); before=copy.deepcopy((x,p));a=evaluate_policy(x,p)
    assert a['policy_layers']['sg']['conditional_counts']=={'ALLOW':4,'DENY':7}
    assert a['policy_layers']['nacl']['conditional_counts']=={'ALLOW':9,'DENY':2}
    assert a['policy_layers']['route']['conditional_counts']=={'ACTIVE':7,'BLACKHOLE':4}
    assert a['joint_counts']==[{'sg':'ALLOW','nacl':'ALLOW','route':'BLACKHOLE','candidate_count':2},{'sg':'ALLOW','nacl':'DENY','route':'BLACKHOLE','candidate_count':2},{'sg':'DENY','nacl':'ALLOW','route':'ACTIVE','candidate_count':7}]
    assert (x,p)==before and a['connectivity_status']=='NOT_EVALUATED' and a['return_session_status']=='NOT_EVALUATED' and a['feasible_predicate']=='UNKNOWN'

@pytest.mark.parametrize('k',['sg','nacl','route'])
def test_incomplete(k):
    a=evaluate_policy(loaded(),policy(**{k:layer([],False)}))
    assert a['policy_layers'][k]['conditional_counts']=={'UNKNOWN':11}

@pytest.mark.parametrize('rules,wanted',[([],{'NO_ROUTE':11}),([route(),route()],{'UNKNOWN':11}),([route('0.0.0.0/0'),route('10.0.1.0/28','UNKNOWN')],{'UNKNOWN':11}),([route('0.0.0.0/0','BLACKHOLE'),route('10.0.1.4/30')],{'ACTIVE':4,'BLACKHOLE':7})])
def test_route(rules,wanted):
    assert evaluate_policy(loaded(),policy(route=layer(rules)))['policy_layers']['route']['conditional_counts']==wanted

@pytest.mark.parametrize('rule,wanted',[(sg(protocol='UDP'),{'DENY':11}),(sg(ports=[1,442]),{'DENY':11}),(sg(ports=[443,65535]),{'ALLOW':11}),(sg(protocol='ALL'),{'ALLOW':11})])
def test_sg_ports(rule,wanted):
    assert evaluate_policy(loaded(),policy(sg=layer([rule])))['policy_layers']['sg']['conditional_counts']==wanted

@pytest.mark.parametrize('rules,wanted',[([],{'DENY':11}),([acl(100,'DENY'),acl(1,'ALLOW')],{'ALLOW':11}),([acl(1,'DENY',protocol='UDP'),acl(10,'ALLOW')],{'ALLOW':11}),([acl(1,'ALLOW','10.0.1.4/30')],{'ALLOW':4,'DENY':7})])
def test_nacl_order(rules,wanted):
    assert evaluate_policy(loaded(),policy(nacl=layer(rules)))['policy_layers']['nacl']['conditional_counts']==wanted

@pytest.mark.parametrize('changes',[{'port':True},{'port':65536},{'protocol':'ICMP'},{'sg':layer([sg('10.0.1.1/28')])},{'sg':layer([sg(ports=[444,443])])},{'sg':layer([sg(protocol='ALL',ports=[1,2])])},{'nacl':layer([acl(1,'DENY'),acl(1,'ALLOW')])},{'nacl':layer([acl(32767,'ALLOW')])},{'route':layer([route(state='FORWARD')])},{'route':layer([route()]*257)},{'sg':layer([],1)}])
def test_reject_invalid(changes):
    with pytest.raises(ValueError):evaluate_policy(loaded(),policy(**changes))

@pytest.mark.parametrize('domain',[req(standard_aws_reservations=False),req(excluded_ipv4=[f'10.0.1.{n}' for n in range(4,15)])])
def test_empty_or_unknown(domain):
    a=evaluate_policy(loaded(),policy(domain=domain));assert a['joint_counts']==[] and all(v['conditional_status']=='UNKNOWN' for v in a['policy_layers'].values())


def test_large_and_exclusions():
    a=evaluate_policy(loaded('10.0.0.0/16'),policy(domain=req(excluded_ipv4=['10.0.1.4']),sg=layer([sg('0.0.0.0/0',protocol='ALL')]),route=layer([route('0.0.0.0/0')])))
    assert sum(x['candidate_count'] for x in a['joint_counts'])==65530 and a['policy_layers']['sg']['conditional_counts']=={'ALLOW':65530}


def test_cli_policy(tmp_path,capsys):
    import json
    from scripts.predict_ipv4_domain import main
    from test_plan_session import fixture,change,raw
    from backend.iac.plan_adapter import load_plan
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};data=raw(d);f=tmp_path/'plan.json';f.write_bytes(data);q=tmp_path/'request.json';q.write_text(json.dumps(policy(domain=req(base_identity=load_plan(data)[1]))))
    assert main(['--input',str(f),'--request',str(q),'--policy'])==0
    assert json.loads(capsys.readouterr().out)['schema']=='cloudpath-conditional-ipv4-policy-v1'


def test_partition_matches_small_independent_enumeration():
    from ipaddress import IPv4Address,IPv4Network
    from collections import Counter
    import random
    rng=random.Random(214)
    nets=['10.0.1.0/28','10.0.1.0/29','10.0.1.8/29','10.0.1.4/30','10.0.1.12/30','10.0.1.6/31']
    for _ in range(40):
        exclusion=rng.sample(range(4,15),rng.randrange(10))
        p=policy(domain=req(excluded_ipv4=[f'10.0.1.{n}' for n in exclusion]),sg=layer([sg(c) for c in rng.sample(nets,rng.randrange(7))]),nacl=layer([acl(i+1,rng.choice(['ALLOW','DENY']),c) for i,c in enumerate(rng.sample(nets,rng.randrange(7)))]),route=layer([route(c,rng.choice(['ACTIVE','BLACKHOLE','UNKNOWN'])) for c in rng.sample(nets,rng.randrange(7))]))
        counts=Counter()
        for n in range(4,15):
            if n in exclusion:continue
            addr=IPv4Address(f'10.0.1.{n}')
            match=lambda k:[r for r in p[k]['rules'] if addr in IPv4Network(r['cidr'])]
            g='ALLOW' if match('sg') else 'DENY'
            aclrules=match('nacl');a=min(aclrules,key=lambda r:r['number'])['action'] if aclrules else 'DENY'
            routes=match('route');t=max(routes,key=lambda r:IPv4Network(r['cidr']).prefixlen)['state'] if routes else 'NO_ROUTE'
            counts[(g,a,t)]+=1
        actual=evaluate_policy(loaded(),p)
        assert {(r['sg'],r['nacl'],r['route']):r['candidate_count'] for r in actual['joint_counts']}==counts
