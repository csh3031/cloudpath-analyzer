import math

import pytest

from scripts import collector_egress_destination as destination
from scripts.collector_plan import PlanError

HOST = destination.FIXTURE_HOST
FIRST, SECOND = '172.21.0.2', '172.21.0.3'


class Backend:
    def __init__(self):
        self.actions = []

    def replace(self, address, deadline):
        self.actions.append((address, deadline))

    def clear(self):
        self.actions.append('clear')


@pytest.fixture
def wiring(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(destination.time, 'monotonic', lambda: clock[0])
    answer = [destination.DestinationAnswer(HOST, FIRST, 103.0)]
    seen = []
    backend = Backend()

    def resolve(host):
        seen.append(host)
        if isinstance(answer[0], Exception):
            raise answer[0]
        return answer[0]

    policy = destination.FixtureDestinationPolicy(addresses=(FIRST, SECOND), resolve=resolve, backend=backend)
    return policy, backend, answer, seen, clock


def test_each_refresh_uses_a_fresh_answer_with_both_expiry_bounds(wiring):
    policy, backend, answer, seen, _ = wiring
    policy.replace_until(104.0)
    answer[0] = destination.DestinationAnswer(HOST, FIRST, 107.0)
    policy.replace_until(102.0)
    assert seen == [HOST, HOST]
    assert backend.actions == [(FIRST, 103.0), (FIRST, 102.0)]


def test_changed_address_requires_policy_clear_before_new_run(wiring):
    policy, backend, answer, _, _ = wiring
    policy.replace_until(104.0)
    answer[0] = destination.DestinationAnswer(HOST, SECOND, 103.0)
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_CHANGED$'):
        policy.replace_until(104.0)
    assert backend.actions == [(FIRST, 103.0)]
    policy.clear()
    policy.replace_until(104.0)
    assert backend.actions == [(FIRST, 103.0), 'clear', (SECOND, 103.0)]


@pytest.mark.parametrize('answer', (
    None,
    destination.DestinationAnswer('other.fixture.invalid', FIRST, 103.0),
    destination.DestinationAnswer(HOST, '172.21.0.9', 103.0),
    destination.DestinationAnswer(HOST, [FIRST, SECOND], 103.0),
))
def test_invalid_or_unapproved_answer_never_reaches_kernel(wiring, answer):
    policy, backend, value, _, _ = wiring
    value[0] = answer
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_SCOPE$'):
        policy.replace_until(104.0)
    assert backend.actions == []


@pytest.mark.parametrize('expiry', (100.0, math.inf, math.nan, True))
def test_expired_or_unbounded_dns_answers_never_reach_kernel(wiring, expiry):
    policy, backend, answer, _, _ = wiring
    answer[0] = destination.DestinationAnswer(HOST, FIRST, expiry)
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_EXPIRED$'):
        policy.replace_until(104.0)
    assert backend.actions == []


def test_expired_request_never_calls_resolver(wiring):
    policy, backend, _, seen, _ = wiring
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_EXPIRED$'):
        policy.replace_until(100.0)
    assert seen == backend.actions == []


def test_unavailable_resolver_emits_only_fixed_code(wiring):
    policy, backend, answer, _, _ = wiring
    answer[0] = TimeoutError('sensitive resolver detail')
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_UNAVAILABLE$'):
        policy.replace_until(104.0)
    assert backend.actions == []


def test_expiry_during_backend_update_fails_the_exchange(wiring, monkeypatch):
    policy, backend, _, _, clock = wiring
    replace = backend.replace

    def delayed(address, deadline):
        replace(address, deadline)
        clock[0] = deadline

    monkeypatch.setattr(backend, 'replace', delayed)
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_DNS_EXPIRED$'):
        policy.replace_until(104.0)


@pytest.mark.parametrize('addresses', (('8.8.8.8',), ('127.0.0.1',), ('169.254.169.254',),
                                       ('::1',), (FIRST, FIRST), ()))
def test_configuration_accepts_only_distinct_private_ipv4_fixture_addresses(addresses):
    with pytest.raises(PlanError, match='^EGRESS_FIXTURE_ADDRESS_SET$'):
        destination.FixtureDestinationPolicy(addresses=addresses, resolve=None, backend=None)
