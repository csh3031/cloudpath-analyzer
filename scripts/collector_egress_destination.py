"""Bind a synthetic TLS relay to a fresh, locally approved fixture address.

The RC88 supervisor calls this adapter while it owns the run lock. Its
trusted launcher provides the resolver and atomic kernel backend. The
supervisor clears the backend on error. No live resolver or socket is created.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
import math
import time

from scripts.collector_plan import PlanError, _require

FIXTURE_HOST = 'collector.fixture.invalid'
_FIXTURE_NETWORKS = tuple(map(IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


@dataclass(frozen=True)
class DestinationAnswer:
    host: str
    address: str
    valid_until: float


def _is_fixture_address(value):
    if type(value) is not str:
        return False
    try:
        address = IPv4Address(value)
    except ValueError:
        return False
    return any(address in network for network in _FIXTURE_NETWORKS)


class FixtureDestinationPolicy:
    """Resolve inside the lease window and keep the active TLS peer pinned.

    The backend atomically replaces the previous permit and confirms a
    kernel-timed permit for the one supplied address, or raises. An address
    change ends this TLS run. A separately approved run can use a fresh answer.
    """

    def __init__(self, *, addresses, resolve, backend):
        _require(type(addresses) is tuple and 1 <= len(addresses) <= 8
                 and all(_is_fixture_address(item) for item in addresses)
                 and len(set(addresses)) == len(addresses), 'EGRESS_FIXTURE_ADDRESS_SET')
        self._addresses = frozenset(addresses)
        self._resolve = resolve
        self._backend = backend
        self._active_address = None

    def clear(self):
        self._backend.clear()
        self._active_address = None

    def replace_until(self, deadline):
        _require(time.monotonic() < deadline, 'EGRESS_FIXTURE_DNS_EXPIRED')
        try:
            answer = self._resolve(FIXTURE_HOST)
        except (OSError, LookupError):
            raise PlanError('EGRESS_FIXTURE_DNS_UNAVAILABLE') from None
        _require(type(answer) is DestinationAnswer and type(answer.host) is str and answer.host == FIXTURE_HOST
                 and type(answer.address) is str and answer.address in self._addresses,
                 'EGRESS_FIXTURE_DNS_SCOPE')
        _require(type(answer.valid_until) is float and math.isfinite(answer.valid_until),
                 'EGRESS_FIXTURE_DNS_EXPIRED')
        valid_until = min(deadline, answer.valid_until)
        _require(time.monotonic() < valid_until, 'EGRESS_FIXTURE_DNS_EXPIRED')
        _require(self._active_address in (None, answer.address), 'EGRESS_FIXTURE_DNS_CHANGED')
        self._backend.replace(answer.address, valid_until)
        _require(time.monotonic() < valid_until, 'EGRESS_FIXTURE_DNS_EXPIRED')
        self._active_address = answer.address
