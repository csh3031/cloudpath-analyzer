"""Stateless local web adapter for the bounded direct peering analyzer."""

from backend.aws.cross_vpc_web import analyze_cross_vpc_upload
from backend.aws.peering_session_evidence import analyze_peering_session
from backend.iac.upload_snapshot import MAX_BYTES


def analyze_peering_upload(data, current_identity):
    return analyze_cross_vpc_upload(data,current_identity,'peering_file',analyze_peering_session,MAX_BYTES)
