"""Stateless local web adapter for the bounded single TGW analyzer."""

from backend.aws.cross_vpc_web import analyze_cross_vpc_upload
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.upload_snapshot import MAX_BYTES

PRIVATE_NAT_FILE = 'private_nat'

def analyze_tgw_upload(data, current_identity):
    return analyze_cross_vpc_upload(data,current_identity,'tgw_file',analyze_tgw_session,MAX_BYTES,
                                    extra_files=(PRIVATE_NAT_FILE, 'middlebox'))
