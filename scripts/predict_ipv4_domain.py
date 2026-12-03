#!/usr/bin/env python3
"""Evaluate an explicitly supplied offline IPv4 domain request; no AWS access."""
import argparse
import base64
import json
from pathlib import Path
import sys
from backend.iac.upload_snapshot import load_snapshot, MAX_BYTES, MAX_FILES
from backend.iac.prediction_domain import evaluate_domain
from backend.iac.prediction_policy import evaluate_policy
from backend.iac.prediction_session import evaluate_hypothetical_session
from scripts.compare_terraform_inputs import _entry


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',nargs='+',type=Path,required=True)
    p.add_argument('--request',type=Path,required=True)
    p.add_argument('--root');p.add_argument('--tfvars')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--session', action='store_true', help='Evaluate a hypothetical static session on an independent model')
    mode.add_argument('--policy', action='store_true', help='Evaluate asserted normalized policy, not connectivity')
    a=p.parse_args(argv)
    try:
        if len(a.input)>MAX_FILES or any(f.suffix not in ('.tf','.tfvars','.zip','.json') for f in a.input):
            raise ValueError('Input type')
        if any(f.suffix=='.json' for f in a.input) and (len(a.input)!=1 or a.root is not None or a.tfvars is not None):
            raise ValueError('Plan input must be separate')
        entries=[];remaining=MAX_BYTES
        for f in a.input:
            entry,n=_entry(f,remaining);entries.append(entry);remaining-=n
        loaded=load_snapshot(entries,root=a.root,tfvars=a.tfvars)
        entry,_=_entry(a.request,262144 if a.policy else 32768)
        req=json.loads(base64.b64decode(entry['content_base64']))
        print(json.dumps((evaluate_hypothetical_session if a.session else evaluate_policy if a.policy else evaluate_domain)(loaded,req),ensure_ascii=False,indent=2))
        return 0
    except Exception:
        print('Domain evaluation not performed: invalid/unsupported input or missing dependency.',file=sys.stderr)
        return 1

if __name__=='__main__':sys.exit(main())
