#!/usr/bin/env python3
"""Evaluate an explicitly supplied offline IPv4 domain request; no AWS access."""
import argparse
import base64
import json
from pathlib import Path
import sys
from backend.iac.upload_snapshot import load_snapshot, MAX_BYTES, MAX_FILES
from backend.iac.plan_adapter import _read
from backend.iac.prediction_domain import evaluate_domain
from backend.iac.prediction_joint import evaluate_joint_policy
from backend.iac.prediction_plan_policy import evaluate_hcl_joint_policy, evaluate_plan_joint_policy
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
    mode.add_argument('--plan-session', action='store_true', help='Evaluate an explicitly approved session on a Plan copy')
    mode.add_argument('--plan-joint-policy', action='store_true', help='Evaluate attached Plan policies across candidate pairs')
    mode.add_argument('--hcl-joint-policy', action='store_true', help='Evaluate attached HCL policies across candidate pairs')
    mode.add_argument('--policy', action='store_true', help='Evaluate asserted normalized policy, not connectivity')
    mode.add_argument('--joint-policy', action='store_true', help='Evaluate directional policy on candidate pairs')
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
        entry,_=_entry(a.request,524288 if a.joint_policy else 262144 if a.policy else 32768)
        raw=base64.b64decode(entry['content_base64'])
        if a.joint_policy:
            result=evaluate_joint_policy(loaded,_read(raw))
        elif a.plan_joint_policy:
            result=evaluate_plan_joint_policy(loaded,_read(raw),plan_raw=base64.b64decode(entries[0]['content_base64']))
        elif a.hcl_joint_policy:
            result=evaluate_hcl_joint_policy(loaded,_read(raw))
        elif a.plan_session:
            if loaded[2].get('input_type') != 'TERRAFORM_PLAN_JSON':
                raise ValueError('Terraform Plan input required')
            result=evaluate_hypothetical_session(loaded,_read(raw),plan_raw=base64.b64decode(entries[0]['content_base64']))
        else:
            runner=evaluate_hypothetical_session if a.session else evaluate_policy if a.policy else evaluate_domain
            result=runner(loaded,json.loads(raw))
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except Exception:
        print('Domain evaluation not performed: invalid/unsupported input or missing dependency.',file=sys.stderr)
        return 1

if __name__=='__main__':sys.exit(main())
