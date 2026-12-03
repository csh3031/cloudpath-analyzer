#!/usr/bin/env python3
"""Read explicitly supplied local HCL/ZIP and Plan JSON; output status-only JSON."""
import argparse
import base64
import json
from pathlib import Path
import sys
from backend.iac.upload_snapshot import load_snapshot, MAX_BYTES, MAX_FILES
from backend.iac.cross_input_audit import compare_snapshots
from backend.iac.session_projection import compare_direct_sessions


def _entry(path, limit=MAX_BYTES):
    if path.is_symlink() or not path.is_file(): raise ValueError('Not a regular input file')
    with path.open('rb') as stream: data=stream.read(limit+1)
    if len(data)>limit: raise ValueError('Input exceeds limit')
    return {'name':path.name,'content_base64':base64.b64encode(data).decode('ascii')},len(data)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hcl',type=Path,nargs='+',required=True)
    p.add_argument('--plan',type=Path,required=True)
    p.add_argument('--schema',type=Path,help='Optional explicit Provider schema JSON for integrated declaration diagnostics'); p.add_argument('--root'); p.add_argument('--tfvars'); p.add_argument('--session',type=Path,help='Optional explicit static session JSON')
    a=p.parse_args(argv)
    try:
        if len(a.hcl)>MAX_FILES or a.plan.suffix!='.json' or any(f.suffix not in ('.tf','.tfvars','.zip') for f in a.hcl): raise ValueError('Input type')
        entries=[]; remaining=MAX_BYTES
        for f in a.hcl:
            entry,size=_entry(f,remaining); entries.append(entry); remaining-=size
        h=load_snapshot(entries,root=a.root,tfvars=a.tfvars)
        plan_entry=_entry(a.plan)[0]; plan=load_snapshot([plan_entry])
        session=None
        if a.session is not None:
            data,_=_entry(a.session,16384)
            session=json.loads(base64.b64decode(data['content_base64']))
            if session is None: raise ValueError('Invalid session')
        if a.schema is not None:
            from backend.iac.integrated_declaration_evidence import integrated_comparison
            from scripts.audit_terraform_provider_schema import _read
            schema,sh=_read(a.schema)
            result=integrated_comparison(h,plan,entries,base64.b64decode(plan_entry['content_base64']),schema,root=a.root,tfvars=a.tfvars,session=session)
            result['provider_schema_sha256']=sh
        else:
            result=compare_snapshots(h,plan)
            if session is not None: result['direct_session']=compare_direct_sessions(h,plan,session)
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except Exception:
        print('Input comparison not performed: invalid/unsupported input or missing dependency.',file=sys.stderr)
        return 1

if __name__=='__main__': sys.exit(main())
