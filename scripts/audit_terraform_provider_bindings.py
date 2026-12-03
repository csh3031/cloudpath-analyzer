#!/usr/bin/env python3
"""Offline root HCL / Plan / schema declaration comparison; no provider calls."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from backend.iac.provider_binding_evidence import compare_provider_bindings
from scripts.audit_terraform_provider_schema import _read


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hcl',type=Path,action='append',required=True)
    p.add_argument('--plan',type=Path,required=True)
    p.add_argument('--schema',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        import hcl2
        if not 1<=len(a.hcl)<=64: raise ValueError('HCL count limit')
        docs=[]; hashes=[]; seen=set(); total=0; parent=None
        for f in a.hcl:
            if f.name=='override.tf' or f.name.endswith('_override.tf') or f.suffix!='.tf' or f.is_symlink() or not f.is_file() or f.resolve() in seen: raise ValueError('Invalid HCL file')
            if parent is None: parent=f.resolve().parent
            if f.resolve().parent!=parent: raise ValueError('Only one root HCL directory')
            seen.add(f.resolve())
            with f.open('rb') as stream: raw=stream.read(5*1024*1024-total+1)
            total+=len(raw)
            if total>5*1024*1024: raise ValueError('HCL size limit')
            docs.append(hcl2.loads(raw.decode('utf8')));hashes.append(hashlib.sha256(raw).hexdigest())
        plan,ph=_read(a.plan); schema,sh=_read(a.schema)
        out=compare_provider_bindings(docs,plan,schema)
        out.update(hcl_sha256=hashes,plan_sha256=ph,schema_sha256=sh,hcl_scope_completeness='NOT_VERIFIED')
        print(json.dumps(out,indent=2));return 0
    except Exception:
        print('Provider binding comparison not performed: invalid, unsupported or oversized evidence, or parser unavailable.',file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
