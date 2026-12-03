#!/usr/bin/env python3
"""Explicit project HCL / Plan / schema comparison; no discovery or provider calls."""
import argparse, hashlib, json, sys
from pathlib import Path
from backend.iac.module_provider_evidence import compare_module_providers
from scripts.audit_terraform_provider_schema import _read


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root',type=Path,required=True)
    p.add_argument('--hcl',type=Path,action='append',required=True)
    p.add_argument('--plan',type=Path,required=True);p.add_argument('--schema',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        import hcl2
        root=a.project_root.absolute()
        if root.resolve()!=root or not root.is_dir() or not 1<=len(a.hcl)<=256: raise ValueError('Invalid root')
        project={};hashes=[];seen=set();total=0
        for f in a.hcl:
            f=f.absolute();rel=f.relative_to(root)
            if f.resolve()!=f or not f.is_file() or f in seen or f.suffix!='.tf' or f.name=='override.tf' or f.name.endswith('_override.tf') or any(x.startswith('.') for x in rel.parts): raise ValueError('Invalid file')
            seen.add(f)
            with f.open('rb') as s: raw=s.read(5*1024*1024-total+1)
            total+=len(raw)
            if total>5*1024*1024: raise ValueError('Input limit')
            project.setdefault(rel.parent.as_posix(),[]).append(hcl2.loads(raw.decode('utf8')));hashes.append(hashlib.sha256(raw).hexdigest())
        plan,ph=_read(a.plan);schema,sh=_read(a.schema)
        out=compare_module_providers(project,plan,schema);out.update(hcl_sha256=hashes,plan_sha256=ph,schema_sha256=sh)
        print(json.dumps(out,indent=2));return 0
    except Exception:
        print('Module provider comparison not performed: invalid, unsupported or oversized evidence, or parser unavailable.',file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
