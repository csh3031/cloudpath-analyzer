#!/usr/bin/env python3
"""Compare explicitly supplied Terraform Plan and schema JSON offline."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from backend.iac.provider_schema_audit import audit_provider_declarations


def _unique(items):
    out = {}
    for k,v in items:
        if k in out: raise ValueError('Duplicate JSON key')
        out[k]=v
    return out


def _invalid_constant(value):
    raise ValueError('Invalid JSON constant')


def _read(path):
    if path.suffix!='.json' or path.is_symlink() or not path.is_file():
        raise ValueError('Regular JSON file required')
    with path.open('rb') as f: data=f.read(32*1024*1024+1)
    if len(data)>32*1024*1024: raise ValueError('Evidence size limit')
    return json.loads(data,object_pairs_hook=_unique,parse_constant=_invalid_constant),hashlib.sha256(data).hexdigest()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',required=True,type=Path)
    p.add_argument('--schema',required=True,type=Path)
    a=p.parse_args(argv)
    try:
        plan,ph=_read(a.plan);schema,sh=_read(a.schema)
        result=audit_provider_declarations(plan,schema)
        result.update(plan_sha256=ph,schema_sha256=sh)
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except (OSError,ValueError,TypeError,RecursionError,UnicodeError):
        print('Provider declaration audit not performed: invalid, unsupported or oversized evidence.',file=sys.stderr)
        return 1

if __name__=='__main__':sys.exit(main())
