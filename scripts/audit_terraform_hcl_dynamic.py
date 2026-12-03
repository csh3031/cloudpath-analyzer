#!/usr/bin/env python3
"""Offline HCL declaration evidence from explicitly supplied files only."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from backend.iac.dynamic_declaration import audit_hcl_dynamic_document
from backend.iac.provider_schema_audit import AWS
from scripts.audit_terraform_provider_schema import _read


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hcl',type=Path,required=True,action='append')
    p.add_argument('--schema',type=Path,required=True)
    p.add_argument('--resource-type',required=True)
    p.add_argument('--resource-name',required=True)
    p.add_argument('--inactive-parent',action='store_true',help='Explicit caller assertion, not independently verified')
    a=p.parse_args(argv)
    try:
        import hcl2
        if not 1<=len(a.hcl)<=64: raise ValueError('HCL file count limit')
        docs=[];hashes=[];total=0;seen=set()
        for f in a.hcl:
            if f.suffix!='.tf' or f.is_symlink() or not f.is_file() or f.resolve() in seen: raise ValueError('Regular distinct HCL files required')
            seen.add(f.resolve())
            with f.open('rb') as stream: raw=stream.read(5*1024*1024-total+1)
            total+=len(raw)
            if total>5*1024*1024: raise ValueError('HCL size limit')
            docs.append(hcl2.loads(raw.decode('utf8')));hashes.append(hashlib.sha256(raw).hexdigest())
        schema,sh=_read(a.schema)
        from backend.iac.provider_schema_audit import _format
        _format(schema)
        block=schema['provider_schemas'][AWS]['resource_schemas'][a.resource_type]['block']
        result=audit_hcl_dynamic_document(docs,a.resource_type,a.resource_name,block,inactive=a.inactive_parent)
        result.update(hcl_sha256=hashes,schema_sha256=sh,source_authenticity='NOT_INDEPENDENTLY_VERIFIED',inactive_parent_assertion=a.inactive_parent)
        print(json.dumps(result,indent=2));return 0
    except Exception:
        # No source values, parser exception bodies or user paths in the report.
        print('HCL dynamic evidence not performed: invalid, unsupported or oversized input, or parser unavailable.',file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
