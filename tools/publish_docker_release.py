#!/usr/bin/env python3
"""Publish only a successfully tested fixed new image. Authentication is supplied by Docker's login action."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='csh3031/cloudpath-analyzer'
TAG='v1.0.0-rc.6'
IMAGE=REPOSITORY+':'+TAG
API='https://hub.docker.com/v2/repositories/'+REPOSITORY+'/'


def public_json(url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(urllib.request.Request(url,headers={'User-Agent':'CloudPath-R6-Publication/1'}),timeout=30) as response:
            if not response.geturl().startswith('https://hub.docker.com/'):
                raise ValueError('Unexpected Docker Hub redirect')
            data=response.read(2*1024*1024+1)
            if len(data)>2*1024*1024:raise ValueError('Docker Hub response is too large')
            return json.loads(data)
    except urllib.error.HTTPError as exc:
        if exc.code==404:return None
        raise


def check_absent():
    repo=public_json(API)
    if repo is None or repo.get('is_private') is not False:
        raise ValueError('The target Docker Hub repository must already be anonymously public')
    if public_json(API+'tags/'+TAG) is not None:
        raise ValueError('The fixed RC6 tag already exists; refusing to overwrite it')
    print('PUBLIC_REPOSITORY_CONFIRMED_FIXED_TAG_ABSENT')


def verify_pending(report, receipt):
    if (report.get('image')!=IMAGE
            or not re.fullmatch(r'sha256:[0-9a-f]{64}',report.get('manifest_digest',''))):
        raise ValueError('The saved publication receipt is not for the fixed image')
    digest=report['manifest_digest']
    for attempt in range(12):
        try:
            public=public_json(API+'tags/'+TAG)
        except (OSError,urllib.error.URLError):
            public=None
        if public and (public.get('digest')==digest or any(x.get('digest')==digest for x in public.get('images',[]))):
            report['status']='PUBLISHED_AND_ANONYMOUSLY_VERIFIED'
            report['anonymous_verification_at_utc']=datetime.now(timezone.utc).isoformat()
            receipt.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
            return report
        time.sleep(5)
    raise ValueError('Push completed; digest is saved. Anonymous verification is pending. Resume with --verify-pending without pushing again.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--check-only',action='store_true')
    modes.add_argument('--verify-pending',action='store_true',help='Verify the saved pushed digest without another Docker push')
    args=parser.parse_args()
    publication_receipt=ROOT/'dist/docker-build/publication-receipt.json'
    if args.verify_pending:
        report=json.loads(publication_receipt.read_text())
        if report.get('status')!='PUSHED_PENDING_ANONYMOUS_VERIFICATION':
            raise ValueError('A saved pending publication receipt is required')
        print(json.dumps(verify_pending(report,publication_receipt),indent=2))
        return
    check_absent()
    if args.check_only:return
    receipt=ROOT/'dist/docker-build/smoke-receipt.json'
    smoke=json.loads(receipt.read_text())
    if smoke.get('status')!='PASS' or smoke.get('image')!=IMAGE:
        raise ValueError('A passing smoke receipt for this exact image is required')
    inspected=json.loads(subprocess.check_output(['docker','image','inspect',IMAGE],text=True))[0]
    if inspected['Id']!=smoke['image_id']:
        raise ValueError('Local image changed after its smoke test')
    subprocess.run(['docker','push',IMAGE],check=True)
    after=json.loads(subprocess.check_output(['docker','image','inspect',IMAGE],text=True))[0]
    repo_digests=[value for value in after.get('RepoDigests',[]) if value.startswith(REPOSITORY+'@sha256:')]
    if len(repo_digests)!=1:raise ValueError('A unique pushed manifest digest is required')
    digest=repo_digests[0].split('@',1)[1]
    report={'schema':'cloudpath-docker-publication-v1','status':'PUSHED_PENDING_ANONYMOUS_VERIFICATION',
            'image':IMAGE,'manifest_digest':digest,'image_config_id':after['Id'],
            'created_at_utc':datetime.now(timezone.utc).isoformat(),
            'source_baseline': '78d0235496199be5922223bb3544ebe4108e1a90',
            'reuses_historical_image':False,'smoke_checks':smoke['check_count'],
            'hub_url':'https://hub.docker.com/r/'+REPOSITORY,'independent_os_acceptance_completed':False,
            'debts_006_017':'OPEN'}
    publication_receipt.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    report=verify_pending(report,publication_receipt)
    print(json.dumps(report,indent=2))


if __name__=='__main__':main()
