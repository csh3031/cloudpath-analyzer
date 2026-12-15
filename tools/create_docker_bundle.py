#!/usr/bin/env python3
"""Package only the Docker launch files and unchanged original host relay."""
from hashlib import sha256
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
FILES=['compose.release.yaml','START_DOCKER.cmd','STOP_DOCKER.cmd','START_DOCKER.sh','STOP_DOCKER.sh',
       'DOCKER_README_KO.md','tools/run_docker_release.py','tools/docker-release-source.lock.json',
       'scripts/docker_loopback.py']


def main():
    folder=ROOT/'dist';folder.mkdir(exist_ok=True)
    output=folder/'cloudpath-r6-docker-launcher.zip'
    payload={name:(ROOT/name).read_bytes() for name in FILES}
    publication=json.loads((ROOT/'dist/docker-build/publication-receipt.json').read_text())
    if publication.get('status')!='PUBLISHED_AND_ANONYMOUSLY_VERIFIED':
        raise ValueError('An anonymously verified public manifest digest is required before packaging')
    digest=publication['manifest_digest']
    import re
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest):raise ValueError('Invalid published digest')
    reference='csh3031/cloudpath-analyzer@'+digest
    original=payload['compose.release.yaml'].decode()
    marker='image: csh3031/cloudpath-analyzer:v1.0.0-rc.6'
    if original.count(marker)!=1:raise ValueError('Unexpected Compose image declaration')
    payload['compose.release.yaml']=original.replace(marker,'image: '+reference).encode()
    payload['tools/docker-image.lock.json']=(json.dumps({
        'schema':'cloudpath-public-docker-image-v1','reference':reference,
        'published_tag':'csh3031/cloudpath-analyzer:v1.0.0-rc.6',
        'compose_sha256':sha256(payload['compose.release.yaml']).hexdigest(),
        'new_build_image_config_id':publication['image_config_id'],
        'reuses_historical_image':False},indent=2,sort_keys=True)+'\n').encode()
    hashes={name:sha256(raw).hexdigest() for name,raw in payload.items()}
    lock=json.loads(payload['tools/docker-release-source.lock.json'])
    if hashes['scripts/docker_loopback.py']!=lock['helper_files']['scripts/docker_loopback.py']:
        raise ValueError('The original R6 host relay changed')
    payload['SHA256SUMS']=(''.join(f'{hashes[name]}  {name}\n' for name in sorted(hashes))).encode()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for name,raw in payload.items():
            info=zipfile.ZipInfo('CloudPath-Docker-RC6/'+name,date_time=(2026,12,15,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=(0o100755 if name.endswith('.sh') else 0o100644)<<16
            archive.writestr(info,raw)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None:raise ValueError('Launcher ZIP integrity check failed')
    print(json.dumps({'file':str(output),'bytes':output.stat().st_size,'sha256':sha256(output.read_bytes()).hexdigest(),'members':len(payload)},indent=2))


if __name__=='__main__':main()
