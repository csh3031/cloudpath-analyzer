#!/usr/bin/env python3
"""Run a reviewed local CloudPath patch; preserve complete merged console bytes.
No uploads, dependency installation, Git actions, or log filtering on disk.
"""
import argparse, datetime, hashlib, json, os, pathlib, re, signal, subprocess, sys, tempfile, zipfile
P = pathlib.Path

def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--output-dir',type=P,default=P.home()/'cloudpath-regression-reports')
    a.add_argument('script',type=P)
    a.add_argument('args',nargs=argparse.REMAINDER)
    args=a.parse_args()
    script=args.script.resolve(strict=True)
    if not script.is_file() or script.suffix!='.sh': a.error('local .sh patch required')
    output=args.output_dir.resolve(); output.mkdir(parents=True,exist_ok=True,mode=0o700)
    os.umask(0o077)
    folder=P(tempfile.mkdtemp(prefix='cloudpath-'+script.stem.removeprefix('cloudpath_')+'-',dir=output))
    archive=folder.with_suffix('.zip'); log=folder/'console.log'
    before=sha(script); started=utc(); code=None; error=None; summaries=[]; proc=None; interrupt=[]
    def on_signal(sig,frame):
        if not interrupt:
            interrupt.append(sig)
            if proc is not None and proc.poll() is None:
                try: proc.send_signal(signal.SIGTERM)
                except ProcessLookupError: pass
    old={sig:signal.signal(sig,on_signal) for sig in (signal.SIGINT,signal.SIGTERM)}
    print('[LOG]',log,flush=True)
    try:
        with log.open('xb') as raw:
            proc=subprocess.Popen(['bash',str(script),*args.args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,start_new_session=True)
            if interrupt and proc.poll() is None: proc.send_signal(signal.SIGTERM)
            with proc.stdout as stream:
                for line in iter(stream.readline,b''):
                    raw.write(line);raw.flush()
                    text=line.decode('utf-8',errors='replace').rstrip('\r\n')
                    if re.match(r'^\[(?:\d+/\d+|OK|ERROR|FAIL|ROLLBACK|BACKUP/LOG)\]',text) or re.fullmatch(r'\d+ passed(?:, \d+ warnings?)? in .+',text) or re.match(r'^# (?:tests|pass|fail|cancelled|skipped|todo) \d+\s*$',text):
                        summaries.append(text); print(text,flush=True)
            code=proc.wait()
    except Exception as e:
        error=f'{type(e).__name__}: {e}'
        if proc is not None and proc.poll() is None:
            proc.send_signal(signal.SIGTERM); proc.wait()
        if not log.exists(): log.touch(mode=0o600)
    finally:
        for sig,handler in old.items():signal.signal(sig,handler)
    after=sha(script) if script.is_file() else None
    status='EXIT_ZERO' if code==0 and error is None and not interrupt and before==after else 'NOT_VERIFIED'
    summary={'schema':'cloudpath-local-command-report-v1','status':status,'command':['bash',str(script),*args.args],'cwd':str(P.cwd()),'script_sha256_before':before,'script_sha256_after':after,'started_utc':started,'ended_utc':utc(),'returncode':code,'interrupted_signals':interrupt,'wrapper_error':error,'console_bytes':log.stat().st_size,'console_sha256':sha(log),'console_summary':summaries,'limits':'Exit status and local evidence only; not an independent test verdict, signature or release approval. Review logs for secrets before sharing.'}
    (folder/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    members=('console.log','summary.json'); (folder/'SHA256SUMS').write_text(''.join(f'{sha(folder/n)}  {n}\n' for n in members),encoding='utf-8')
    try:
        with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
            for name in (*members,'SHA256SUMS'): z.write(folder/name,name)
        with zipfile.ZipFile(archive) as z:
            if z.testzip() is not None or any(hashlib.sha256(z.read(n)).hexdigest()!=sha(folder/n) for n in (*members,'SHA256SUMS')): raise RuntimeError('ZIP verification failed')
    except Exception as e:
        print('[REPORT ERROR]',e,'raw logs:',folder,file=sys.stderr);return 1
    print('[COMMAND]',status,'exit',code,flush=True); print('[REPORT]',archive,flush=True)
    if status=='EXIT_ZERO':return 0
    if interrupt:return 128+interrupt[0]
    return code if isinstance(code,int) and 1<=code<=125 else 1

if __name__=='__main__':sys.exit(main())
