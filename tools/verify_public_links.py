#!/usr/bin/env python3
"""GET the three final public links without cookies or authorization headers.

Only original public URLs and final hostnames are logged. GitHub's signed asset
redirect URLs, response headers, bodies, and raw exception strings are omitted.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='csh3031/cloudpath-analyzer'
REPO_URL='https://github.com/'+REPOSITORY
PDF_ORIGIN_PREFIX=REPO_URL+'/releases/download/'
REDIRECT_HOSTS=frozenset({'github.com','release-assets.githubusercontent.com',
                         'objects.githubusercontent.com','github-releases.githubusercontent.com'})
TARGET_IDS={'portfolio_pdf','repository','user_guide_pdf'}
MAX_PDF=32*1024*1024
MAX_HTML=8*1024*1024


class VerificationError(Exception):
    """A fixed public error code, never an unredacted URL or network exception."""


def check_url(url, *, origin=False):
    if not isinstance(url,str) or not 0<len(url)<=8192 or any(ord(c)<32 for c in url):
        raise VerificationError('INVALID_URL')
    try:
        parsed=urllib.parse.urlsplit(url)
        port=parsed.port
    except ValueError:
        raise VerificationError('INVALID_URL') from None
    if (parsed.scheme!='https' or parsed.hostname not in REDIRECT_HOSTS
            or parsed.username is not None or parsed.password is not None
            or port not in (None,443) or parsed.fragment
            or (origin and (parsed.hostname!='github.com' or parsed.query))):
        raise VerificationError('UNAPPROVED_HTTPS_URL')
    return parsed


def validate_lock(lock):
    if (type(lock) is not dict or lock.get('schema')!='cloudpath-public-downloads-v1'
            or lock.get('ready_for_verification') is not True):
        raise VerificationError('FINAL_PUBLIC_URLS_AND_HASHES_NOT_APPROVED')
    targets=lock.get('targets')
    if (type(targets) is not list or len(targets)!=3
            or any(type(t) is not dict for t in targets)
            or {t.get('id') for t in targets}!=TARGET_IDS):
        raise VerificationError('EXACTLY_THREE_FINAL_LINKS_REQUIRED')
    for target in targets:
        url=target.get('url')
        check_url(url,origin=True)
        if target['id']=='repository':
            if target.get('kind')!='repository_html' or url.rstrip('/')!=REPO_URL:
                raise VerificationError('UNEXPECTED_REPOSITORY_URL')
        elif (target.get('kind')!='pdf' or not url.startswith(PDF_ORIGIN_PREFIX)
                or type(target.get('expected_bytes')) is not int
                or not 0<target['expected_bytes']<=MAX_PDF
                or not isinstance(target.get('expected_sha256'),str)
                or not re.fullmatch(r'[0-9a-f]{64}',target['expected_sha256'])):
            raise VerificationError('FINAL_PDF_URL_SIZE_AND_SHA256_REQUIRED')
    return targets


class PublicRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self,headers):
        super().__init__();self.headers=headers;self.count=0

    def redirect_request(self,req,fp,code,msg,headers,newurl):
        self.count+=1
        if self.count>5 or code not in (301,302,303,307,308):
            raise VerificationError('REDIRECT_LIMIT_OR_STATUS')
        check_url(newurl)
        # Build each redirected GET from the explicit safe headers. Do not copy
        # credentials, cookies, or Referer headers into asset requests.
        return urllib.request.Request(newurl,headers=self.headers,method='GET')


class TitleParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.active=False;self.parts=[]
    def handle_starttag(self,tag,attrs):
        if tag.lower()=='title':self.active=True
    def handle_endtag(self,tag):
        if tag.lower()=='title':self.active=False
    def handle_data(self,data):
        if self.active and sum(map(len,self.parts))<4096:self.parts.append(data)


def verify_target(target):
    started=time.monotonic()
    result={'id':target['id'],'kind':target['kind'],'origin_url':target['url'],
            'status':'FAIL','anonymous_public_access_verified':False}
    headers={'User-Agent':'CloudPath-Public-Link-Verification/1.0',
             'Accept-Encoding':'identity','Cache-Control':'no-cache',
             'Accept':'text/html' if target['kind']=='repository_html' else 'application/pdf, application/octet-stream;q=0.9'}
    redirect=PublicRedirects(headers)
    # No CookieProcessor, password manager, auth handler, environment proxy, or
    # external session is installed. Each target starts with a new opener.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),redirect)
    try:
        request=urllib.request.Request(target['url'],headers=headers,method='GET')
        with opener.open(request,timeout=30) as response:
            final=check_url(response.geturl())
            result.update(http_status=response.status,final_hostname=final.hostname,
                          redirect_count=redirect.count)
            if response.status!=200:
                raise VerificationError('HTTP_200_REQUIRED')
            if target['kind']=='pdf':
                count=0;digest=sha256();first=b''
                while True:
                    chunk=response.read(65536)
                    if not chunk:break
                    if len(first)<8:first=(first+chunk)[:8]
                    count+=len(chunk)
                    if count>target['expected_bytes']:
                        raise VerificationError('PDF_BYTE_COUNT_EXCEEDED')
                    digest.update(chunk)
                actual=digest.hexdigest()
                result.update(observed_bytes=count,observed_sha256=actual,
                              pdf_magic_ok=first.startswith(b'%PDF-'))
                if not first.startswith(b'%PDF-'):
                    raise VerificationError('PDF_MAGIC_MISMATCH')
                if count!=target['expected_bytes']:
                    raise VerificationError('PDF_BYTE_COUNT_MISMATCH')
                if actual!=target['expected_sha256']:
                    raise VerificationError('PDF_SHA256_MISMATCH')
            else:
                if (final.hostname!='github.com' or final.path.rstrip('/')!='/'+REPOSITORY
                        or final.query or response.headers.get_content_type()!='text/html'):
                    raise VerificationError('REPOSITORY_FINAL_URL_OR_HTML_MISMATCH')
                raw=response.read(MAX_HTML+1)
                if len(raw)>MAX_HTML:raise VerificationError('REPOSITORY_HTML_TOO_LARGE')
                parser=TitleParser();parser.feed(raw.decode('utf-8',errors='replace'))
                title=' '.join(''.join(parser.parts).split())
                if REPOSITORY not in title or 'github' not in title.lower():
                    raise VerificationError('REPOSITORY_TITLE_MISMATCH')
                result.update(observed_bytes=len(raw),repository_final_url_matches=True,
                              repository_title_matches=True)
        result.update(status='PASS',anonymous_public_access_verified=True)
    except VerificationError as exc:
        result['error_code']=exc.args[0]
    except urllib.error.HTTPError as exc:
        result.update(error_code='HTTP_STATUS_ERROR',http_status=exc.code)
    except urllib.error.URLError:
        result['error_code']='NETWORK_REQUEST_FAILED'
    except (OSError,TimeoutError):
        result['error_code']='NETWORK_OR_LOCAL_IO_FAILED'
    except Exception:
        result['error_code']='UNEXPECTED_VERIFICATION_ERROR'
    # Do not log str/repr of network exceptions: they can contain signed URLs.
    result['elapsed_seconds']=round(time.monotonic()-started,3)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock',type=Path,default=ROOT/'tools/public-downloads.lock.json')
    parser.add_argument('--output',type=Path,default=ROOT/'dist/public-link-verification-receipt.json')
    parser.add_argument('--revision',default='')
    args=parser.parse_args();args.output.parent.mkdir(parents=True,exist_ok=True)
    report={'schema':'cloudpath-public-link-receipt-v1','status':'FAIL',
            'anonymous_public_access_verified':False,'checks':[],
            'scope':'THREE_EXPLICIT_URLS_GET_WITHOUT_AUTHORIZATION_OR_COOKIES',
            'signed_redirect_urls_recorded':False,
            'created_at_utc':datetime.now(timezone.utc).isoformat()}
    def save():args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
    try:
        if args.revision and not re.fullmatch(r'[0-9a-f]{40}',args.revision):
            raise VerificationError('INVALID_REVIEWED_REVISION')
        if args.revision:report['revision']=args.revision
        raw=args.lock.read_bytes();report['lock_sha256']=sha256(raw).hexdigest()
        targets=validate_lock(json.loads(raw))
        save()
        for target in targets:
            report['checks'].append(verify_target(target));save()
        if all(check['status']=='PASS' for check in report['checks']):
            report.update(status='PASS',anonymous_public_access_verified=True)
    except VerificationError as exc:
        report['error_code']=exc.args[0]
    except Exception:
        report['error_code']='LOCK_OR_VERIFICATION_SETUP_FAILED'
    save()
    print(json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True))
    if report['status']!='PASS':raise SystemExit(1)


if __name__=='__main__':main()
