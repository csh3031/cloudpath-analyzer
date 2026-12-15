"""Capture unmodified CloudPath R6 UI with documented synthetic examples only."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.parse
import urllib.request


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--dependencies', type=Path, required=True)
    ap.add_argument('--source-lock', type=Path)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--browser-executable', type=Path)
    ap.add_argument('--port', type=int, default=19188)
    args = ap.parse_args()
    source, deps, out = args.source.resolve(), args.dependencies.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    lock_path = (args.source_lock or source/'tools/docker-release-source.lock.json').resolve()
    lock = json.loads(lock_path.read_text())
    expected = lock['runtime_files']
    base = f'http://127.0.0.1:{args.port}'
    receipt = {
        'schema': 'cloudpath-user-guide-real-ui-capture-v1',
        'scope': 'ACTUAL_LINUX_BROWSER_UI_WITH_SYNTHETIC_FILES_ONLY',
        'started_at_utc': datetime.now(timezone.utc).isoformat(),
        'source_public_commit': 'e61a79082d41ea0fb0f724358963de845f252967',
        'runtime_baseline': lock['r6_baseline_commit'],
        'source_lock_sha256': digest(lock_path),
        'real_aws_used': False, 'actual_packet_probe_sent': False,
        'independent_os_acceptance_completed': False,
        'full_regression_rerun': False, 'product_runtime_changed': False,
        'product_environment_keys': ['LANG', 'LC_ALL', 'PATH', 'PYTHONDONTWRITEBYTECODE', 'PYTHONPATH', 'PYTHONUNBUFFERED'],
        'browser_external_request_route': 'abort every request outside the exact loopback origin; not OS-level egress proof',
        'checks': [], 'screenshots': [], 'inputs': {}, 'blocked_external_request_count': 0,
    }
    server = browser = context = None
    errors = []
    def verify_runtime():
        bad = [p for p, h in expected.items() if not (source/p).is_file() or digest(source/p) != h]
        if len(expected) != 173 or bad:
            raise RuntimeError('Original runtime fingerprint mismatch: '+','.join(bad[:8]))
        return len(expected)
    def input_file(name):
        p = source/'samples/aws/phase7_demo'/name
        if not p.is_file():
            raise RuntimeError('Documented synthetic fixture missing: '+name)
        receipt['inputs'][name] = digest(p)
        return str(p)
    def save(locator, name, caption, page):
        locator.wait_for(state='visible', timeout=30000)
        path = out/(name+'.png')
        box = locator.bounding_box()
        locator.screenshot(path=str(path), animations='disabled', timeout=30000)
        receipt['screenshots'].append({
            'file': path.name, 'bytes': path.stat().st_size, 'sha256': digest(path),
            'caption': caption, 'page_path': urllib.parse.urlsplit(page.url).path,
            'css_bounds': box, 'viewport': page.viewport_size,
            'device_scale_factor': 1.5,
            'captured_at_utc': datetime.now(timezone.utc).isoformat(),
            'render_source': 'unmodified product DOM; no CSS or result-text replacement',
        })
    try:
        receipt['runtime_files_verified_before'] = verify_runtime()
        binaries = [args.browser_executable] if args.browser_executable else [
            Path('/opt/google/chrome/chrome'), Path('/usr/lib/chromium/chromium'),
        ]
        binary = next((p for p in binaries if p and p.is_file() and os.access(p, os.X_OK)), None)
        if not binary:
            raise RuntimeError('NO_BROWSER_BINARY: a Chromium shell wrapper is insufficient')
        from playwright.sync_api import sync_playwright
        env = {
            'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            'PYTHONPATH': str(deps)+os.pathsep+str(source),
            'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1',
        }
        server = subprocess.Popen(
            [sys.executable, '-B', str(source/'scripts/serve_cloudpath.py'), '--port', str(args.port)],
            cwd=source, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError('Local analyzer exited before HTTP readiness')
            try:
                with urllib.request.urlopen(base+'/', timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(.2)
        else:
            raise RuntimeError('Local analyzer HTTP readiness timeout')
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=str(binary), headless=True,
                env={'PATH': env['PATH'], 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'},
                args=['--disable-background-networking', '--disable-component-update', '--no-first-run'],
            )
            receipt['browser_version'] = browser.version
            receipt['browser_executable_name'] = binary.name
            context = browser.new_context(viewport={'width':1000,'height':1000}, device_scale_factor=1.5,
                                          locale='ko-KR', timezone_id='Asia/Seoul', service_workers='block')
            def route_request(route):
                u = urllib.parse.urlsplit(route.request.url)
                if u.scheme == 'http' and u.hostname == '127.0.0.1' and u.port == args.port:
                    route.continue_()
                else:
                    receipt['blocked_external_request_count'] += 1
                    route.abort()
            context.route('**/*', route_request)
            page = context.new_page()
            page.set_default_timeout(30000)

            # Each category retains its successful screenshots even if a later category fails.
            try:
                response = page.goto(base+'/', wait_until='networkidle')
                if response.status != 200:
                    raise RuntimeError('Initial page HTTP was not 200')
                page.locator('#upload-panel').wait_for(state='visible')
                save(page.locator('#upload-panel'), '01-upload-input',
                     '초기 인프라 구성 입력: 파일 선택·ZIP 루트 경로·선택적 tfvars·구성 분석 및 교체', page)
                page.set_viewport_size({'width':1440,'height':1000})
                page.get_by_role('button', name='100%', exact=True).click()
                save(page.locator('#canvas-viewport'), '02-topology-100pct',
                     '기본 session_demo.tf 구조도, 100% 확대의 실제 표시 영역', page)
                receipt['checks'].append({'name':'initial_input_and_topology','status':'PASS','http':200})
            except Exception as exc:
                errors.append({'stage':'initial_input_and_topology','type':type(exc).__name__,'message':str(exc)[:500]})

            try:
                page.set_viewport_size({'width':1000,'height':1000})
                response = page.goto(base+'/peering', wait_until='networkidle')
                if response.status != 200:
                    raise RuntimeError('Peering page HTTP was not 200')
                files = {'source_file':'peering_source_policy_candidate.json',
                         'destination_file':'peering_destination_policy_candidate.json',
                         'peering_file':'peering_connections.json'}
                for field, name in files.items(): page.locator('#'+field).set_input_files(input_file(name))
                for field, val in {'source_ip':'10.0.1.10','destination_ip':'10.1.2.10',
                                   'source_port':'50000','destination_port':'443'}.items():
                    page.locator('#'+field).fill(val)
                with page.expect_response(lambda r: urllib.parse.urlsplit(r.url).path == '/api/aws-peering' and r.request.method == 'POST', timeout=90000) as received:
                    page.locator('#run').click()
                if received.value.status != 200:
                    raise RuntimeError('Peering analysis HTTP '+str(received.value.status))
                page.locator('#output').wait_for(state='visible', timeout=90000)
                page.locator('#status').filter(has_text='분석 완료').wait_for()
                save(page.locator('main > section').first, '03-peering-inputs',
                     '설명서 6장: VPC Inventory 두 개와 Peering 연결 증거, 주소·포트 입력', page)
                save(page.locator('#files'), '04-peering-file-roles',
                     '출발지 VPC Inventory / 목적지 VPC Inventory / Peering 연결 증거의 별도 파일 칸', page)
                save(page.locator('#output'), '05-peering-result',
                     'Peering 분석 완료: 조건부 요청·응답 후보와 UNKNOWN 전체 세션을 원문 그대로 표시', page)
                receipt['checks'].append({'name':'document_section_6_peering','status':'PASS','http':200,
                                           'displayed_summary':page.locator('#summary').inner_text()})
            except Exception as exc:
                errors.append({'stage':'peering','type':type(exc).__name__,'message':str(exc)[:500]})

            try:
                response = page.goto(base+'/workloads', wait_until='networkidle')
                if response.status != 200:
                    raise RuntimeError('Workloads page HTTP was not 200')
                page.locator('#mode').select_option('eks_session')
                for role, name in {'inventory':'eks_pod_inventory.json','eks':'eks_policy_pods.json',
                                   'policy':'eks_network_policy_evidence.json'}.items():
                    page.locator('#file_'+role).set_input_files(input_file(name))
                vals={'source_namespace':'demo','source_pod':'app-1','destination_namespace':'demo',
                      'destination_pod':'app-2','source_port':'50000','destination_port':'443'}
                for field,val in vals.items(): page.locator('#param_'+field).fill(val)
                with page.expect_response(lambda r: urllib.parse.urlsplit(r.url).path == '/api/aws-workload' and r.request.method == 'POST', timeout=90000) as received:
                    page.locator('#run').click()
                if received.value.status != 200:
                    raise RuntimeError('EKS analysis HTTP '+str(received.value.status))
                page.locator('#output').wait_for(state='visible', timeout=90000)
                page.locator('#status').filter(has_text='분석 완료').wait_for()
                save(page.locator('main > section').first, '06-eks-inputs',
                     '설명서 9.2: EKS Pod TCP 통신, 필수 JSON 3개·선택 Prefix List·namespace/Pod/포트', page)
                save(page.locator('#files'), '07-eks-file-roles',
                     'AWS Inventory / EKS Pod 증거 / NetworkPolicy / 선택 Prefix List 입력 칸', page)
                save(page.locator('#output > section').first, '08-eks-result-summary',
                     'EKS 분석 완료 후 구성 관계와 실제 표시된 진단 요약', page)
                if page.locator('#paths').is_visible():
                    save(page.locator('#paths'), '09-eks-policy-path',
                         'AWS SG·NACL·라우팅과 Kubernetes NetworkPolicy의 실제 검사 경로', page)
                receipt['checks'].append({'name':'document_section_9_2_eks','status':'PASS','http':200,
                                           'displayed_summary':page.locator('#summary').inner_text()})
            except Exception as exc:
                errors.append({'stage':'eks','type':type(exc).__name__,'message':str(exc)[:500]})

            try:
                page.set_viewport_size({'width':1100,'height':1000})
                response = page.goto(base+'/', wait_until='networkidle')
                if response.status != 200:
                    raise RuntimeError('Trace page HTTP was not 200')
                page.locator('#packet-trace-tab').click()
                for flag in ['complete_config','complete_nacl_config','complete_routing_config','assume_direct_private','assume_tracked_response']:
                    page.locator('#live-'+flag).check()
                page.locator('#live-dport').fill('5432')
                with page.expect_response(lambda r: r.request.method == 'POST' and urllib.parse.urlsplit(r.url).path.startswith('/api/'), timeout=90000) as received:
                    page.locator('#live-run').click()
                if received.value.status != 200:
                    raise RuntimeError('Trace analysis HTTP '+str(received.value.status))
                page.locator('#live-status').filter(has_text='BLOCKED').wait_for(timeout=90000)
                save(page.locator('#live-analysis'), '10-trace-input-1100',
                     '1100px 실제 viewport: 출발지·목적지·포트와 명시적 가정, 5432 차단 분석 완료', page)
                receipt['checks'].append({'name':'synthetic_trace_5432','status':'PASS','http':200,'verdict':'BLOCKED'})
            except Exception as exc:
                errors.append({'stage':'trace','type':type(exc).__name__,'message':str(exc)[:500]})
            context.close(); context = None
            browser.close(); browser = None
    except Exception as exc:
        errors.append({'stage':'setup','type':type(exc).__name__,'message':str(exc)[:500]})
    finally:
        if server is not None:
            server.terminate()
            try: server.wait(timeout=10)
            except subprocess.TimeoutExpired: server.kill(); server.wait(timeout=5)
        receipt['runtime_files_verified_after'] = verify_runtime()
        receipt['completed_at_utc'] = datetime.now(timezone.utc).isoformat()
        receipt['errors'] = errors
        receipt['status'] = 'PASS' if len(receipt['checks']) == 4 and not errors else 'PARTIAL' if receipt['screenshots'] else 'BLOCKED'
        (out/'capture-receipt.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n')
        print(json.dumps({'status':receipt['status'],'checks':len(receipt['checks']),'screenshots':len(receipt['screenshots']),'errors':errors},ensure_ascii=False))
    return 0 if receipt['status']=='PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
