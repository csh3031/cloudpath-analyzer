"""Offline browser-script probes: cancellation, stale response and input bounds."""
import pytest
from test_h3_h4_workspace_input_lifecycle import run


@pytest.mark.parametrize('kind', ['success', 'error', 'forbidden'])
def test_cancel_pending_post_discards_late_completion(kind):
    final = {'success':'response(200,{input_identity:original.input_identity})', 'error':'response(400,{error:"late error"})', 'forbidden':'response(403,{})'}[kind]
    r=run(f'''
let deliver, seenSignal;
const originalFetch=fetch;
fetch=(path,opts)=>{{if(opts.method==='POST')seenSignal=opts.signal;return originalFetch(path,opts);}};
hold=new Promise(resolve=>deliver=resolve);
const pending=get('scenario').submit(event('scenario'));
await pause();
const offered=!get('cancel-analysis').hidden&&!get('cancel-analysis').disabled;
get('cancel-analysis').click();
const aborted=seenSignal.aborted;
deliver({final});
await pending;
const cancelled=observed();
hold=null;
await get('scenario').submit(event('scenario'));
console.log(JSON.stringify({{offered,aborted,cancelled,retried:observed(),hidden:get('cancel-analysis').hidden}}));
''')
    assert r['offered'] and r['aborted'] and r['hidden']
    assert r['cancelled']['renders']==0 and not r['cancelled']['exported'] and not r['cancelled']['blocked']
    assert '서버 계산은 계속될 수 있습니다' in r['cancelled']['check']
    assert r['retried']['renders']==1 and r['retried']['posts']==2 and not r['retried']['blocked']


def test_cancel_during_file_reader_prevents_post_and_next_file():
    r=run('''
let readsFile=0,aborts=0;
FileReader=class{readAsDataURL(){readsFile++;}abort(){aborts++;this.onabort();}};
get('files').querySelectorAll=()=>[{name:'a',files:[{size:10,name:'a.json'}]},{name:'b',files:[{size:10,name:'b.json'}]}];
const pending=get('scenario').submit(event('scenario'));
await pause();get('cancel-analysis').click();await pending;
console.log(JSON.stringify({readsFile,aborts,state:observed(),hidden:get('cancel-analysis').hidden}));
''')
    assert (r['readsFile'],r['aborts'])==(1,1) and r['hidden']
    assert r['state']['posts']==0 and not r['state']['blocked'] and not r['state']['exported']


def test_cancel_during_response_context_check_cannot_install_late_context():
    r=run('''
let deliver, signal;
const originalFetch=fetch;
fetch=(path,opts)=>{if(opts.method!=='POST'){signal=opts.signal;return new Promise(resolve=>deliver=resolve);}return originalFetch(path,opts);};
const pending=get('scenario').submit(event('scenario'));
await pause();get('cancel-analysis').click();
deliver(response(200,changed));await pending;
console.log(JSON.stringify({aborted:signal.aborted,state:observed()}));
''')
    assert r['aborted'] and r['state']['identity']=='source-a' and r['state']['renders']==0 and not r['state']['exported']


@pytest.mark.parametrize('sizes', [[0],[-1],[None],[1.5],[5242881],[5242880,1]])
def test_file_sizes_fail_before_any_read(sizes):
    import json
    r=run('''
let fileReads=0,message='';
FileReader=class{readAsDataURL(){fileReads++;}};
try{await encodeEntries(SIZES.map((size,i)=>({name:`${i}.json`,file:{size}})));}catch(e){message=e.message;}
console.log(JSON.stringify({fileReads,message,posts}));
'''.replace('SIZES',json.dumps(sizes)))
    assert r['fileReads']==r['posts']==0 and r['message']


def test_exact_file_limit_and_empty_evidence_list():
    r=run('''
let fileReads=0;
FileReader=class{readAsDataURL(){fileReads++;this.result='data:x;base64,e30=';this.onload();}};
const a=await encodeEntries([]), b=await encodeEntries([{file:{size:5242880},name:'x.json'}]);
console.log(JSON.stringify({a,b,fileReads}));
''')
    assert r['a']==[] and r['fileReads']==1 and r['b']==[{'name':'x.json','content_base64':'e30='}]


@pytest.mark.parametrize('text,accepted', [('a',True),('한',True),('한',False),('a',False)])
def test_request_utf8_limit_exact_boundary(text,accepted):
    import json
    r=run('''
let message='',bytes=0;
const ch=CHAR, n=ACCEPTED?MAX_REQUEST_BYTES-8:MAX_REQUEST_BYTES-7;
const width=new TextEncoder().encode(ch).byteLength;
const pad=ch.repeat(Math.floor(n/width))+'a'.repeat(n%width);
const body={x:pad};
bytes=new TextEncoder().encode(JSON.stringify(body)).byteLength;
try{await post('/api/path-workspace',body,context);}catch(e){message=e.message;}
console.log(JSON.stringify({bytes,posts,message}));
'''.replace('CHAR',json.dumps(text)).replace('ACCEPTED','true' if accepted else 'false'))
    assert r['bytes']==8388608+(not accepted) and r['posts']==int(accepted)
    assert (not r['message'])==accepted


def test_stage_prefixed_direction_localized_and_unknown_preserved():
    r=run('''
context.labels={ENDPOINT_SCOPE:'출발지와 목적지 소속'};
console.log(JSON.stringify({request:stage('request:ENDPOINT_SCOPE'),response:stage('response:ENDPOINT_SCOPE'),unknown:stage('request:OTHER')}));
''')
    assert r=={'request':'요청 · 출발지와 목적지 소속','response':'응답 · 출발지와 목적지 소속','unknown':'request:OTHER'}
