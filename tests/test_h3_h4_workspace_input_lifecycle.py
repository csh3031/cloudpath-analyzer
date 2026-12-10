"""The local workspace discards results and replay state when the input changes."""

import json
from pathlib import Path
import subprocess

import pytest


HTML = Path('frontend/static/path_workspace.html').read_text(encoding='utf-8')
SCRIPT = HTML.split('<script>', 1)[1].split('</script>', 1)[0]
HARNESS = """
const original={
 schema:'cloudpath-path-workspace-v1', input_identity:'source-a', token:'token-a',
 scope_label:'이전 입력', modes:{direct:{label:'분석',params:[],required_files:[],optional_files:[]}},
 resources:[{address:'old-resource'}],
};
const changed={...original,input_identity:'source-b',token:'token-b',scope_label:'새 입력',resources:[{address:'new-resource'}]};
let server=original,hold=null,reads=0,fetchError=false,uploadStatus=200,posts=0,downloads=0,renders=0;
const elements=new Map(), callbacks={};
function element(){
  return {value:'',hidden:false,disabled:false,textContent:'',files:[],children:[],
          classList:{toggle(){}},addEventListener(name,fn){this[name]=fn;},
          replaceChildren(...children){this.children=children;},
          append(...children){this.children.push(...children);},
          querySelectorAll(){return [];},reset(){this.didReset=true;}};
}
const document={getElementById(id){
 if(!elements.has(id))elements.set(id,element());
 return elements.get(id);
},createElement:element,addEventListener(name,fn){callbacks[name]=fn;},visibilityState:'visible'};
const window={addEventListener(name,fn){callbacks[name]=fn;}};
class FileReader{
 readAsDataURL(){this.result='data:application/json;base64,e30=';this.onload();}
}
const response=(status,data)=>({status,ok:status<300,json:async()=>data});
function fetch(path, options){
 if(options.method==='POST'){
   posts++;
   const body=JSON.parse(options.body), header=options.headers['X-CloudPath-Token'];
   if(header!==server.token)return Promise.resolve(response(403,{}));
   if(path==='/api/upload'){
     if(uploadStatus>=400)return Promise.resolve(response(uploadStatus,{error:'구성 파일 오류'}));
     server=changed;
     return Promise.resolve(response(200,{input_identity:server.input_identity,token:server.token}));
   }
   if(hold)return hold;
   return Promise.resolve(response(200,{input_identity:body.input_identity}));
 }
 reads++;
 if(fetchError)return Promise.reject(new Error('컨텍스트 읽기 실패'));
 return Promise.resolve(response(200,server));
}
const pause=()=>new Promise(resolve=>setImmediate(resolve));
const event=(id)=>({preventDefault(){},currentTarget:document.getElementById(id)});
"""
DRIVER = """
async function main(){
 await pause();
 get('mode').value='direct';
 get('resource-evidence').value='old-resource';
 showResult=()=>{renders++;exported={test:true};get('raw-panel').hidden=false;get('raw').textContent='old raw';};
 saveJson=()=>downloads++;
 function oldResult(){
   showResult();
   replay={evidence_sha256:{}};
   get('reset-replay').hidden=false;
   get('files').append(node('input'));
   changeBusy(false);
 }
 function observed(){
  return {reads,posts,downloads,renders,identity:context?.input_identity||null,raw:get('raw').textContent,
          token:context?.token||null,replay:!!replay,exported:!!exported,status:get('context-status').textContent,
          check:get('analysis-status').textContent,reload:get('reload-context').hidden,
          blocked:get('run').disabled,files:get('files').children.length,upload:get('upload-status').textContent,
          resources:get('resource-evidence').children.map(option=>option.value)};
 }
 ACTION
}
main().catch(error=>{console.error(error);process.exitCode=1;});
"""


def run(action):
    execution = subprocess.run(['node', '-e', HARNESS + SCRIPT + DRIVER.replace(' ACTION', action)],
                               capture_output=True, text=True, check=True, timeout=10)
    return json.loads(execution.stdout)


@pytest.mark.parametrize('source_change', [True, False])
def test_tab_return_invalidates_saved_evidence_when_input_or_session_changed(source_change):
    server = 'changed' if source_change else '{...original,token:"token-replaced"}'
    result = run(f"""
oldResult();
server={server};
callbacks.pageshow({{persisted:false}});
await pause();
const kept=observed();
callbacks.visibilitychange();
await pause();
console.log(JSON.stringify({{kept,updated:observed()}}));
""")
    assert result['kept']['exported'] and result['kept']['raw'] == 'old raw'
    updated = result['updated']
    assert updated['identity'] == ('source-b' if source_change else 'source-a')
    assert updated['resources'] == (['new-resource'] if source_change else ['old-resource'])
    assert not updated['exported'] and not updated['replay'] and updated['files'] == 0 and updated['raw'] == ''
    assert not updated['blocked'] and '이전 결과와 시나리오를 지웠습니다' in updated['status']
    assert 'token-' not in updated['status']


def test_late_success_after_other_tab_replacement_never_renders_or_exports():
    result = run("""
let deliver;
hold=new Promise(resolve=>deliver=resolve);
const pending=get('scenario').submit(event('scenario'));
await pause();
server=changed;
deliver(response(200,{input_identity:original.input_identity}));
await pending;
await get('export-scenario').click();
console.log(JSON.stringify(observed()));
""")
    assert result['identity'] == 'source-b'
    assert (result['renders'], result['downloads'], result['posts']) == (0, 0, 1)
    assert not result['exported'] and result['raw'] == ''


def test_late_analysis_is_discarded_after_a_local_parameter_edit():
    result = run("""
let deliver;
hold=new Promise(resolve=>deliver=resolve);
const pending=get('scenario').submit(event('scenario'));
await pause();
get('scenario').input();
deliver(response(200,{input_identity:original.input_identity}));
await pending;
console.log(JSON.stringify(observed()));
""")
    assert result['identity'] == 'source-a'
    assert result['renders'] == 0 and not result['exported']
    assert result['check'] == ''


def test_active_workspace_produces_result_and_checks_context_before_saving():
    result = run("""
await get('scenario').submit(event('scenario'));
await get('export-scenario').click();
console.log(JSON.stringify(observed()));
""")
    assert (result['renders'], result['downloads'], result['reads']) == (1, 1, 3)
    assert result['exported'] and not result['blocked']


def test_old_local_token_rebinds_workspace_without_accepting_a_replay():
    result = run("""
server=changed;
await get('scenario').submit(event('scenario'));
get('import-file').files=[{size:300,text:async()=>JSON.stringify({
 schema:'cloudpath-path-scenario-v1',input_identity:original.input_identity,mode:'direct',params:{},evidence_sha256:{}
})}];
await get('import-file').change(event('import-file'));
console.log(JSON.stringify(observed()));
""")
    assert result['identity'] == 'source-b'
    assert not result['replay'] and result['renders'] == 0 and result['posts'] == 1
    assert '입력 지문 또는 분석 종류가 다릅니다' in result['check']


@pytest.mark.parametrize('replaced', [True, False])
def test_replacement_fetch_failure_disables_old_context_until_explicit_retry(replaced):
    status = 200 if replaced else 400
    result = run(f"""
oldResult();
uploadStatus={status};
fetchError=true;
get('config-files').files=[{{name:'test.tf',size:1}}];
await get('upload').submit(event('upload'));
const first=observed();
fetchError=false;
if(!get('reload-context').hidden)await get('reload-context').click();
console.log(JSON.stringify({{first,retried:observed()}}));
""")
    first, retried = result['first'], result['retried']
    if replaced:
        assert first['identity'] is None and first['blocked'] and not first['reload']
        assert first['resources'] == [] and not first['replay'] and not first['exported']
        assert retried['identity'] == 'source-b' and retried['resources'] == ['new-resource']
    else:
        assert first['identity'] == 'source-a' and first['reload'] and not first['blocked']
        assert first['raw'] == 'old raw' and first['exported'] and first['replay']
        assert retried['identity'] == 'source-a' and '구성 파일 오류' in first['upload']


@pytest.mark.parametrize('scenario_input', ['source-a', 'source-b', None])
def test_import_reports_at_file_picker_while_focus_read_is_pending(scenario_input):
    result = run(f'''
const read=fetch;
let deliver, focusSignal;
fetch=(path,options)=>{{
 if(!deliver){{
   focusSignal=options.signal;
   return new Promise(resolve=>{{deliver=resolve;}});
 }}
 return read(path,options);
}};
callbacks.focus();
const input=get('import-file');
const pickerEnabled=!input.disabled;
const data={{schema:'cloudpath-path-scenario-v1',input_identity:{json.dumps(scenario_input)},
            mode:'direct',params:{{}},evidence_sha256:{{}}}};
input.files=[{{size:300,text:async()=>data.input_identity?JSON.stringify(data):'{{'}}];
await input.change(event('import-file'));
deliver(response(200,changed));
await pause();
const status=get('scenario-import-status');
console.log(JSON.stringify({{...observed(),pickerEnabled,cancelled:focusSignal?.aborted,
  message:status.children[0]?.textContent||status.textContent,emphasized:status.children.length===1,
  reset:input.value===''&&!input.disabled}}));
''')
    assert result['pickerEnabled'] and result['cancelled'] and result['reset']
    assert result['identity'] == 'source-a' and result['posts'] == 0
    if scenario_input == 'source-a':
        assert result['replay'] and '시나리오를 불러왔습니다' in result['message']
        assert not result['emphasized']
    elif scenario_input == 'source-b':
        assert not result['replay'] and result['emphasized']
        assert result['message'] == '※ 저장된 시나리오의 입력 지문 또는 분석 종류가 다릅니다. ※'
    else:
        assert not result['replay'] and '시나리오 JSON을 읽을 수 없습니다' in result['message']
        assert not result['emphasized']


def test_input_changed_during_file_read_reports_rejection_at_file_picker():
    result = run('''
let deliver;
get('import-file').files=[{size:300,text:()=>new Promise(resolve=>{deliver=resolve;})}];
const pending=get('import-file').change(event('import-file'));
server=changed;
deliver(JSON.stringify({schema:'cloudpath-path-scenario-v1',input_identity:original.input_identity,
                        mode:'direct',params:{},evidence_sha256:{}}));
await pending;
console.log(JSON.stringify({...observed(),message:get('scenario-import-status').textContent}));
''')
    assert result['identity'] == 'source-b' and not result['replay'] and result['posts'] == 0
    assert '시나리오를 적용하지 않았습니다' in result['message']
