const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const script=fs.readFileSync(path.join(__dirname,'../frontend/static/iac_service_viewer.html'),'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];const s={module:{exports:{}}};vm.runInNewContext(script,s);const f=s.module.exports;
const context={token:'token',input_identity:'ctx'},hash='a'.repeat(64), common={layer:'PLANNED',complete:false,authorization_status:'UNKNOWN',connectivity_status:'NOT_EVALUATED',runtime_state:'NOT_OBSERVED',inventory_registration:'NOT_PERFORMED'};
function result(op='EVALUATE'){return {...common,schema:'cloudpath-iac-managed-service-web-v1',mode:'PLAN',operation:op,source_identity:'sha256-managed-service-source-v1:'+hash,request_identity:'sha256-managed-service-request-v1:'+hash,evaluation:{...common,schema:'cloudpath-iac-managed-service-request-v1',kind:'ALB_RULE',status:'FORWARD_CONFIGURATION_CANDIDATE',address:'aws_lb_listener.a',reason:'ASSERTED_RULE_SET_ONLY'},candidates:{ALB_RULE:['aws_lb_listener.a'],S3_POLICY:[]}};}
test('context binding',()=>{assert.equal(f.sameContext(context,context),true);assert.equal(f.sameContext(context,{...context,input_identity:'new'}),false);assert.equal(f.sameContext(context,{...context,token:'new'}),false);});
test('bounded file modes',()=>{f.validateFiles('PLAN',[{name:'p.json',size:5}]);f.validateFiles('HCL_ROOT',[{name:'a.tf',size:10},{name:'b.tf',size:1}]);for(const a of [[],[{name:'x.tf',size:1}],[{name:'p.json',size:5*1024*1024+1}],[{name:'p.json',size:1},{name:'q.json',size:1}]])assert.throws(()=>f.validateFiles('PLAN',a));});
test('ALB explicit completeness remains false',()=>{const r=JSON.parse(f.makeRequest('ALB_RULE',' aws_lb_listener.a ',{host:'a.example',path:'/',complete:false}));assert.equal(r.complete_rules,false);assert.equal(r.address,'aws_lb_listener.a');assert.throws(()=>f.makeRequest('ALB_RULE','',{host:'a',path:'/'}));});
test('raw policy request duplicate keys preserved for server',()=>{const r=f.makeRequest('S3_POLICY','aws_s3_bucket_policy.a',{request:'{"a":1,"a":2}'});assert.match(r,/"a":1,"a":2/);assert.throws(()=>f.makeRequest('S3_POLICY','a',{request:''}));});
test('candidate response fails on duplicates and false authority',()=>{const o=result('DISCOVER');assert.equal(f.guard(o,'PLAN','DISCOVER','ALB_RULE')[0],'aws_lb_listener.a');assert.throws(()=>f.guard({...o,authorization_status:'ALLOW'},'PLAN','DISCOVER','ALB_RULE'));o.candidates.ALB_RULE.push(o.candidates.ALB_RULE[0]);assert.throws(()=>f.guard(o,'PLAN','DISCOVER','ALB_RULE'));});
test('evaluation guard rejects claimed observed state and complete result',()=>{const o=result();assert.equal(f.guard(o,'PLAN','EVALUATE','ALB_RULE').status,'FORWARD_CONFIGURATION_CANDIDATE');for(const [k,v] of [['authorization_status','ALLOW'],['runtime_state','OBSERVED'],['complete',true],['connectivity_status','REACHABLE']])assert.throws(()=>f.guard({...o,evaluation:{...o.evaluation,[k]:v}},'PLAN','EVALUATE','ALB_RULE'));});
function harness({hold=false,changed=false,op='EVALUATE'}={}){const nodes=new Map();function node(id){if(!nodes.has(id))nodes.set(id,{value:'',checked:false,files:[],options:[],hidden:false,disabled:false,children:[],textContent:'',className:'',listeners:{},addEventListener(k,v){this.listeners[k]=v;},replaceChildren(){this.children=[];},append(v){this.children.push(v);}});return nodes.get(id);}node('mode').value='PLAN';node('kind').value='ALB_RULE';let release;const calls=[];const sandbox={module:{exports:{}},document:{getElementById:node,createElement:()=>({})},btoa:()=> 'eA==',fetch:async(url,opts)=>{calls.push([url,opts]);if(url==='/api/context')return {ok:true,json:async()=>changed&&calls.length>1?{...context,input_identity:'changed'}:context};if(hold)await new Promise(r=>release=r);return {ok:true,json:async()=>result(op)};}};vm.runInNewContext(script,sandbox);node('files').files=[{name:'a.json',size:1,arrayBuffer:async()=>new Uint8Array([1]).buffer}];node('address').value='aws_lb_listener.a';node('host').value='a.example';node('path').value='/';return {node,calls,release:()=>release()};}
test('discovery fills options without selecting or evaluating',async()=>{const h=harness({op:'DISCOVER'});h.node('address').value='';await h.node('discover').onclick();assert.equal(h.node('addresses').children[0].value,'aws_lb_listener.a');assert.equal(h.node('address').value,'');assert.equal(h.node('output').hidden,true);assert.equal(JSON.parse(h.calls[1][1].body).request_json,undefined);});
test('changed context prevents display',async()=>{const h=harness({changed:true});await h.node('run').onclick();assert.equal(h.node('output').hidden,true);assert.match(h.node('message').textContent,/변경/);});
test('stale response discarded after edit',async()=>{const h=harness({hold:true});const p=h.node('run').onclick();for(let i=0;i<30&&h.calls.length<2;i++)await Promise.resolve();assert.equal(h.calls.length,2);h.node('address').listeners.input();h.release();await p;assert.equal(h.node('output').hidden,true);assert.equal(h.node('run').disabled,false);});
test('successful display and edit invalidation',async()=>{const h=harness();await h.node('run').onclick();assert.equal(h.node('output').hidden,false);h.node('host').listeners.input();assert.equal(h.node('output').hidden,true);assert.equal(h.node('details').textContent,'');});
test('segment example never asserts completeness or tracked state',()=>{for(const k of ['ALB_BACKEND','RDS_DIRECT']){const q=f.segmentExample(k);assert.equal(q.kind,k);assert.equal(Object.values(q.assumptions).every(x=>x===false),true);if(k==='ALB_BACKEND')assert.equal(q.alb_request.complete_rules,false);const raw=JSON.stringify(q);assert.equal(f.makeRequest(k,'',{request:raw}),raw);assert.throws(()=>f.makeRequest(k,'',{request:'{"kind":"OTHER"}'}));}});
test('segment guard preserves hypothetical boundary',()=>{const o={...result(),mode:'HCL_ROOT',operation:'SEGMENT',layer:'HYPOTHETICAL',evaluation:{...common,schema:'cloudpath-iac-service-segment-v1',kind:'ALB_BACKEND',layer:'HYPOTHETICAL',placement_basis:'EXPLICIT_HYPOTHESIS_NOT_ASSIGNED',status:'SEGMENT_EVALUATED',segment_prediction:'BLOCKED',request_steps:[],response_steps:[]}};assert.equal(f.guard(o,'HCL_ROOT','SEGMENT','ALB_BACKEND').segment_prediction,'BLOCKED');for(const [k,v] of [['connectivity_status','REACHABLE'],['layer','PLANNED'],['complete',true],['authorization_status','ALLOW'],['runtime_state','OBSERVED'],['placement_basis','ASSIGNED']])assert.throws(()=>f.guard({...o,evaluation:{...o.evaluation,[k]:v}},'HCL_ROOT','SEGMENT','ALB_BACKEND'));assert.throws(()=>f.guard({...o,mode:'PLAN'},'PLAN','SEGMENT','ALB_BACKEND'));});
test('EKS example preserves explicit association and raw JSON',()=>{const q=f.eksExample();assert.equal(q.assume_cluster_association,false);assert.equal(q.kind,'EKS_WORKLOAD');const raw=JSON.stringify(q);assert.equal(f.makeRequest('EKS_WORKLOAD','',{request:raw}),raw);assert.throws(()=>f.makeRequest('EKS_WORKLOAD','',{request:'{"kind":"OTHER"}'}));});
test('EKS guard never accepts observed registration or runtime state',()=>{const o={...result(),mode:'HCL_ROOT',operation:'EKS_WORKLOAD',layer:'HYPOTHETICAL',evaluation:{...common,schema:'cloudpath-iac-eks-workload-v1',kind:'EKS_WORKLOAD',layer:'HYPOTHETICAL',association_basis:'EXPLICIT_HYPOTHESIS_NOT_OBSERVED',endpoint_registration:'NOT_OBSERVED',status:'WORKLOAD_BINDING_CANDIDATES',candidates:[{workload_index:0,kind:'Pod',target_port:8080}],unresolved_workload_count:0}};assert.equal(f.guard(o,'HCL_ROOT','EKS_WORKLOAD','EKS_WORKLOAD').candidates[0].target_port,8080);for(const [k,v] of [['endpoint_registration','OBSERVED'],['runtime_state','OBSERVED'],['complete',true],['authorization_status','ALLOW'],['connectivity_status','REACHABLE']])assert.throws(()=>f.guard({...o,evaluation:{...o.evaluation,[k]:v}},'HCL_ROOT','EKS_WORKLOAD','EKS_WORKLOAD'));assert.throws(()=>f.guard({...o,mode:'PLAN'},'PLAN','EKS_WORKLOAD','EKS_WORKLOAD'));});
test('EKS policy example requires all explicit hypotheses',()=>{const q=f.eksPolicyExample();assert.equal(Object.values(q.assumptions).every(v=>v===false),true);assert.equal(f.makeRequest('EKS_POLICY','',{request:JSON.stringify(q)}),JSON.stringify(q));});
test('EKS policy guard enforces directional aggregation and hypothetical boundary',()=>{const o={...result(),mode:'HCL_ROOT',operation:'EKS_POLICY',layer:'HYPOTHETICAL',evaluation:{...common,schema:'cloudpath-iac-eks-policy-v1',kind:'EKS_POLICY',layer:'HYPOTHETICAL',enforcement:'NOT_OBSERVED',status:'POLICY_DECLARATIONS_EVALUATED',policy_prediction:'BLOCKED',directions:['Egress','Ingress'].map((direction,i)=>({direction,status:i?'BLOCKED':'ALLOW_CANDIDATE',reason:'test',selected_count:1,matching_rule_count:0,unresolved_rule_count:0}))}};assert.equal(f.guard(o,'HCL_ROOT','EKS_POLICY','EKS_POLICY').policy_prediction,'BLOCKED');for(const [k,v] of [['policy_prediction','ALLOW_CANDIDATE'],['enforcement','OBSERVED'],['connectivity_status','REACHABLE'],['directions',[]],['complete',true]])assert.throws(()=>f.guard({...o,evaluation:{...o.evaluation,[k]:v}},'HCL_ROOT','EKS_POLICY','EKS_POLICY'));});
test('EKS controller candidate guard accepts supported apps controllers only',()=>{const o={...result(),mode:'HCL_ROOT',operation:'EKS_WORKLOAD',layer:'HYPOTHETICAL',evaluation:{...common,schema:'cloudpath-iac-eks-workload-v1',kind:'EKS_WORKLOAD',layer:'HYPOTHETICAL',association_basis:'EXPLICIT_HYPOTHESIS_NOT_OBSERVED',endpoint_registration:'NOT_OBSERVED',status:'WORKLOAD_BINDING_CANDIDATES',candidates:[{workload_index:0,kind:'StatefulSet',target_port:8080},{workload_index:1,kind:'DaemonSet',target_port:8080}],unresolved_workload_count:0}};assert.equal(f.guard(o,'HCL_ROOT','EKS_WORKLOAD','EKS_WORKLOAD').candidates.length,2);o.evaluation.candidates[0].kind='Job';assert.throws(()=>f.guard(o,'HCL_ROOT','EKS_WORKLOAD','EKS_WORKLOAD'));});
test('EKS service binding guard preserves declared-only scope',()=>{const binding={status:'DECLARED_PORT_MATCH_CANDIDATE',service_port:80,target_port:8080,translation_status:'NOT_EVALUATED',endpoint_registration:'NOT_OBSERVED'};const o={...result(),mode:'HCL_ROOT',operation:'EKS_POLICY',layer:'HYPOTHETICAL',evaluation:{...common,schema:'cloudpath-iac-eks-policy-v1',kind:'EKS_POLICY',layer:'HYPOTHETICAL',enforcement:'NOT_OBSERVED',status:'POLICY_DECLARATIONS_EVALUATED',policy_prediction:'ALLOW_CANDIDATE',reason:'HYPOTHETICAL_SERVICE_BOUND_POD_POLICY_ONLY',service_binding:binding,directions:['Egress','Ingress'].map(direction=>({direction,status:'ALLOW_CANDIDATE',reason:'test',selected_count:0,matching_rule_count:0,unresolved_rule_count:0}))}};assert.equal(f.guard(o,'HCL_ROOT','EKS_POLICY','EKS_POLICY').service_binding.target_port,8080);for(const [k,v] of [['translation_status','TRANSLATED'],['endpoint_registration','OBSERVED'],['target_port',0],['service_port',true],['extra','unexpected']])assert.throws(()=>f.guard({...o,evaluation:{...o.evaluation,service_binding:{...binding,[k]:v}}},'HCL_ROOT','EKS_POLICY','EKS_POLICY'));const {service_binding,...missing}=o.evaluation;assert.throws(()=>f.guard({...o,evaluation:missing},'HCL_ROOT','EKS_POLICY','EKS_POLICY'));});

test('module ZIP accepts one bounded archive and a selected source path', () => {
  const zip = {name:'local-project.zip', size:10};
  f.validateFiles('HCL_PROJECT', [zip]);
  for (const files of [[zip,zip], [{...zip,size:5*1024*1024+1}], [{...zip,name:'main.tf'}]]) {
    assert.throws(() => f.validateFiles('HCL_PROJECT', files));
  }
  assert.deepEqual({...f.projectFields('HCL_PROJECT',' project ',' project/scope.tfvars ')},
    {root:'project',tfvars:'project/scope.tfvars'});
  assert.deepEqual({...f.projectFields('HCL_ROOT','project','project/scope.tfvars ')}, {});
  assert.throws(() => f.projectFields('HCL_PROJECT','', ''));
});

test('module ZIP offers network segments with qualified example addresses', () => {
  for (const kind of ['ALB_BACKEND','ALB_BACKENDS','RDS_DIRECT']) {
    assert.equal(f.supportsKind('HCL_PROJECT',kind), true);
    const q = f.segmentExample(kind,'HCL_PROJECT');
    assert.match(q.source.address, /^module\./);
    assert.match(q.source.subnet, /^module\./);
    assert.equal(Object.values(q.assumptions).every(value => value===false), true);
  }
  assert.equal(f.supportsKind('HCL_PROJECT','ALB_RULE'), false);
});

test('module ZIP preserves the response source and authority guards', () => {
  const mode='HCL_PROJECT', kind='RDS_DIRECT', op='SEGMENT';
  const evaluation={...common,schema:'cloudpath-iac-service-segment-v1',kind,layer:'HYPOTHETICAL',
    placement_basis:'EXPLICIT_HYPOTHESIS_NOT_ASSIGNED',status:'UNKNOWN',segment_prediction:'UNKNOWN',
    request_steps:[],response_steps:[]};
  const response={...result(),mode,operation:op,layer:'HYPOTHETICAL',evaluation};
  assert.equal(f.guard(response,mode,op,kind).status,'UNKNOWN');
  assert.throws(() => f.guard({...response,mode:'HCL_ROOT'},mode,op,kind));
  assert.throws(() => f.guard({...response,evaluation:{...evaluation,segment_prediction:'REACHABLE'}},mode,op,kind));
  assert.throws(() => f.guard({...response,evaluation:{...evaluation,runtime_state:'OBSERVED'}},mode,op,kind));
});

test('module policy ZIP keeps EKS example associations explicit', () => {
  const workload=f.eksExample('HCL_PROJECT'), policy=f.eksPolicyExample('HCL_PROJECT');
  assert.match(workload.address,/^module\.platform\./);
  assert.match(policy.address,/^module\.platform\./);
  assert.equal(workload.assume_cluster_association,false);
  assert.equal(Object.values(policy.assumptions).some(Boolean),false);
  for(const kind of ['EKS_WORKLOAD','EKS_POLICY','S3_POLICY','S3_POLICY_PAIR']){
    assert.equal(f.supportsKind('HCL_PROJECT',kind),true);
  }
});

test('module policy ZIP returns only supported discovery choices', () => {
  const mode='HCL_PROJECT';
  const o={...result('DISCOVER'),mode,candidates:{ALB_RULE:[],S3_POLICY:['module.net.aws_vpc_endpoint.s3']}};
  assert.equal(f.guard(o,mode,'DISCOVER','S3_POLICY_PAIR')[0],'module.net.aws_vpc_endpoint.s3');
  assert.throws(()=>f.guard(o,mode,'DISCOVER','ALB_RULE'));
});

test('module policy ZIP guards EKS policy and S3 documents against authority upgrades', () => {
  const mode='HCL_PROJECT';
  const ek={...result(),mode,operation:'EKS_POLICY',layer:'HYPOTHETICAL',evaluation:{...common,
    schema:'cloudpath-iac-eks-policy-v1',kind:'EKS_POLICY',layer:'HYPOTHETICAL',enforcement:'NOT_OBSERVED',
    status:'UNKNOWN',policy_prediction:'UNKNOWN',directions:[]}};
  assert.equal(f.guard(ek,mode,'EKS_POLICY','EKS_POLICY').policy_prediction,'UNKNOWN');
  assert.throws(()=>f.guard({...ek,evaluation:{...ek.evaluation,enforcement:'OBSERVED'}},mode,'EKS_POLICY','EKS_POLICY'));
  const s3={...result(),mode,evaluation:{...common,schema:'cloudpath-iac-managed-service-request-v1',
    kind:'S3_POLICY_PAIR',reason:'INPUT_CONTEXT_INCOMPLETE',status:'UNKNOWN',address:null,bucket_policy:null,
    pair_context:'UNCONFIRMED',document_pair_status:'UNKNOWN',layers:{}}};
  assert.equal(f.guard(s3,mode,'EVALUATE','S3_POLICY_PAIR').document_pair_status,'UNKNOWN');
  assert.throws(()=>f.guard({...s3,evaluation:{...s3.evaluation,authorization_status:'ALLOW'}},mode,'EVALUATE','S3_POLICY_PAIR'));
});

test('dynamic project inputs display fixed diagnostic codes', () => {
  const out = {project_context_issues:['DYNAMIC_BLOCK_UNRESOLVED','PROVIDER_DATA_EVIDENCE_REQUIRED']};
  const notes = f.projectContextMessages(out,'HCL_PROJECT');
  assert.match(notes[0],/dynamic/);
  assert.match(notes[1],/Plan/);
  assert.deepEqual([...f.projectContextMessages({},'HCL_PROJECT')],[]);
  assert.throws(()=>f.projectContextMessages(out,'PLAN'));
});

test('dynamic project diagnostics reject duplicate codes and untrusted text', () => {
  for(const issues of [[],['DYNAMIC_BLOCK_UNRESOLVED','DYNAMIC_BLOCK_UNRESOLVED'],['raw-value'],['__proto__'],['constructor'],{},[true]]){
    assert.throws(()=>f.projectContextMessages({project_context_issues:issues},'HCL_PROJECT'));
  }
});

test('dynamic project diagnostics reject resolved results with unresolved requirements', () => {
  const mode='HCL_PROJECT';
  const out={...result('DISCOVER'),mode,project_context_issues:['S3_ENDPOINT_REGION_CONFLICT'],
    candidates:{ALB_RULE:[],S3_POLICY:['module.net.aws_vpc_endpoint.s3']}};
  assert.throws(()=>f.guard(out,mode,'DISCOVER','S3_POLICY_PAIR'));
  assert.equal(f.guard({...out,candidates:{ALB_RULE:[],S3_POLICY:[]}},mode,'DISCOVER','S3_POLICY_PAIR').length,0);
  const evaluated={...result(),mode,project_context_issues:out.project_context_issues,
    evaluation:{...result().evaluation,kind:'S3_POLICY',status:'DOCUMENT_EVALUATED'}};
  assert.throws(()=>f.guard(evaluated,mode,'EVALUATE','S3_POLICY'));
});
