"""Local static joins only. No network, authentication, policy decisions or evidence writes."""
import base64
import hashlib
import re
from ipaddress import IPv4Address
from . import load_balancer_evidence as lb, ecs_task_evidence as task, rds_evidence as rds
from . import iam_inventory as iam
from .iam_web import analyze_iam_upload
from .workload_web import analyze_workload_upload
from .rds_web import analyze_rds_upload
from .peering_evidence import trace_direct_peering, _timestamp
from .local_exports import normalize, rows, encode, entry, stamp, MAX_BYTES, _read

def need(test, code='FIELD_OR_SCOPE_MISMATCH'):
    if not test:
        raise ValueError(code)

def fields(obj, keys):
    need(type(obj) is dict)
    return {k:obj[k] for k in keys.split() if k in obj}

def batch(blobs, expected):
    need(len(blobs)==len(expected),'WRONG_EXPORT_COUNT')
    result={}
    for data in blobs:
        d=_read(data)
        need(len(d)==1,'UNEXPECTED_FIELD_OR_MORE_PAGES')
        k,x=next(iter(d.items()))
        need(k in expected and k not in result,'MISSING_OR_DUPLICATE_GROUP')
        result[k]=rows(x)
    return result

def inventory(blobs,scope):
    files=[entry(str(i)+'.json',b) for i,b in enumerate(blobs)]
    converted,proof=normalize(files,scope)
    return base64.b64decode(converted['inventory']['content_base64'],validate=True),proof

def elb(blobs,scope,at):
    d=batch(blobs,{'LoadBalancers','Listeners','TargetGroups'})
    account,region=scope['account'],scope['region']
    need(len(d['LoadBalancers'])==1,'ONE_LB_REQUIRED')
    parent=d['LoadBalancers'][0]['LoadBalancerArn']
    for group,key,kind in [('LoadBalancers','LoadBalancerArn','loadbalancer'),
                            ('Listeners','ListenerArn','listener'),('TargetGroups','TargetGroupArn','targetgroup')]:
        for obj in d[group]:
            need(lb._arn(obj[key],kind)[:2]==(region,account))
            if kind=='listener':
                need(obj['LoadBalancerArn']==parent)
            else:
                need(obj['VpcId']==scope['vpc'])
    obj=d['LoadBalancers'][0]
    main=fields(obj,'LoadBalancerArn Type Scheme VpcId IpAddressType')
    main['State']=fields(obj['State'],'Code')
    main['AvailabilityZones']=[fields(z,'SubnetId ZoneName') for z in rows(obj['AvailabilityZones'])]
    listeners=[]
    for li in d['Listeners']:
        item=fields(li,'ListenerArn LoadBalancerArn Port Protocol')
        actions=[]
        for ac in rows(li['DefaultActions']):
            x=fields(ac,'Type TargetGroupArn')
            if 'ForwardConfig' in ac:
                x['ForwardConfig']={'TargetGroups':[fields(t,'TargetGroupArn Weight') for t in rows(ac['ForwardConfig']['TargetGroups'])]}
            actions.append(x)
        listeners.append(dict(item,DefaultActions=actions))
    groups=[]
    for group in d['TargetGroups']:
        need(group.get('IpAddressType') in ('ipv4','ipv6'),'UNKNOWN_TARGET_FAMILY')
        groups.append(fields(group,'TargetGroupArn LoadBalancerArns VpcId Protocol TargetType Port IpAddressType'))
    return encode(dict(format=lb.FORMAT,collected_at=at,LoadBalancers=[main],Listeners=listeners,TargetGroups=groups))

def ecs(blobs,scope,at):
    tasks=[];defs=[];seen=set();found=False
    expected=(scope['region'],scope['account'])
    for b in blobs:
        d=_read(b)
        if 'tasks' in d:
            need(not found and set(d)=={'tasks','failures'} and d['failures']==[],'TASK_PAGE_OR_FAILURE')
            found=True
            for t in rows(d['tasks']):
                match=task.TASK_ARN.fullmatch(t['taskArn'])
                need(match and match.groups()[:2]==expected)
                need(t['clusterArn']==t['taskArn'].split(':task/')[0]+':cluster/'+match[3])
                x=fields(t,'taskArn clusterArn taskDefinitionArn lastStatus desiredStatus launchType availabilityZone')
                x['attachments']=[]
                for a in rows(t['attachments']):
                    if a.get('type')!='ElasticNetworkInterface':continue
                    names=set();details=[]
                    for p in rows(a['details']):
                        need(isinstance(p['name'],str) and p['name'] not in names and isinstance(p['value'],str))
                        names.add(p['name'])
                        if p['name'] in ('privateIPv4Address','networkInterfaceId','subnetId'):
                            details.append(fields(p,'name value'))
                    x['attachments'].append(dict(type=a['type'],status=a['status'],details=details))
                tasks.append(x)
        else:
            need(set(d)=={'taskDefinition'},'EXACT_DEFINITION_REQUIRED')
            x=fields(d['taskDefinition'],'taskDefinitionArn networkMode')
            arn=x['taskDefinitionArn'];match=task.DEF_ARN.fullmatch(arn)
            need(match and match.groups()[:2]==expected and arn not in seen)
            seen.add(arn);defs.append(x)
    need(found and tasks and seen=={x['taskDefinitionArn'] for x in tasks},'REVISION_SET_MISMATCH')
    return encode(dict(format=task.FORMAT,collected_at=at,tasks=tasks,taskDefinitions=defs))

def database(blobs,scope,at,identity):
    d=batch(blobs,{'DBInstances','DBClusters','DBSubnetGroups'})
    prefix='arn:aws:rds:'+scope['region']+':'+scope['account']+':'
    def subnet(x):
        need(x['VpcId']==scope['vpc'])
        if 'DBSubnetGroupArn' in x:need(x['DBSubnetGroupArn']==prefix+'subgrp:'+x['DBSubnetGroupName'])
        y=fields(x,'DBSubnetGroupName VpcId SubnetGroupStatus')
        y['Subnets']=[dict(fields(z,'SubnetIdentifier SubnetStatus'),
                           SubnetAvailabilityZone=fields(z['SubnetAvailabilityZone'],'Name')) for z in rows(x['Subnets'])]
        return y
    groups=[subnet(g) for g in d['DBSubnetGroups']]
    def sg(x):
        return [fields(g,'VpcSecurityGroupId Status') for g in rows(x['VpcSecurityGroups'])]
    inst=[];clusters=[]
    for x in d['DBInstances']:
        need(x['DBInstanceArn']==prefix+'db:'+x['DBInstanceIdentifier'])
        item=fields(x,'DBInstanceArn DBInstanceIdentifier DBInstanceStatus DBClusterIdentifier Engine NetworkType PubliclyAccessible AvailabilityZone MultiAZ')
        inst.append(dict(item,DBSubnetGroup=subnet(x['DBSubnetGroup']),Endpoint=fields(x['Endpoint'],'Address Port'),VpcSecurityGroups=sg(x)))
    for x in d['DBClusters']:
        need(x['DBClusterArn']==prefix+'cluster:'+x['DBClusterIdentifier'])
        need(not any(x.get(k) for k in ('GlobalClusterIdentifier','ReplicationSourceIdentifier','ServerlessV2ScalingConfiguration')),'UNSUPPORTED_CLUSTER')
        item=fields(x,'DBClusterArn DBClusterIdentifier Status Engine EngineMode NetworkType DBSubnetGroup Endpoint ReaderEndpoint Port')
        members=[fields(m,'DBInstanceIdentifier IsClusterWriter') for m in rows(x['DBClusterMembers'])]
        clusters.append(dict(item,DBClusterMembers=members,VpcSecurityGroups=sg(x)))
    # Closed only over the submitted reference graph, never over the account.
    need(inst and {i['DBSubnetGroup']['DBSubnetGroupName'] for i in inst}=={g['DBSubnetGroupName'] for g in groups},'SUBNET_GROUP_SET')
    need({i['DBClusterIdentifier'] for i in inst if i.get('DBClusterIdentifier')}=={c['DBClusterIdentifier'] for c in clusters},'CLUSTER_SET')
    for c in clusters:
        need({m['DBInstanceIdentifier'] for m in c['DBClusterMembers']}=={i['DBInstanceIdentifier'] for i in inst if i.get('DBClusterIdentifier')==c['DBClusterIdentifier']},'MEMBER_SET')
    return encode(dict(format=rds.FORMAT,collected_at=at,inventory_identity=identity,region=scope['region'],
                       account_id=scope['account'],complete=True,DBInstances=inst,DBClusters=clusters,DBSubnetGroups=groups))

def peering(blobs,scope,other,at):
    d=batch(blobs,{'VpcPeeringConnections'})
    need(scope['region']==other['region'] and scope['vpc']!=other['vpc'])
    owners={s['vpc']:s['account'] for s in (scope,other)}
    items=[]
    for row in d['VpcPeeringConnections']:
        obj={'VpcPeeringConnectionId':row['VpcPeeringConnectionId'],'Status':fields(row['Status'],'Code')}
        for key in ('RequesterVpcInfo','AccepterVpcInfo'):
            side=fields(row[key],'VpcId Region OwnerId CidrBlock')
            need(side['Region']==scope['region'] and side['OwnerId']==owners[side['VpcId']])
            obj[key]=side
        need(obj['RequesterVpcInfo']['VpcId']!=obj['AccepterVpcInfo']['VpcId'])
        items.append(obj)
    return encode(dict(collected_at=at,VpcPeeringConnections=items))

def identities(blobs,account,at):
    persons=[];seen=set();uids=set()
    for b in blobs:
        d=_read(b)
        if set(d) in ({'User'},{'Role'}):
            singular=next(iter(d))
            d={singular+'s':[d[singular]]}
        keys=set(d)-{'IsTruncated'}
        need(len(keys)==1 and keys<={'Users','Groups','Roles'} and d.get('IsTruncated',False) is False,'IAM_PAGE_OR_TYPE')
        key=next(iter(keys));kind=key[:-1]
        need(key not in seen);seen.add(key)
        for obj in rows(d[key]):
            uid=obj[kind+'Id']
            need(uid and uid not in uids and obj['Arn'].rsplit('/',1)[-1]==obj[kind+'Name'])
            uids.add(uid)
            persons.append(dict(arn=obj['Arn'],kind=kind.upper(),unique_id=uid))
    need(persons)
    return encode(dict(schema=iam.SCHEMA,account_id=account,layer='OBSERVED',source='AWS_SNAPSHOT',
                       registered_at=at,complete={k:False for k in iam.COLLECTIONS},identities=persons,policies=[],attachments=[]))

def analyze(kind, blobs, account, at, *, scope=None, ec2=(), other=None, peer=(), target=None, port=None, source=None, destination=None):
    stamp(at)
    need(re.fullmatch('[0-9]{12}',account))
    allfiles=[*blobs,*ec2,*peer]
    need(0<len(allfiles)<=50 and all(type(x) is bytes for x in allfiles)
         and sum(map(len,allfiles))<=MAX_BYTES,'INPUT_LIMIT')
    need(kind in ('iam','ecs','elb','instance','cluster','peering'))
    need((kind=='elb')==(port is not None))
    need((kind in ('ecs','elb','instance','cluster'))==(target is not None))
    if kind!='peering':need(not peer and other is None and source is None and destination is None)
    report=dict(mode=kind,source='LOCAL_UNAUTHENTICATED',declared_account=account,declared_service_time=at,
                raw_service_sha256=[hashlib.sha256(b).hexdigest() for b in blobs],
                verified_account='UNKNOWN',verified_region='UNKNOWN',verified_time='UNKNOWN',
                page_coverage='UNKNOWN',permissions='NOT_EVALUATED',session='UNKNOWN',live_observation=False,
                scope_limit='Conditional on supplied records only. No account-wide completeness or collection attestation.')
    if kind=='iam':
        need(not ec2 and scope is None)
        raw=identities(blobs,account,at)
        identity=hashlib.sha256(raw).hexdigest()
        answer=analyze_iam_upload(dict(input_identity=identity,files={'inventory':entry('iam.json',raw)},params={'selector':None}),identity)
        model=answer['before']
        report['result']={k:model[k] for k in ('registration_status','base_identity','counts','base_completeness_asserted','effective_completeness','authorization_status')}
        return report
    need(scope['account']==account)
    inv,proof=inventory(ec2,scope)
    report['declared_inventory']=proof
    identity=proof['inventory_identity']
    if kind=='elb':
        raw=elb(blobs,scope,at)
        result=lb.inspect_load_balancer(inv,raw,target,port)
    elif kind=='peering':
        need(str(IPv4Address(source))==source and str(IPv4Address(destination))==destination)
        dest,report['declared_peer']=inventory(peer,other)
        raw=peering(blobs,scope,other,at)
        result=trace_direct_peering(inv,dest,raw,source,destination)
    else:
        if kind=='ecs':
            raw=ecs(blobs,scope,at)
            role,mode,params,handler='ecs','ecs_task',dict(task_id=target),analyze_workload_upload
        else:
            raw=database(blobs,scope,at,identity)
            role,mode,params,handler='rds',kind,dict(identifier=target),analyze_rds_upload
        files={'inventory':entry('inventory.json',inv),role:entry(role+'.json',raw)}
        result=handler(dict(input_identity=identity,files=files,params=params,mode=mode),identity)['result']
    report['result']=result
    return report
