"""Bounded, local root-module input snapshot. Never run Terraform or read referenced files."""
import base64
import binascii
import re
import hashlib
import io
import stat
import zipfile
import zlib
from pathlib import PurePosixPath

MAX_FILES = 50
MAX_BYTES = 5 * 1024 * 1024
MAX_RESOURCES = 300
MAX_BODY = 8 * 1024 * 1024


def validate_files(files, *, allow_plan=False, allow_tfvars=False):
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError('Select 1..50 root .tf files')
    seen, result, total = set(), [], 0
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {'name', 'content_base64'}:
            raise ValueError('Invalid file entry')
        name, content = entry['name'], entry['content_base64']
        if (not isinstance(name, str) or not 1 <= len(name) <= 180 or not (name.endswith('.tf') or (allow_tfvars and name.endswith('.tfvars')) or (allow_plan and name.endswith('.json')))
                or '/' in name or '\\' in name or ':' in name or any(ord(c)<32 or ord(c)==127 for c in name)):
            raise ValueError('Only root .tf filenames, optional explicit .tfvars or one Plan .json accepted; no paths')
        if name.casefold() in seen:
            raise ValueError('Duplicate filename')
        seen.add(name.casefold())
        if name.lower() == 'override.tf' or name.lower().endswith('_override.tf'):
            raise ValueError('Terraform override files are not supported')
        if not isinstance(content, str) or len(content) > (MAX_BYTES+2)//3*4:
            raise ValueError('Invalid file content or size limit')
        try:
            raw = base64.b64decode(content, validate=True)
            raw.decode('utf-8')
        except (binascii.Error, UnicodeError) as exc:
            raise ValueError('Invalid base64 or UTF-8') from exc
        total += len(raw)
        if total > MAX_BYTES:
            raise ValueError('Total file size exceeds 5 MiB')
        result.append((name, raw))
    if allow_plan and any(n.endswith('.json') for n,_ in result) and len(result)!=1:
        raise ValueError('Select exactly one Plan JSON, without .tf files')
    if allow_tfvars and not any(n.endswith('.json') for n, _ in result):
        if not any(n.endswith('.tf') for n, _ in result) or sum(n.endswith('.tfvars') for n, _ in result) > 1:
            raise ValueError('Select root .tf files and at most one explicit .tfvars file')
    return result


def root_provider_scope_issues(documents):
    """Bound root provider context without inspecting or exporting credentials.

    A literal default AWS configuration is a declared context, not proof of
    account/region identity. Any unmodeled provider context retains restriction.
    """
    from backend.iac.terraform_parser import clean_value
    issues = set(); blocks = []; seen_requirements = set()
    for doc in documents:
        providers = doc.get('provider', [])
        if type(providers) is not list:
            issues.add('Unmodeled root provider configuration'); continue
        blocks.extend(providers)
        settings = doc.get('terraform', [])
        if type(settings) is not list:
            issues.add('Unmodeled root provider requirements'); continue
        for config in settings:
            if type(config) is not dict:
                issues.add('Unmodeled root provider requirements'); continue
            requirements = config.get('required_providers', [])
            if type(requirements) is not list:
                issues.add('Unmodeled root provider requirements'); continue
            for group in requirements:
                if type(group) is not dict:
                    issues.add('Unmodeled root provider requirements'); continue
                for raw, spec in group.items():
                    if raw == '__is_block__': continue
                    name = clean_value(raw)
                    if name in seen_requirements or name != 'aws' or type(spec) is not dict or set(spec)-{'source','version','__is_block__'} or clean_value(spec.get('source')) not in ('hashicorp/aws','registry.terraform.io/hashicorp/aws'):
                        issues.add('Unmodeled root provider requirements')
                    seen_requirements.add(name)
    if len(blocks) > 1:
        issues.add('Unmodeled root provider configuration')
    for block in blocks:
        if type(block) is not dict:
            issues.add('Unmodeled root provider configuration'); continue
        body = {clean_value(k):v for k,v in block.items() if k!='__is_block__'}
        aws = body.get('aws')
        if len(body)!=1 or len(body)!=sum(k!='__is_block__' for k in block) or type(aws) is not dict or set(aws)-{'region','__is_block__'} or ('region' in aws and not (type(aws['region']) is str and re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',clean_value(aws['region']),re.ASCII))):
            issues.add('Unmodeled root provider configuration')
    return sorted(issues)


def inspect_document(doc, *, indexed=False):
    """Conservative gate: show partial graphs, prohibit session verdicts for unresolved expansion."""
    from backend.iac.resource_address import parse_reference
    reasons = set()
    for key in ('module', 'data', 'moved', 'removed', 'import', 'ephemeral'):
        if doc.get(key):
            reasons.add(f'Unsupported root block: {key}')
    def walk(v):
        if isinstance(v, dict):
            for key, child in v.items():
                if str(key).strip('"') in ('count', 'for_each', 'dynamic'):
                    reasons.add('Unexpanded count / for_each / dynamic block')
                if '${' in str(key) or '%{' in str(key):
                    reasons.add('Unresolved Terraform expression in map key')
                walk(child)
        elif isinstance(v, list):
            for x in v: walk(x)
        elif isinstance(v, str) and ('${' in v or '%{' in v):
            # Indexed references are enabled only for a qualified expanded Root.
            if not (parse_reference(v.strip('"'), wrapped_only=True, aws_only=True) if indexed else re.fullmatch(r'\$\{\s*aws_[A-Za-z0-9_]+\.[\w-]+(?:\.[\w-]+)*\s*\}', v.strip('"'))):
                reasons.add('Unresolved Terraform expression (variables, locals, functions or indexed references)')
    for block in doc.get('module', []):
        if isinstance(block, dict):
            for spec in block.values():
                source = spec.get('source') if isinstance(spec, dict) else None
                if isinstance(source, str):
                    source = source.strip('"')
                if not isinstance(source, str) or not source.startswith(('./', '../')):
                    reasons.add('Remote or non-local Module is unsupported in V1; no download')
    walk(doc.get('resource', []))
    return sorted(reasons)


def _indexed_direct_eligible(resources, *, declared_egress=False):
    """Permit only the tested direct network model, not all expanded HCL.

    The session engine still evaluates policies/route/response and may return
    UNKNOWN; this gate only establishes explicit endpoint identity and scope.
    """
    from backend.analyzer.forwarding_analyzer import _endpoint, _ip, _subnet
    from backend.iac.resource_address import parse_reference, resource_kind
    index = {r.id: r for r in resources}
    allowed = {'aws_vpc','aws_subnet','aws_instance','aws_network_interface',
               'aws_security_group','aws_security_group_rule','aws_vpc_security_group_ingress_rule',
               'aws_vpc_security_group_egress_rule','aws_network_acl','aws_default_network_acl',
               'aws_network_acl_rule','aws_network_acl_association','aws_route_table',
               'aws_default_route_table','aws_main_route_table_association','aws_route_table_association','aws_route'}
    if declared_egress:
        allowed.update({'aws_internet_gateway', 'aws_nat_gateway', 'aws_eip'})
    # All references in the qualified input must point to existing exact IDs;
    # do not accept an indexed attribute expression as an ID if not .id (or
    # the explicitly supported default table/ACL attributes).
    def valid_refs(value):
        if isinstance(value, dict): return all(valid_refs(v) for v in value.values())
        if isinstance(value, list): return all(valid_refs(v) for v in value)
        if isinstance(value, str) and ('${' in value or '%{' in value):
            return any(parse_reference(value, attribute=attr, wrapped_only=True, aws_only=True) in index
                       for attr in ('id','default_route_table_id','default_network_acl_id'))
        return True
    ownership = set()
    endpoints = set()
    for r in resources:
        typ = resource_kind(r.id)
        if typ not in allowed or not valid_refs(r.attributes): return False
        if typ == 'aws_subnet' and not _subnet(index, r.id): return False
        if typ not in ('aws_instance','aws_network_interface'): continue
        a = r.attributes
        vals = a.get('private_ips', [])
        if not isinstance(vals, list): return False
        vals = list(vals) + ([a['private_ip']] if 'private_ip' in a else [])
        if not vals: return False
        for raw in set(str(v) for v in vals):
            ip = _ip(raw)
            ctx = _endpoint(index, r.id, ip)
            if not ctx: return False
            key = (ctx[2].id, str(ip))
            if key in ownership: return False
            ownership.add(key)
        endpoints.add(r.id)
    return len(endpoints) >= (1 if declared_egress else 2)


def _module_direct_eligible(resources, *, declared_egress=False):
    """Additional closed-world qualification for bounded local Module inputs.

    Not Terraform validation: policy verdicts still require explicit user
    assumptions; unsupported route targets remain UNKNOWN in the engine.
    """
    from backend.iac.resource_address import resource_kind, parse_reference
    from backend.iac.terraform_parser import RESOURCE_CATEGORIES
    from backend.analyzer.forwarding_analyzer import _subnet, _net
    if not _indexed_direct_eligible(resources, declared_egress=declared_egress):
        return False
    def clean_structure(v):
        if isinstance(v,dict):
            return all(k not in ('count','for_each','dynamic') and '${' not in str(k) and '%{' not in str(k) and clean_structure(x) for k,x in v.items())
        if isinstance(v,list): return all(clean_structure(x) for x in v)
        return True
    if not all(clean_structure(r.attributes) for r in resources): return False
    idx = {r.id:r for r in resources}
    if len(idx) != len(resources): return False
    kinds = {rid:resource_kind(rid) for rid in idx}
    def target(value, allowed, attr='id'):
        rid = parse_reference(value, attribute=attr, wrapped_only=True, aws_only=True)
        return rid if kinds.get(rid) in allowed else None
    vpcs = {'aws_vpc'}; subs = {'aws_subnet'}; groups = {'aws_security_group'}
    acls = {'aws_network_acl','aws_default_network_acl'}
    tables = {'aws_route_table','aws_default_route_table'}
    owners, subnet_nets = {}, {}
    for r in resources:
        k,a = kinds[r.id],r.attributes
        expected = RESOURCE_CATEGORIES.get(k, ('unknown', k))
        local_address = f'{k}.{r.name}'
        if (r.provider != 'aws' or (r.type,r.resource_type) != expected
                or not (r.id == local_address or r.id.endswith('.' + local_address))):
            return False
        if any(x in a for x in ('provider','region','count','for_each','dynamic','lifecycle','depends_on','provisioner','connection')):
            return False
        if any(a.get(x) not in (None,False,'',[]) for x in ('ipv6_cidr_block','ipv6_cidr_blocks','assign_generated_ipv6_cidr_block','ipv6_addresses','ipv6_address_count','secondary_private_ips','private_ips_count','ipv4_ipam_pool_id','ipv4_netmask_length','ipv6_ipam_pool_id')):
            return False
        if k == 'aws_vpc' and not _net(a.get('cidr_block')): return False
        if k in subs | groups | {'aws_route_table','aws_network_acl','aws_main_route_table_association','aws_internet_gateway'}:
            owners[r.id] = target(a.get('vpc_id'),vpcs)
        elif k == 'aws_default_route_table':
            owners[r.id] = target(a.get('default_route_table_id'),vpcs,'default_route_table_id')
        elif k == 'aws_default_network_acl':
            owners[r.id] = target(a.get('default_network_acl_id'),vpcs,'default_network_acl_id')
        if r.id in owners and not owners[r.id]: return False
        if k in subs:
            ctx = _subnet(idx,r.id)
            if not ctx: return False
            nets = subnet_nets.setdefault(ctx[1].id,[])
            if any(ctx[2].overlaps(n) for n in nets): return False
            nets.append(ctx[2])
    def group_refs(values, vpc):
        return isinstance(values,list) and all(owners.get(target(v,groups)) == vpc for v in values)
    def policy_refs(row,vpc):
        if not isinstance(row,dict): return False
        if 'security_groups' in row and not group_refs(row['security_groups'],vpc): return False
        return all(owners.get(target(row[f],groups)) == vpc for f in ('source_security_group_id','referenced_security_group_id') if f in row)
    for r in resources:
        k,a = kinds[r.id],r.attributes
        if k in ('aws_instance','aws_network_interface'):
            sub = target(a.get('subnet_id'),subs)
            gs = a.get('vpc_security_group_ids' if k=='aws_instance' else 'security_groups')
            if not sub or not gs or not group_refs(gs,owners[sub]): return False
            if any(x in a for x in ('network_interface','primary_network_interface','network_interface_id')): return False
            if k=='aws_instance' and 'security_groups' in a: return False
        if k in groups:
            for d in ('ingress','egress'):
                rows = a.get(d,[])
                if not isinstance(rows,list) or not all(policy_refs(row,owners[r.id]) for row in rows): return False
        if k in ('aws_security_group_rule','aws_vpc_security_group_ingress_rule','aws_vpc_security_group_egress_rule'):
            g = target(a.get('security_group_id'),groups)
            if not g or not policy_refs(a,owners[g]): return False
        if k in acls and 'subnet_ids' in a:
            ids = a['subnet_ids']
            if not isinstance(ids,list) or any(owners.get(target(x,subs)) != owners[r.id] for x in ids): return False
        if k == 'aws_network_acl_rule' and not target(a.get('network_acl_id'),acls): return False
        if k in ('aws_network_acl_association','aws_route_table_association'):
            sub = target(a.get('subnet_id'),subs)
            other = target(a.get('network_acl_id' if k=='aws_network_acl_association' else 'route_table_id'),acls if k=='aws_network_acl_association' else tables)
            if not sub or not other or owners[sub] != owners[other]: return False
        if k == 'aws_main_route_table_association':
            t = target(a.get('route_table_id'),tables)
            if not t or owners[t] != owners[r.id]: return False
        if k == 'aws_nat_gateway' and not target(a.get('subnet_id'), subs): return False
        if k == 'aws_route' and not target(a.get('route_table_id'),tables): return False
        # Don't silently ignore unknown inline route fields that could change forwarding.
        if k in tables:
            rows = a.get('route',[])
            if not isinstance(rows,list) or any(not isinstance(row,dict) or set(row)-{
                'cidr_block','ipv6_cidr_block','gateway_id','nat_gateway_id','transit_gateway_id',
                'vpc_peering_connection_id','network_interface_id','instance_id','egress_only_gateway_id',
                'local_gateway_id','carrier_gateway_id','core_network_arn','vpc_endpoint_id','destination_prefix_list_id','prefix_list_id','state'} for row in rows): return False
    return True


def load_snapshot(files, *, root=None, tfvars=None):
    if isinstance(files, list) and len(files) == 1 and isinstance(files[0], dict) and isinstance(files[0].get('name'), str) and files[0]['name'].endswith('.zip'):
        return load_project_snapshot(files[0], root=root, tfvars=tfvars)
    if root is not None or tfvars is not None:
        raise ValueError('Project root and tfvars selection require one ZIP')
    items = validate_files(files, allow_plan=True, allow_tfvars=True)
    return _load_items(items)


def _load_items(items, *, allow_module_only=False, project_sources=None, project_root=None,
                resolve_s3_policy_inputs=False):
    from backend.iac.common_model import project_common_model
    if items[0][0].endswith('.json'):
        from backend.iac.plan_adapter import load_plan, _read
        from backend.aws.snapshot import FORMATS, load_aws_snapshot
        doc = _read(items[0][1])
        if isinstance(doc.get('analysis_type'), str) and doc['analysis_type'].startswith('STATIC_'):
            raise ValueError('Saved analysis result JSON: use Packet Trace result import; configuration unchanged')
        if doc.get('format') in FORMATS:
            resources, identity, snapshot = load_aws_snapshot(items[0][1], items[0][0], MAX_RESOURCES)
            common = project_common_model(resources, source='AWS_INVENTORY_JSON')
            return resources, identity, {**snapshot, 'iac_common_model': common}
        return load_plan(items[0][1], items[0][0], MAX_RESOURCES)
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document, normalize_provider_requirement_keys
    import hcl2
    resources, reasons, documents, overrides = [], set(), [], None
    for name, raw in items:
        try:
            doc = hcl2.loads(raw.decode('utf-8'))
        except Exception as exc:
            # Do not echo HCL content or parser exception (may contain secrets).
            raise ValueError(f'HCL parsing failed in {name}') from exc
        if name.endswith('.tfvars'):
            overrides = doc
        else:
            documents.append(normalize_provider_requirement_keys(doc))
    if project_sources is not None and any(doc.get('module') for doc in documents):
        from backend.iac.local_modules import expand_project_modules
        def parse_child(name, raw):
            try:
                return normalize_provider_requirement_keys(hcl2.loads(raw.decode('utf-8')))
            except Exception as exc:
                raise ValueError('HCL parsing failed in local Module source') from exc
        context_evidence = {}
        resources, resolved_count, warnings, calls = expand_project_modules(
            documents, overrides, project_sources, project_root, parse_child, context_evidence=context_evidence,
            resolve_s3_policy_inputs=resolve_s3_policy_inputs)
        if len({r.id for r in resources}) != len(resources):
            raise ValueError('Duplicate Terraform resource IDs')
        reasons = set(warnings)
        has_internet_gateway = any(r.resource_type == 'internet_gateway' for r in resources)
        if not _module_direct_eligible(resources, declared_egress=has_internet_gateway):
            reasons.add('Local Module configuration outside qualified direct IPv4 endpoint/policy scope')
        unresolved_calls = any(c['status'] != 'EXPANDED_TOPOLOGY_CANDIDATE' for c in calls)
        if unresolved_calls:
            reasons.add('Unresolved local Module call')
        # Module expansion and packet-path qualification are distinct checks.
        closed_local_modules = bool(calls) and not warnings and not unresolved_calls
        repeated = any('[' in c['address'] for c in calls)
        if context_evidence and reasons:
            context_evidence['status'] = 'RESTRICTED'
        return resources, '', {'files':[], 'resource_count':len(resources), 'analysis_restricted':bool(reasons),
            'warnings':sorted(reasons), 'hcl_resolution':{'mode':'LOCAL_MODULE_TOPOLOGY_H2D1' if reasons else 'LOCAL_MODULE_DIRECT_H2D3A' if repeated else 'LOCAL_MODULE_DIRECT_H2D2', 'resolved_references':resolved_count, 'explicit_tfvars':overrides is not None, 'closed_local_modules':closed_local_modules},
            'module_calls':calls, 'iac_common_model':project_common_model(
                resources, source='TERRAFORM_HCL', flattened_module_references=True),
            **({'hcl_context_evidence':context_evidence} if context_evidence else {})}
    return _load_root_documents(items, documents, overrides, allow_module_only=allow_module_only)


def _load_root_documents(items, documents, overrides=None, *, allow_module_only=False):
    """Existing root projection shared by transient supplied-evidence comparison."""
    from backend.iac.terraform_parser import resolve_root_documents, resources_from_document
    from backend.iac.common_model import project_common_model
    resources, reasons = [], set()
    from backend.iac.explicit_hcl_context import project_single_root_alias
    alias_documents, alias_evidence = project_single_root_alias(documents)
    if alias_documents is not None:
        documents = alias_documents
    reasons.update(root_provider_scope_issues(documents))
    # Unresolved repetition remains restricted; qualified direct roots may proceed.
    has_repetition = any('Unexpanded count / for_each / dynamic block' in inspect_document(doc) for doc in documents)
    inactive_findings = []
    documents, resolved_count = resolve_root_documents(documents, overrides, expand_repetitions=True, _inactive_export=inactive_findings)
    reasons.update('Inactive resource declaration: '+x for x in inactive_findings)
    for doc in documents:
        reasons.update(inspect_document(doc, indexed=has_repetition))
        resources.extend(resources_from_document(doc))
        if len(resources) > MAX_RESOURCES:
            raise ValueError('Resource limit: 300 instances')
    # Preserve unchanged legacy identities; resolved expressions use the existing domain.
    # Bind tfvars role so swapping roles cannot keep the same identity.
    digests = sorted(hashlib.sha256(raw).hexdigest() for name, raw in items if name.endswith('.tf'))
    if overrides is None and resolved_count == 0:
        identity = 'sha256-files-v1:' + hashlib.sha256('\n'.join(digests).encode('ascii')).hexdigest()
    else:
        role_digests = sorted(('tfvars:' if name.endswith('.tfvars') else 'tf:') + hashlib.sha256(raw).hexdigest() for name, raw in items)
        identity = 'sha256-hcl-root-v2:' + hashlib.sha256('\n'.join(role_digests).encode('ascii')).hexdigest()
    if not resources and not (allow_module_only and any(doc.get('module') for doc in documents)):
        raise ValueError('No resource declarations found')
    ids = {r.id for r in resources}
    if len(ids) != len(resources):
        raise ValueError('Duplicate Terraform resource IDs')
    from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
    refs = analyze_reference_graph(resources)
    if refs['external_inputs'] or any(x.get('code') == 'UNRESOLVED_RESOURCE_REFERENCE' for x in refs['issues']):
        reasons.add('Unresolved external or missing resource reference')
    if any(r.provider != 'aws' for r in resources):
        reasons.add('Non-AWS resource declarations are outside current analysis scope')
    if any('provider' in r.attributes for r in resources):
        reasons.add('Explicit resource provider selection is not modeled')
    if has_repetition and not _indexed_direct_eligible(resources):
        reasons.add('Repeated resources outside qualified direct IPv4 endpoint scope')
    if alias_evidence is not None and (sum(r.resource_type == 'vpc' for r in resources) != 1 or not _module_direct_eligible(resources)):
        reasons.add('Explicit HCL alias outside qualified direct IPv4 endpoint/policy scope')
    if alias_evidence is not None and reasons:
        alias_evidence['status'] = 'RESTRICTED'
    return resources, identity, {'files':[{'name':n,'bytes':len(b)} for n,b in items],
        'resource_count':len(resources), 'analysis_restricted':bool(reasons), 'warnings':sorted(reasons),
        **({'hcl_context_evidence':alias_evidence} if alias_evidence is not None else {}),
        'hcl_resolution':{'mode':('ROOT_REPETITION_TOPOLOGY_H2C' if reasons else 'ROOT_INDEXED_DIRECT_H2C2A') if has_repetition else 'ROOT_BOUNDED_EXPRESSIONS_H2B','resolved_references':resolved_count, 'explicit_tfvars':overrides is not None}, 'iac_common_model':project_common_model(resources, source='TERRAFORM_HCL')}


# Project input is bounded independently of legacy root-file inputs. Never extract
# archive members, follow links, read host paths, or run Terraform/provider code.
MAX_ZIP_MEMBERS = 500
MAX_ZIP_EXPANDED = 20 * 1024 * 1024
MAX_PROJECT_FILES = 200
MAX_PROJECT_BYTES = 5 * 1024 * 1024


def _project_path(name):
    if (not isinstance(name, str) or not name or len(name) > 240 or '\\' in name or ':' in name
            or name.startswith('/') or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError('Unsafe ZIP member path')
    parts = name.rstrip('/').split('/')
    if any(not x or x in ('.', '..') or x.endswith(('.', ' ')) for x in parts):
        raise ValueError('Unsafe ZIP member path')
    return '/'.join(parts)


def package_project_folder(entries):
    """Bridge explicit browser folder selections to the ordinary ZIP validator."""
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_PROJECT_FILES:
        raise ValueError('폴더의 소스는 1~200개까지 선택할 수 있습니다.')
    total = 0
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {'name', 'content_base64'}:
                raise ValueError('폴더 파일 형식을 확인하세요.')
            name = _project_path(entry['name'])
            if (entry['name'] != name or not name.endswith(('.tf', '.tfvars'))
                    or name.casefold() in seen
                    or any(part.casefold() in ('.git', '.terraform', '.aws', '.ssh', '__macosx') for part in name.split('/'))):
                raise ValueError('폴더에는 고유한 Terraform 소스 경로만 허용됩니다.')
            encoded = entry['content_base64']
            if not isinstance(encoded, str) or len(encoded) > (MAX_PROJECT_BYTES+2)//3*4:
                raise ValueError('폴더 소스는 합계 5 MiB까지 선택할 수 있습니다.')
            try:
                content = base64.b64decode(encoded, validate=True)
            except binascii.Error as exc:
                raise ValueError('폴더 파일 인코딩이 잘못되었습니다.') from exc
            total += len(content)
            if total > MAX_PROJECT_BYTES:
                raise ValueError('폴더 소스는 합계 5 MiB까지 선택할 수 있습니다.')
            seen.add(name.casefold())
            member = zipfile.ZipInfo(name)
            member.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(member, content)
    return [{'name': 'selected-folder.zip', 'content_base64': base64.b64encode(stream.getvalue()).decode('ascii')}]


def read_zip_upload(entry, *, max_bytes=MAX_BYTES):
    """Decode a bounded single ZIP upload without opening its members."""
    if not isinstance(entry, dict) or set(entry) != {'name', 'content_base64'}:
        raise ValueError('Invalid ZIP entry')
    name = _project_path(entry['name'])
    if '/' in name or not name.endswith('.zip') or len(name) > 180:
        raise ValueError('Select one ZIP filename')
    encoded = entry['content_base64']
    if not isinstance(encoded, str) or len(encoded) > (max_bytes + 2) // 3 * 4:
        raise ValueError('ZIP exceeds the byte limit')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise ValueError('Invalid ZIP base64') from exc
    if len(raw) > max_bytes:
        raise ValueError('ZIP exceeds the byte limit')
    return raw


def read_project_zip(entry):
    """Return allowlisted UTF-8 source bytes keyed by original relative path."""
    raw = read_zip_upload(entry)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            if not 1 <= len(infos) <= MAX_ZIP_MEMBERS or sum(i.file_size for i in infos) > MAX_ZIP_EXPANDED:
                raise ValueError('ZIP member count or expanded size limit exceeded')
            seen, kinds, kept, total, ignored, spelling = set(), {}, {}, 0, 0, {}
            for info in infos:
                path = _project_path(info.orig_filename)
                key = path.casefold()
                if key in seen:
                    raise ValueError('Duplicate ZIP member path')
                seen.add(key)
                for n in range(1, len(path.split('/')) + 1):
                    prefix = '/'.join(path.split('/')[:n])
                    old = spelling.setdefault(prefix.casefold(), prefix)
                    if old != prefix:
                        raise ValueError('Ambiguous ZIP path casing')
                mode = stat.S_IFMT(info.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or (mode == stat.S_IFDIR and not info.is_dir()) or (mode == stat.S_IFREG and info.is_dir()):
                    raise ValueError('ZIP links and special files are prohibited')
                if info.flag_bits & 1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ValueError('Encrypted or unsupported ZIP member')
                kinds[key] = info.is_dir()
                parts = key.split('/')
                leaf = parts[-1]
                if info.is_dir():
                    continue
                if (any(x in ('.aws', '.ssh') for x in parts) or leaf in ('credentials', 'terraform.tfstate', '.env')
                        or leaf.startswith('.env.') or '.tfstate' in leaf or leaf.endswith(('.pem', '.key', '.p12', '.pfx'))):
                    raise ValueError('Remove state, credentials and secret files before upload')
                if not any(x in ('.git', '.terraform', '__macosx') for x in parts) and leaf.endswith(('.tf.json', '.tfvars.json')):
                    raise ValueError('JSON HCL source or variable files are not supported yet')
                if any(x in ('.git', '.terraform', '__macosx') for x in parts) or not path.endswith(('.tf', '.tfvars')):
                    ignored += 1
                    continue
                if leaf == 'override.tf' or leaf.endswith('_override.tf'):
                    raise ValueError('Terraform override files are not supported')
                total += info.file_size
                if total > MAX_PROJECT_BYTES or len(kept) >= MAX_PROJECT_FILES:
                    raise ValueError('Project source limit exceeded (200 files / 5 MiB)')
                content = archive.read(info)
                if len(content) != info.file_size:
                    raise ValueError('ZIP member size mismatch')
                content.decode('utf-8')
                kept[path] = content
            for key in kinds:
                parts = key.split('/')
                if any(kinds.get('/'.join(parts[:i])) is False for i in range(1, len(parts))):
                    raise ValueError('ZIP file/directory conflict')
            if not any(k.endswith('.tf') for k in kept):
                raise ValueError('No supported .tf source files in ZIP')
            return kept, ignored
    except (zipfile.BadZipFile, binascii.Error, UnicodeError, OSError, RuntimeError, NotImplementedError, zlib.error) as exc:
        raise ValueError('Invalid ZIP or UTF-8 source') from exc


def select_project_root(sources, root=None, tfvars=None):
    dirs = sorted({str(PurePosixPath(k).parent) for k in sources if k.endswith('.tf')})
    if root is None:
        # Until H2d resolves the local module graph, directory hierarchy alone
        # does not prove which directories are independent Terraform roots.
        if len(dirs) != 1:
            raise ValueError('Select a project root path: ' + ', '.join(dirs)[:1000])
        root = dirs[0]
    elif not isinstance(root, str) or root not in dirs:
        raise ValueError('Selected root is not a directory containing .tf files')
    items = [(PurePosixPath(k).name, sources[k]) for k in sorted(sources)
             if str(PurePosixPath(k).parent) == root and k.endswith('.tf')]
    if tfvars is not None:
        if not isinstance(tfvars, str) or not tfvars.endswith('.tfvars') or tfvars not in sources or str(PurePosixPath(tfvars).parent) != root:
            raise ValueError('Select an explicit .tfvars path inside the selected root')
        items.append((PurePosixPath(tfvars).name, sources[tfvars]))
    if len(items) > MAX_FILES:
        raise ValueError('Root file limit: 50 files')
    return root, dirs, items


def load_project_snapshot(entry, *, root=None, tfvars=None, resolve_s3_policy_inputs=False):
    sources, ignored = read_project_zip(entry)
    root, dirs, items = select_project_root(sources, root, tfvars)
    resources, _, snapshot = _load_items(items, allow_module_only=True, project_sources=sources, project_root=root,
                                         resolve_s3_policy_inputs=resolve_s3_policy_inputs)
    # Path-bound identity includes child sources, explicit root and tfvars selection.
    import json
    binding = {'root': root, 'tfvars': tfvars, 'files': [(k, hashlib.sha256(v).hexdigest()) for k,v in sorted(sources.items())]}
    identity = 'sha256-hcl-project-v1:' + hashlib.sha256(json.dumps(binding, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()
    snapshot['files'] = [{'name':k, 'bytes':len(v)} for k,v in sorted(sources.items())]
    snapshot['project'] = {'root':root, 'root_candidates':dirs, 'source_files':len(sources), 'ignored_files':ignored,
                           'explicit_tfvars':tfvars, 'module_expansion':('LOCAL_TOPOLOGY_H2D1' if snapshot['analysis_restricted'] else 'LOCAL_DIRECT_H2D3A' if snapshot['hcl_resolution']['mode']=='LOCAL_MODULE_DIRECT_H2D3A' else 'LOCAL_DIRECT_H2D2') if 'module_calls' in snapshot else 'NO_MODULE_EXPANSION', 'remote_modules':'UNSUPPORTED_V1'}
    unselected_auto = [k for k in sources if str(PurePosixPath(k).parent) == root and (PurePosixPath(k).name == 'terraform.tfvars' or k.endswith('.auto.tfvars')) and k != tfvars]
    if unselected_auto:
        snapshot['analysis_restricted'] = True
        if 'hcl_context_evidence' in snapshot:
            snapshot['hcl_context_evidence']['status'] = 'RESTRICTED'
        if 'module_calls' in snapshot:
            snapshot['project']['module_expansion'] = 'LOCAL_TOPOLOGY_H2D1'
            snapshot['hcl_resolution']['mode'] = 'LOCAL_MODULE_TOPOLOGY_H2D1'
            snapshot['hcl_resolution']['closed_local_modules'] = False
        snapshot['warnings'] = sorted(set(snapshot['warnings']) | {'Unselected automatically loaded Terraform variable files; session restricted'})
    if len(dirs) > 1:
        snapshot['warnings'] = sorted(set(snapshot['warnings']) | {'Only selected root and referenced supported local Modules evaluated'})
    return resources, identity, snapshot
