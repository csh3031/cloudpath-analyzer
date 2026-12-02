"""Bounded HCL root policy candidates, not Terraform execution or authority.

Accept original parser output, before network expression resolution. Only static
JSON strings and a closed literal jsonencode subset qualify. No external reads,
provider execution, or raw values in results. Optional bounded root default/local
resolution is hypothetical only; never discovers external values.
"""
import hashlib
import json
import re

from backend.aws.s3_authorization_evidence import ASSERTIONS, PRINCIPAL, analyze_s3_authorization
from backend.iac.iam_policy_evaluation import MAX_POLICY, MAX_REQUEST, POLICY_KINDS, _bounded_json, _normalize
from backend.iac.iam_projection import project_iam_declarations
from backend.iac.terraform_parser import clean_value, resources_from_document, resolve_root_documents, _MISSING
from backend.iac.resource_address import resource_kind

_TOKEN = re.compile(r'([ \t]+)|(\r?\n)|("(?:[^"\\\x00-\x1f]|\\["\\nrt]|\\u[0-9a-fA-F]{4})*")|((?:var|local|each|count)\.[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*)|([A-Za-z_][A-Za-z0-9_-]*)|([{}\[\]=,:()])', re.ASCII)
_REF = re.compile(r'(?:var|local)\.[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*){0,8}', re.ASCII)
_ITER_REF = re.compile(r'(?:each\.(?:key|value)(?:\.[A-Za-z_][A-Za-z0-9_-]*){0,8}|count\.index)', re.ASCII)
_ROOT = re.compile(r'aws_[A-Za-z0-9_]+\.[A-Za-z_][A-Za-z0-9_-]*', re.ASCII)
_RESTRICTED = {'provider', 'count', 'for_each', 'dynamic'}


class _Literal:
    def __init__(self, text, evaluate=None, *, iteration=False):
        self.evaluate = evaluate
        self.iteration = iteration
        self.tokens = []
        self.i = 0
        pos = 0
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m or len(self.tokens) >= 2048:
                raise ValueError('Unsupported literal')
            pos = m.end()
            if not m[1]:
                self.tokens.append('\n' if m[2] else m.group())

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self, expected=None):
        t = self.peek()
        if t is None or expected is not None and t != expected:
            raise ValueError('Unsupported literal')
        self.i += 1
        return t

    def lines(self):
        start = self.i
        while self.peek() == '\n':
            self.take()
        return self.i != start

    def value(self, depth=0):
        if depth > 12:
            raise ValueError('Literal depth')
        self.lines()
        t = self.take()
        if t.startswith('"'):
            return json.loads(t)
        if t in ('true', 'false', 'null'):
            return {'true': True, 'false': False, 'null': None}[t]
        if self.evaluate is not None and (_REF.fullmatch(t) or (self.iteration and _ITER_REF.fullmatch(t))):
            value = self.evaluate('${' + t + '}')
            if value is _MISSING:
                raise ValueError('Unresolved policy input')
            return value
        if t not in ('{', '['):
            raise ValueError('Nonliteral policy expression')
        obj = t == '{'
        end = '}' if obj else ']'
        out = {} if obj else []
        self.lines()
        while self.peek() != end:
            if len(out) >= 128:
                raise ValueError('Literal collection limit')
            if obj:
                key = self.take()
                if key.startswith('"'):
                    key = json.loads(key)
                elif not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', key):
                    raise ValueError('Invalid key')
                if key in out or key in ('__is_block__', 'for'):
                    raise ValueError('Duplicate or unsupported key')
                if self.take() not in ('=', ':'):
                    raise ValueError('Invalid key separator')
                out[key] = self.value(depth + 1)
            else:
                out.append(self.value(depth + 1))
            newline = self.lines()
            if self.peek() == ',':
                self.take(); self.lines()
            elif self.peek() != end and not (obj and newline):
                raise ValueError('Invalid collection separator')
        self.take(end)
        return out


def _policy_tree_limit(value):
    # Bound expanded references before serializing. Count repeated subtrees too.
    nodes, chars = 0, 0
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        nodes += 1
        if nodes > 4096 or depth > 12:
            raise ValueError('Expanded policy tree limit')
        if type(v) is dict:
            if len(v) > 128 or any(type(k) is not str for k in v):
                raise ValueError('Expanded policy object limit')
            stack.extend((x, depth+1) for x in v.values())
            chars += sum(len(k) for k in v)
        elif type(v) is list:
            if len(v) > 128:
                raise ValueError('Expanded policy array limit')
            stack.extend((x, depth+1) for x in v)
        elif type(v) is str:
            chars += len(v)
        elif v is not None and type(v) not in (bool, int, float):
            raise ValueError('Unsupported expanded value')
        if chars > MAX_POLICY:
            raise ValueError('Expanded policy size limit')


def _normalize_hcl(value, evaluate=None, *, iteration=False):
    if not isinstance(value, str):
        return None
    try:
        if not 0 < len(value.encode('utf8')) <= MAX_POLICY:
            return None
        # No Terraform templates (including escaped template syntax), or IAM
        # policy variables in this subset. Reject decoded forms as well.
        if value.startswith('${') and value.endswith('}'):
            body = value[2:-1].strip()
            if '${' in body or '%{' in body:
                return None
            parser = _Literal(body, evaluate, iteration=iteration)
            parser.take('jsonencode'); parser.take('(')
            doc = parser.value(); parser.lines(); parser.take(')'); parser.lines()
            if parser.peek() is not None or not isinstance(doc, dict):
                return None
            if evaluate is not None:
                _policy_tree_limit(doc)
            text = json.dumps(doc, ensure_ascii=True, allow_nan=False)
        elif '${' not in value and '%{' not in value:
            text = json.loads(value) if value.startswith('"') else value
            if not isinstance(text, str):
                return None
        else:
            return None
        if '${' in text or '%{' in text:
            return None
        doc = _normalize(text)
        if doc is None or any(x in json.dumps(doc, ensure_ascii=True) for x in ('${', '%{')):
            return None
        return doc
    except (ValueError, RecursionError, UnicodeError, TypeError):
        return None


def _explicit_overrides(documents, overrides):
    """Validate explicit parser mappings, not paths or ambient configuration."""
    if overrides is None:
        return
    if type(overrides) is not dict or len(overrides) > 128 or any(
        type(k) is not str or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]{0,127}', k)
        for k in overrides
    ):
        raise ValueError('Invalid explicit tfvars mapping')
    try:
        _policy_tree_limit(overrides)
        declared = [clean_value(k) for d in documents for b in d.get('variable', []) for k in b if k != '__is_block__']
        if len(declared) != len(set(declared)) or not set(overrides) <= set(declared):
            raise ValueError('Invalid explicit tfvars mapping')
    except (TypeError, AttributeError, ValueError, RecursionError):
        raise ValueError('Invalid explicit tfvars mapping') from None


def evaluate_hcl_iam_policy(documents, address, request_raw, *, principal_address=None, attachment_address=None, resolve_inputs=False, overrides=None):
    """Original hcl2 parser documents from explicitly supplied root .tf files.

    Optional declaration link is separate from document match, never grants
    authority. No claim about provider identity, effective principal or plan.
    """
    if type(resolve_inputs) is not bool:
        raise ValueError('Invalid input resolution mode')
    if not isinstance(address, str) or not _ROOT.fullmatch(address) or len(address) > 1000:
        raise ValueError('Invalid root policy address')
    if any(a is not None and (not isinstance(a, str) or len(a)>1000 or not _ROOT.fullmatch(a)) for a in (principal_address, attachment_address)) or (attachment_address is not None and principal_address is None):
        raise ValueError('Invalid selected declaration link')
    req = _bounded_json(request_raw, MAX_REQUEST)
    def analyze(policies):
        return analyze_s3_authorization(json.dumps({'schema':'cloudpath-s3-authz-v1', 'request':req,
            'policies':{'identity':policies,'bucket':[],'endpoint':[]},
            'complete':{'identity':True,'bucket':False,'endpoint':False},
            'assertions':{a:False for a in ASSERTIONS}}, ensure_ascii=True, allow_nan=False).encode())
    empty = analyze([])
    if not isinstance(documents, list) or not 1 <= len(documents) <= 100 or any(not isinstance(d,dict) for d in documents):
        raise ValueError('Invalid root HCL documents')
    if overrides is not None and not resolve_inputs:
        raise ValueError('Explicit tfvars requires input resolution')
    _explicit_overrides(documents, overrides)
    resources = []
    try:
        for doc in documents:
            resources.extend(resources_from_document(doc))
            if len(resources)>300:
                raise ValueError('Root resource limit')
        if len({r.id for r in resources}) != len(resources):
            raise ValueError('Duplicate declaration')
    except (AttributeError, TypeError, RecursionError, ValueError):
        raise ValueError('Invalid root HCL declarations') from None
    # Use original attributes for normalization: clean_value strips quotes
    # without decoding HCL escaped JSON strings. Match by exact label only.
    raw_attrs = None
    for doc in documents:
        for block in doc.get('resource', []):
            for kind, instances in block.items():
                for name, attrs in instances.items():
                    if f'{clean_value(kind)}.{clean_value(name)}' == address:
                        raw_attrs = attrs
    result = {'schema':'cloudpath-iac-hcl-iam-policy-evaluation-v1', 'source':'TERRAFORM_HCL',
        'layer':'PLANNED','scope':'SELECTED_ROOT_DECLARATION_ONLY', 'request_basis':'EXPLICIT_HYPOTHETICAL_ASSERTION',
        'request_identity':'sha256-asserted-request-v1:'+hashlib.sha256(request_raw).hexdigest(),
        'document_status':'UNAVAILABLE','document_match_status':'UNKNOWN','matching_allow_count':0,
        'matching_deny_count':0,'unresolved_statement_count':0,'link_status':'NOT_EVALUATED',
        'provider_scope':'UNCONFIRMED','sensitivity_status':'HCL_UNVERIFIED','permissions_boundary_status':'NOT_EVALUATED',
        'authorization_status':'UNKNOWN','complete':False,'live_observation':False,'inventory_registration':'NOT_PERFORMED'}
    if principal_address is not None:
        result['link_status'] = 'UNKNOWN'
    if not isinstance(raw_attrs, dict) or resource_kind(address) not in POLICY_KINDS:
        result['document_status']='UNSUPPORTED_OR_ABSENT_POLICY_ADDRESS'; return result
    if any(k in raw_attrs for k in _RESTRICTED):
        result['document_status']='UNSUPPORTED_DECLARATION_SCOPE'; return result
    if empty.get('reason') == 'CROSS_ACCOUNT_SCOPE_UNSUPPORTED':
        result['document_status']='REQUEST_SCOPE_UNSUPPORTED'; return result
    if principal_address is not None:
        rows = {r['address']:r for r in project_iam_declarations(resources, source='TERRAFORM_HCL', provenance=[])['resources']}
        kind = resource_kind(principal_address)
        if kind in ('aws_iam_role','aws_iam_user','aws_iam_group') and principal_address in rows:
            field = kind.rsplit('_',1)[-1]
            def has(a, f, target):
                return any(x['field']==f and x['target']==target for x in rows.get(a,{}).get('relationship_candidates',[]))
            if ((attachment_address is None and resource_kind(address)==kind+'_policy' and has(address,field,principal_address)) or
                (attachment_address is not None and resource_kind(address)=='aws_iam_policy' and resource_kind(attachment_address)==kind+'_policy_attachment' and has(attachment_address,field,principal_address) and has(attachment_address,'policy_arn',address))):
                result['link_status']='EXACT_HCL_DECLARATION_CANDIDATE'
    normalized = _normalize_hcl(raw_attrs.get('policy'))
    used_inputs = False
    if resolve_inputs:
        result['input_resolution_scope'] = ('EXPLICIT_ROOT_TFVARS_DEFAULTS_AND_LOCALS' if overrides is not None else 'SUBMITTED_ROOT_DEFAULTS_AND_LOCALS_ONLY')
        result['input_resolution_status'] = 'NOT_REQUIRED' if normalized is not None else 'UNRESOLVED'
        if normalized is None:
            # Scope export of the existing bounded resolver; never traverse or
            # expand unrelated resources or discover tfvars/environment values.
            scope = []
            try:
                resolve_root_documents([{k: d[k] for k in ('variable', 'locals') if k in d} for d in documents], overrides, _scope_export=scope)
                normalized = _normalize_hcl(raw_attrs.get('policy'), scope[0])
            except (ValueError, TypeError, AttributeError, RecursionError, OverflowError, KeyError):
                normalized = None
            used_inputs = normalized is not None
            if used_inputs:
                result['input_resolution_status'] = 'EXPLICIT_TFVARS_SCOPE_CANDIDATE' if overrides is not None else 'DEFAULT_LOCAL_CANDIDATE'

    if normalized is None:
        result['document_status']='UNRESOLVED_OR_UNSUPPORTED_HCL_POLICY'; return result
    evaluated = analyze([normalized])['layers']['identity']
    result.update(document_status=('NORMALIZED_EXPLICIT_TFVARS_SCOPE_CANDIDATE' if overrides is not None else 'NORMALIZED_DEFAULT_LOCAL_CANDIDATE') if used_inputs else 'NORMALIZED_LITERAL_CANDIDATE',document_match_status=evaluated['status'],
        matching_allow_count=len(evaluated['matching_allows']),matching_deny_count=len(evaluated['matching_denies']),
        unresolved_statement_count=len(evaluated['unresolved_statements']))
    return result


def _root_policy_sources(sources):
    """Parse only explicit in-memory root HCL bytes using the pinned parser."""
    if not isinstance(sources,list) or not 1 <= len(sources) <= 100 or any(type(s) is not bytes or not 0 < len(s) <= 1024*1024 for s in sources) or sum(map(len,sources)) > 4*1024*1024:
        raise ValueError('Invalid root HCL source size')
    import hcl2
    try:
        documents = [hcl2.loads(s.decode('utf8')) for s in sources]
    except Exception:
        raise ValueError('HCL parsing failed') from None
    digests = sorted(hashlib.sha256(s).hexdigest() for s in sources)
    return documents, 'sha256-hcl-iam-root-v1:'+hashlib.sha256('\n'.join(digests).encode()).hexdigest()


def _selected_tfvars(raw, identity):
    if raw is None:
        return None, identity
    if type(raw) is not bytes or not 0 < len(raw) <= 256*1024:
        raise ValueError('Invalid explicit tfvars size')
    import hcl2
    try:
        overrides = hcl2.loads(raw.decode('utf8'))
    except Exception:
        raise ValueError('Explicit tfvars parsing failed') from None
    if type(overrides) is not dict:
        raise ValueError('Invalid explicit tfvars mapping')
    bound = 'root:' + identity + '\ntfvars:' + hashlib.sha256(raw).hexdigest()
    return overrides, 'sha256-hcl-iam-root-tfvars-v1:' + hashlib.sha256(bound.encode('ascii')).hexdigest()


def evaluate_hcl_iam_policy_files(sources, address, request_raw, *, tfvars_raw=None, **link):
    documents, identity = _root_policy_sources(sources)
    overrides, identity = _selected_tfvars(tfvars_raw, identity)
    if 'overrides' in link:
        raise ValueError('Use explicit tfvars bytes for file evaluation')
    if tfvars_raw is not None:
        link.setdefault('resolve_inputs', True)
    result = evaluate_hcl_iam_policy(documents,address,request_raw,overrides=overrides,**link)
    result['input_identity'] = identity
    return result


def compose_hcl_iam_policies(documents, principal_address, selections, request_raw, *, overrides=None, check_selection_coverage=False):
    """Selected root declaration candidates only, not a bound AWS principal.

    No names/ARNs are inferred; exact symbolic links through the existing
    projection qualify. Missing boundary is only absence in submitted HCL.
    """
    if type(check_selection_coverage) is not bool:
        raise ValueError("Invalid selection coverage mode")
    def valid(a):
        return isinstance(a, str) and len(a) <= 1000 and _ROOT.fullmatch(a)
    if not valid(principal_address) or not isinstance(selections, list) or not 1 <= len(selections) <= 8:
        raise ValueError('Invalid HCL policy selection')
    if any(type(s) is not dict or set(s) != {'policy', 'attachment'} or not valid(s['policy']) or
           (s['attachment'] is not None and not valid(s['attachment'])) for s in selections):
        raise ValueError('Invalid HCL policy selection')
    attachments = [s['attachment'] for s in selections if s['attachment'] is not None]
    if len({s['policy'] for s in selections}) != len(selections) or len(set(attachments)) != len(attachments):
        raise ValueError('Duplicate HCL policy selection')
    # Existing evaluator validates request and root resource shapes first.
    first = evaluate_hcl_iam_policy(documents, selections[0]['policy'], request_raw,
        principal_address=principal_address, attachment_address=selections[0]['attachment'], resolve_inputs=True, overrides=overrides)
    request = _bounded_json(request_raw, MAX_REQUEST)
    result = {'schema':'cloudpath-iac-hcl-iam-composition-v1', 'source':'TERRAFORM_HCL',
        'layer':'PLANNED', 'scope':'EXPLICIT_SELECTED_ROOT_DECLARATIONS_ONLY',
        'request_identity':first['request_identity'], 'request_basis':'EXPLICIT_HYPOTHETICAL_ASSERTION',
        'input_resolution_scope':('EXPLICIT_ROOT_TFVARS_DEFAULTS_AND_LOCALS' if overrides is not None else 'SUBMITTED_ROOT_DEFAULTS_AND_LOCALS_ONLY'),
        'principal_status':'UNBOUND', 'provider_scope':'UNCONFIRMED', 'sensitivity_status':'HCL_UNVERIFIED',
        'identity_documents':[], 'boundary_status':'UNKNOWN', 'selected_identity_status':'UNKNOWN',
        'selected_grant_status':'UNKNOWN', 'authorization_status':'UNKNOWN', 'complete':False,
        'live_observation':False, 'inventory_registration':'NOT_PERFORMED'}
    if check_selection_coverage:
        result['selection_coverage'] = _hcl_coverage_result(
            'UNKNOWN', {'PREREQUISITES_UNRESOLVED'}, None, None, None, len(selections))
    principal_match = PRINCIPAL.fullmatch(request['principal_arn'])
    if principal_match[1] != request['bucket_account']:
        return result
    kind = principal_match[2]
    resources = [r for doc in documents for r in resources_from_document(doc)]
    index = {r.id:r for r in resources}
    principal = index.get(principal_address)
    if principal is None or resource_kind(principal_address) != 'aws_iam_'+kind or any(k in principal.attributes for k in _RESTRICTED):
        return result
    result['principal_status'] = 'DECLARATION_KIND_CANDIDATE_NOT_IDENTITY_MATCH'
    rows = {r['address']:r for r in project_iam_declarations(resources, source='TERRAFORM_HCL', provenance=[])['resources']}
    statuses = []
    for i, s in enumerate(selections):
        ev = first if i == 0 else evaluate_hcl_iam_policy(documents, s['policy'], request_raw,
            principal_address=principal_address, attachment_address=s['attachment'], resolve_inputs=True, overrides=overrides)
        linked = ev['link_status'] == 'EXACT_HCL_DECLARATION_CANDIDATE'
        status = ev['document_match_status'] if linked else 'UNKNOWN'
        statuses.append(status)
        result['identity_documents'].append({'selection_index':i, 'link_status':ev['link_status'],
            'document_status':ev['document_status'], 'document_match_status':status})
    identity = ('EXPLICIT_DENY' if 'EXPLICIT_DENY' in statuses else 'UNKNOWN' if 'UNKNOWN' in statuses else
                'ALLOW_CANDIDATE' if 'ALLOW_CANDIDATE' in statuses else 'NO_MATCHING_ALLOW')
    result['selected_identity_status'] = identity
    boundary = 'UNKNOWN'
    if 'permissions_boundary' not in principal.attributes:
        boundary = 'NOT_DECLARED_IN_SUBMITTED_HCL'
    else:
        targets = [x['target'] for x in rows[principal_address]['relationship_candidates'] if x['field']=='permissions_boundary']
        if len(targets) == 1:
            ev = evaluate_hcl_iam_policy(documents, targets[0], request_raw, resolve_inputs=True, overrides=overrides)
            boundary = ev['document_match_status']
    result['boundary_status'] = boundary
    if 'EXPLICIT_DENY' in (identity, boundary):
        result['selected_grant_status'] = 'EXPLICIT_DENY_CANDIDATE'
    elif 'UNKNOWN' in (identity, boundary):
        pass
    elif 'NO_MATCHING_ALLOW' in (identity, boundary):
        result['selected_grant_status'] = 'SELECTED_GRANT_NO_ALLOW_CANDIDATE'
    elif identity == 'ALLOW_CANDIDATE' and boundary in ('ALLOW_CANDIDATE','NOT_DECLARED_IN_SUBMITTED_HCL'):
        result['selected_grant_status'] = 'SELECTED_GRANT_ALLOW_CANDIDATE'
    if check_selection_coverage:
        result['selection_coverage'] = _hcl_selection_coverage(
            documents, index, rows, principal_address, kind, selections, result)
    return result


def _hcl_coverage_result(status, reasons, candidate_count, omitted_count, unresolved_count, selected_count):
    return {'scope': 'SUBMITTED_HCL_ROOT_STANDALONE_DIRECT_POLICIES_ONLY',
        'status': status, 'reason_codes': sorted(reasons), 'candidate_count': candidate_count,
        'omitted_count': omitted_count, 'unresolved_count': unresolved_count,
        'selected_count': selected_count, 'effective_policy_set_complete': False}


def _hcl_selection_coverage(documents, index, rows, principal_address, kind, selections, result):
    """Compare exact standalone declaration pairs, never deployed IAM identity.

    A different declaration is not proof of a different actual principal. Literal
    names, external policies, unsupported scopes and module calls stay unresolved.
    """
    candidates, unresolved, reasons = set(), set(), set()
    inline = 'aws_iam_' + kind + '_policy'
    attachment = inline + '_attachment'
    def mark(address, reason):
        unresolved.add(address)
        reasons.add(reason)
    def targets(address, field):
        return [x['target'] for x in rows.get(address, {}).get('relationship_candidates', []) if x['field'] == field]
    for a, r in index.items():
        k = resource_kind(a)
        if k in (inline, attachment):
            link = targets(a, kind)
            if link != [principal_address]:
                # Other symbolic targets may name the same deployed identity.
                mark(a, 'DIRECT_TARGET_UNCORROBORATED'); continue
            if k == inline:
                candidates.add((a, None))
            else:
                policy = targets(a, 'policy_arn')
                if len(policy) != 1 or resource_kind(policy[0]) != 'aws_iam_policy':
                    mark(a, 'MANAGED_POLICY_LINK_UNRESOLVED')
                else:
                    candidates.add((policy[0], a))
        elif a.startswith('aws_iam_') and k not in {
            'aws_iam_role', 'aws_iam_user', 'aws_iam_policy',
            'aws_iam_instance_profile', 'aws_iam_openid_connect_provider', 'aws_iam_saml_provider',
        }:
            mark(a, 'OTHER_IAM_DECLARATION_UNMODELED')
    # Module calls are not traversed in this entry point. Count the declaration
    # category once, not the (unknown) number of resulting instances.
    if any(d.get('module') for d in documents):
        mark(None, 'MODULE_SCOPE_UNMODELED')
    # Legacy inline/managed fields can carry grants outside standalone resources.
    for key in ('inline_policy', 'managed_policy_arns'):
        attrs = index[principal_address].attributes
        if key in attrs and attrs[key] != []:
            mark(principal_address, 'EMBEDDED_POLICY_UNMODELED')
    selected = {(s['policy'], s['attachment']) for s in selections}
    omitted = candidates - selected
    if omitted:
        reasons.add('DIRECT_CANDIDATE_NOT_SELECTED')
    if selected - candidates:
        reasons.add('SELECTED_LINK_NOT_CORROBORATED')
    if any(d['document_match_status'] == 'UNKNOWN' for d in result['identity_documents']):
        reasons.add('SELECTED_DOCUMENT_UNRESOLVED')
    if result['boundary_status'] == 'UNKNOWN':
        reasons.add('BOUNDARY_UNRESOLVED')
    status = ('OMITTED_DIRECT_CANDIDATES' if omitted else 'UNKNOWN' if reasons else
        'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED')
    return _hcl_coverage_result(status, reasons, len(candidates), len(omitted), len(unresolved), len(selected))


def compose_hcl_iam_policy_files(sources, principal_address, selections, request_raw, *, tfvars_raw=None, check_selection_coverage=False):
    documents, identity = _root_policy_sources(sources)
    overrides, identity = _selected_tfvars(tfvars_raw, identity)
    result = compose_hcl_iam_policies(documents, principal_address, selections, request_raw, overrides=overrides, check_selection_coverage=check_selection_coverage)
    result['input_identity'] = identity
    return result
