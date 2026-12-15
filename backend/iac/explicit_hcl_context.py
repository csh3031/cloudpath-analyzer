"""Project an exact, single declared root AWS alias into the offline model.

Only explicit alias selection on every resource is accepted. The projected
copy removes the selection token for the existing qualified network model;
no credentials, Provider calls, data lookups, or inferred remaps are involved.
"""
from copy import deepcopy
import re
from backend.iac.terraform_parser import clean_value, resolve_root_documents

_ALIAS = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,127}', re.ASCII)
_REGION = re.compile(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+', re.ASCII)


def project_declared_aws_region(documents, overrides):
    """Resolve a single declared region from the submitted root inputs."""
    if any(type(doc.get('provider', [])) is not list for doc in documents):
        return documents, None, False
    providers = [b for doc in documents for b in doc.get('provider', [])]
    if len(providers) != 1 or type(providers[0]) is not dict:
        return documents, None, False
    fields = [(clean_value(k), v) for k, v in providers[0].items() if k != '__is_block__']
    if len(fields) != 1 or fields[0][0] != 'aws' or type(fields[0][1]) is not dict:
        return documents, None, False
    config = fields[0][1]
    if set(config) - {'alias', 'region', '__is_block__'} or 'region' not in config:
        return documents, None, False
    region = clean_value(config['region'])
    if isinstance(region, str) and len(region) <= 64 and _REGION.fullmatch(region):
        return documents, region, False
    if not isinstance(region, str) or not region.startswith('${'):
        return documents, None, True
    scope = []
    resolve_root_documents(documents, overrides, _scope_export=scope)
    evaluated = scope[0](region)
    if not isinstance(evaluated, str) or len(evaluated) > 64 or not _REGION.fullmatch(evaluated):
        return documents, None, True
    # Rewrite only the one provider declaration in the copy. The normal
    # alias and provider checks still decide whether the project qualifies.
    result = deepcopy(documents)
    block, = [b for doc in result for b in doc.get('provider', [])]
    next(v for k, v in block.items() if k != '__is_block__')['region'] = evaluated
    return result, evaluated, False


def project_single_root_alias(documents):
    # Restrict this new projection to direct resource inputs, including repeated
    # roots. Local Module remaps and data declarations have independent semantics.
    blocks = []
    for doc in documents:
        if any(k in doc for k in ('module','data','moved','removed','import','ephemeral','check','action')):
            return None, None
        providers = doc.get('provider', [])
        if type(providers) is not list:
            return None, None
        blocks.extend(providers)
    if len(blocks) != 1 or type(blocks[0]) is not dict:
        return None, None
    labels = [(clean_value(k), v) for k,v in blocks[0].items() if k != '__is_block__']
    if len(labels)!=1 or labels[0][0]!='aws' or type(labels[0][1]) is not dict:
        return None, None
    p=labels[0][1]
    if set(p)-{'alias','region','__is_block__'} or type(p.get('alias')) is not str or type(p.get('region')) is not str:
        return None, None
    alias, region = clean_value(p['alias']), clean_value(p['region'])
    if not _ALIAS.fullmatch(alias) or not _REGION.fullmatch(region):
        return None, None
    expected = '${aws.'+alias+'}'
    result = deepcopy(documents); count = 0
    for doc in result:
        for block in doc.get('provider', []):
            next(v for k,v in block.items() if k!='__is_block__').pop('alias')
        resources = doc.get('resource', [])
        if type(resources) is not list:
            return None, None
        for block in resources:
            if type(block) is not dict: return None, None
            for typ, instances in block.items():
                if typ=='__is_block__': continue
                if not clean_value(typ).startswith('aws_') or type(instances) is not dict: return None, None
                for name, attrs in instances.items():
                    if name=='__is_block__': continue
                    if (type(attrs) is not dict or attrs.get('provider') != expected or
                            any(k in attrs for k in ('region','lifecycle','provisioner','connection','depends_on'))):
                        return None, None
                    attrs.pop('provider');count += 1
                    if count>300:return None,None
    if not count:return None,None
    from backend.iac.upload_snapshot import root_provider_scope_issues
    if root_provider_scope_issues(result):return None,None
    return result, {'scope':'DECLARED_SINGLE_ROOT_AWS_ALIAS','status':'DECLARED_STATIC_BINDING_MATCH',
                    'resource_declarations':count,'account_region_identity':'NOT_VERIFIED',
                    'source_authenticity':'NOT_VERIFIED','data_lookup':'NOT_PERFORMED','live_observation':False}


def project_single_module_context(documents, root, load_child):
    """Prove a single declared AWS context through local module remaps.

    A new profile only: every root selection and child mapping must resolve to
    the one declared root slot. This does not prove runtime account identity.
    The returned documents are copies; the archive identity remains unchanged.
    """
    from backend.iac.local_modules import local_directory, _blocks
    from backend.iac.provider_binding_evidence import _reference

    def selection(raw):
        # Preserve the existing parser contract for a bare default traversal.
        # A quoted value is not a Provider reference.
        return '' if raw == 'aws' else _reference(raw)

    class Unsupported(Exception):
        pass

    def need(condition):
        if not condition:
            raise Unsupported()

    def labeled(blocks, *, multiple=False):
        need(type(blocks) is list and len(blocks) <= 300)
        for block in blocks:
            need(type(block) is dict)
            pairs = [(clean_value(k), v) for k,v in block.items() if k != '__is_block__']
            need(bool(pairs) and (multiple or len(pairs) == 1))
            for key, value in pairs:
                need(type(key) is str and type(value) is dict)
                yield key, value

    def requirements(docs, is_root):
        aliases = set(); seen = False
        for doc in docs:
            need(type(doc) is dict)
            need(not any(k in doc for k in ('data','moved','removed','import','ephemeral','check','action')))
            settings = doc.get('terraform', [])
            need(type(settings) is list)
            for t in settings:
                need(type(t) is dict and not set(t)-{'required_providers','required_version','__is_block__'})
                for label, spec in labeled(t.get('required_providers', [])):
                    need(label == 'aws' and not seen)
                    seen = True
                    need(not set(spec)-{'source','version','configuration_aliases','__is_block__'})
                    need(clean_value(spec.get('source')) in ('hashicorp/aws','registry.terraform.io/hashicorp/aws'))
                    if 'version' in spec:
                        version = clean_value(spec['version'])
                        need(type(version) is str and '${' not in version and '%{' not in version)
                    values = spec.pop('configuration_aliases', [])
                    need(type(values) is list and len(values) <= 32 and (not is_root or not values))
                    for v in values:
                        alias = _reference(v)
                        need(alias is not None and bool(alias) and alias not in aliases)
                        aliases.add(alias)
        return aliases

    try:
        docs = deepcopy(documents)
        blocks = [pair for doc in docs for pair in labeled(doc.get('provider', []))]
        need(len(blocks) == 1 and blocks[0][0] == 'aws')
        p = blocks[0][1]
        need(not set(p)-{'alias','region','__is_block__'})
        alias, region = clean_value(p.get('alias','')), clean_value(p.get('region'))
        need(type(alias) is str and ('alias' not in p or bool(_ALIAS.fullmatch(alias))))
        need(type(region) is str and bool(_REGION.fullmatch(region)))
        p.pop('alias', None)
        # Each directory's local slots are declared by that source; mapping
        # them to the one root configuration is checked at every call site.
        projected = {}; declared = {}; visited = [0]; resource_count = [0]; remaps = [0]

        def visit(current, directory, ancestors, is_root=False):
            visited[0] += 1
            need(visited[0] <= 64 and len(ancestors) <= 8 and directory not in ancestors)
            need(type(current) is list and 1 <= len(current) <= 50)
            current = deepcopy(current)
            slots = requirements(current, is_root)
            if is_root:
                available = {alias}
            else:
                need(not any(doc.get('provider') for doc in current))
                available = {''} | slots
            for doc in current:
                for typ, instances in labeled(doc.get('resource', [])):
                    need(typ.startswith('aws_'))
                    for name, attrs in labeled([instances], multiple=True):
                        need(bool(_ALIAS.fullmatch(name)))
                        slot = selection(attrs['provider']) if 'provider' in attrs else ''
                        need(slot in available and not any(k in attrs for k in ('region','lifecycle','provisioner','connection','depends_on')))
                        attrs.pop('provider', None)
                        resource_count[0] += 1
                        need(resource_count[0] <= 300)
            for spec in _blocks(current, 'module').values():
                path = local_directory(directory, clean_value(spec.get('source')))
                need(path is not None and path not in (*ancestors, directory))
                need(not any(k in spec for k in ('depends_on','version','lifecycle')))
                child = load_child(path)
                need(child is not None)
                child_slots = requirements(deepcopy(child), False)
                mapping = spec.get('providers')
                if mapping is None and 'providers' not in spec:
                    need(not child_slots and '' in available)
                else:
                    need(type(mapping) is dict and len(mapping) <= 33)
                    mapped = set()
                    for raw, value in mapping.items():
                        key = clean_value(raw)
                        need(type(key) is str)
                        slot = _reference(raw) if raw.startswith('${') else _reference('${'+key+'}')
                        need(slot not in mapped and slot in ({''}|child_slots))
                        need(selection(value) in available)
                        mapped.add(slot)
                    need(mapped == ({''}|child_slots))
                    remaps[0] += 1
                    spec.pop('providers')
                visit(child, path, (*ancestors,directory))
            if not is_root:
                if directory in projected:
                    need(projected[directory] == current and declared[directory] == slots)
                projected[directory] = current
                declared[directory] = slots
            return current

        output = visit(docs, root, (), True)
        need(remaps[0] > 0 and resource_count[0] > 0)
        return output, projected, {'scope':'DECLARED_SINGLE_LOCAL_MODULE_AWS_CONTEXT',
            'status':'DECLARED_STATIC_BINDING_MATCH','resource_declarations':resource_count[0],
            'module_mapping_declarations':remaps[0],'account_region_identity':'NOT_VERIFIED',
            'source_authenticity':'NOT_VERIFIED','data_lookup':'NOT_PERFORMED','live_observation':False}
    except (Unsupported, ValueError, TypeError, AttributeError):
        return None, None, None
