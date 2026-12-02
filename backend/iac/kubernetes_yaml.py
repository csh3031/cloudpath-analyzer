"""Restricted offline Kubernetes YAML declarations, not an API client.
Only explicit {"yaml": text} wrappers in declared EKS input slots are supported.
No external calls, package installation, object construction, or inference.
"""
import re
from importlib.metadata import version, PackageNotFoundError
PIN='6.0.4'; LIMIT=16384; DEPTH=32; NODES=2048; DOCS=50

def restricted(raw, y):
    if not isinstance(raw,str) or len(raw.encode('utf-8'))>LIMIT: raise ValueError('size')
    # Pure Python reader, inspect events before composing. Reject references/tags/directives.
    depth=nodes=docs=0
    for e in y.parse(raw,Loader=y.BaseLoader):
        if isinstance(e,y.events.DocumentStartEvent):
            docs+=1
            if docs>DOCS or e.version or e.tags: raise ValueError('document/directive')
        if isinstance(e,y.events.AliasEvent) or getattr(e,'anchor',None) is not None or getattr(e,'tag',None) is not None: raise ValueError('reference/tag')
        if isinstance(e,(y.events.ScalarEvent,y.events.CollectionStartEvent)):
            nodes+=1
            if nodes>NODES: raise ValueError('nodes')
        if isinstance(e,y.events.CollectionStartEvent):
            depth+=1
            if depth>DEPTH: raise ValueError('depth')
        if isinstance(e,y.events.CollectionEndEvent): depth-=1
    def scalar(n):
        v=n.value
        if n.style is not None: return v
        if v in ('true','false','null'): return {'true':True,'false':False,'null':None}[v]
        if re.fullmatch(r'-?(?:0|[1-9][0-9]*)',v):
            if len(v)>20: raise ValueError('integer size')
            return int(v)
        # No automatic YAML 1.1 boolean/date/float/octal coercion; require quotes.
        if not v or v=='<<' or re.fullmatch(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[eE][+-]?[0-9]+',v) or any(rx.match(v) for tag,rx in y.SafeLoader.yaml_implicit_resolvers.get(v[0],[])+y.SafeLoader.yaml_implicit_resolvers.get(None,[]) if tag!='tag:yaml.org,2002:str'):
            raise ValueError('ambiguous plain scalar')
        return v
    def convert(n):
        if isinstance(n,y.nodes.ScalarNode): return scalar(n)
        if isinstance(n,y.nodes.SequenceNode): return [convert(x) for x in n.value]
        if isinstance(n,y.nodes.MappingNode):
            out={}
            for k,v in n.value:
                if not isinstance(k,y.nodes.ScalarNode): raise ValueError('key type')
                key=scalar(k)
                if type(key) is not str or key=='<<' or key in out: raise ValueError('duplicate/invalid key')
                out[key]=convert(v)
            return out
        raise ValueError('unsupported node')
    result=[]
    for n in y.compose_all(raw,Loader=y.BaseLoader):
        v=convert(n)
        if not isinstance(v,dict) or type(v.get('apiVersion')) is not str or not v['apiVersion'] or type(v.get('kind')) is not str or not v['kind']: raise ValueError('explicit declaration required')
        result.append(v)
    if not result: raise ValueError('empty')
    return result


def _load_yaml():
    try:
        if version('PyYAML') != PIN: raise ValueError('YAML parser version not approved')
        import yaml
        if yaml.__version__ != PIN: raise ValueError('YAML parser version mismatch')
        return yaml
    except (ImportError, PackageNotFoundError):
        raise ValueError('Approved YAML parser unavailable') from None


def declaration_input(value, *, collection=False):
    if not isinstance(value, dict) or 'yaml' not in value:
        return value
    if set(value) != {'yaml'} or type(value['yaml']) is not str:
        raise ValueError('Invalid YAML declaration wrapper')
    y = _load_yaml()
    try:
        documents = restricted(value['yaml'], y)
        if not collection:
            if len(documents) != 1: raise ValueError('Single declaration required')
            return documents[0]
        if len(documents) == 1 and (documents[0]['kind'] == 'List' or documents[0]['kind'].endswith('List')):
            return documents[0]
        # A List mixed with standalone documents must not be flattened or ignored.
        if any(d['kind'] == 'List' or d['kind'].endswith('List') for d in documents):
            raise ValueError('Mixed List and declaration documents')
        return documents
    except (ValueError, UnicodeError, RecursionError, y.YAMLError):
        raise ValueError('Invalid or unsupported Kubernetes YAML declaration') from None
