#!/usr/bin/env bash
set -euo pipefail

PROJECT="/home/soldesk/cloudpath-analyzer"
if [[ ! -d "$PROJECT/backend" || ! -d "$PROJECT/tests" ]]; then
  echo "[ERROR] CloudPath Analyzer 프로젝트가 지정 경로에 없습니다: $PROJECT" >&2
  exit 1
fi
cd "$PROJECT"
STAMP="$(date +%Y%m%d_%H%M%S)"
mkdir -p docs
echo "[Phase 2-5] 참조 그래프 / 네트워크 구성 그래프 설치"

if [[ -f "backend/analyzer/reference_graph_analyzer.py" ]]; then
  cp "backend/analyzer/reference_graph_analyzer.py" "backend/analyzer/reference_graph_analyzer.py.bak.$STAMP"
  echo "[BACKUP] backend/analyzer/reference_graph_analyzer.py.bak.$STAMP"
fi
cat > "backend/analyzer/reference_graph_analyzer.py" <<'__CLOUDPATH_PHASE25_REFERENCE_GRAPH_ANALYZER_PY__'
"""Terraform 리소스 참조 그래프 — 네트워크 패킷 경로와 독립적.

Phase 2-5: HCL 파서가 반환한 리소스 모델을 사용한다. 변수·모듈을
확장하지 않으므로 해당 값은 별도 미해결 입력으로 남긴다.
"""

import re
from collections import defaultdict
from typing import Any, Sequence


# Python-hcl2가 반환하는 '${aws_subnet.public.id}' 및
# '${aws_instance.web}' 형태를 인식한다. 복합 Terraform 표현식의
# 완전한 해석기는 아니므로 이를 배포 가능성 판정에 사용하지 않는다.
TEMPLATE_REFERENCE = re.compile(
    r"\$\{\s*([A-Za-z_][\w-]*\.[A-Za-z_][\w-]*)(?=\.|\s*\})[^}]*\}"
)
EXTERNAL_ROOTS = {"var", "local", "module", "data", "path", "terraform"}


def _walk(value: Any, path: str = ""):
    if isinstance(value, str):
        for match in TEMPLATE_REFERENCE.finditer(value):
            yield match.group(1), path
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _walk(item, f"{path}[{i}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            yield from _walk(item, child_path)


def analyze_reference_graph(resources: Sequence[Any]) -> dict:
    """리소스 A가 리소스 B를 참조한다는 사실만 기록한다.

    반환 edges는 source(참조하는 측) -> target(참조받는 측)이며,
    packet_traversable=False이다. 리소스가 없으면 노드를 만들지 않는다.
    """
    by_id = {resource.id: resource for resource in resources}
    nodes = [
        {
            "id": res.id,
            "provider": res.provider,
            "resource_type": res.resource_type,
            "name": res.name,
            "synthetic": False,
        }
        for res in sorted(by_id.values(), key=lambda r: r.id)
    ]
    paths_by_edge: dict[tuple[str, str], set[str]] = defaultdict(set)
    issues: list[dict] = []
    external_inputs: set[tuple[str, str, str]] = set()

    if len(by_id) != len(resources):
        issues.append({
            "status": "UNKNOWN",
            "code": "DUPLICATE_RESOURCE_ID",
            "reason": "동일 리소스 ID가 여러 번 선언되어 참조 해석이 불명확합니다.",
        })

    seen_missing: set[tuple[str, str, str]] = set()
    for resource in sorted(resources, key=lambda r: r.id):
        for target, attr_path in _walk(resource.attributes):
            root = target.split(".", 1)[0]
            if root in EXTERNAL_ROOTS:
                external_inputs.add((resource.id, target, attr_path))
            elif target in by_id:
                paths_by_edge[(resource.id, target)].add(attr_path)
            else:
                key = (resource.id, target, attr_path)
                if key not in seen_missing:
                    seen_missing.add(key)
                    issues.append({
                        "status": "UNKNOWN",
                        "code": "UNRESOLVED_RESOURCE_REFERENCE",
                        "source": resource.id,
                        "target": target,
                        "attribute_path": attr_path,
                        "reason": "참조한 리소스가 입력 모델에 없습니다.",
                    })

    edges = [
        {
            "source": source,
            "target": target,
            "relation": "references",
            "kind": "resource_dependency",
            "attribute_paths": sorted(paths),
            "packet_traversable": False,
        }
        for (source, target), paths in sorted(paths_by_edge.items())
    ]
    return {
        "graph_type": "resource_reference",
        "nodes": nodes,
        "edges": edges,
        "external_inputs": [
            {"resource": res, "expression_root": expr, "attribute_path": path}
            for res, expr, path in sorted(external_inputs)
        ],
        "issues": issues,
        "metadata": {"packet_path_available": False},
    }
__CLOUDPATH_PHASE25_REFERENCE_GRAPH_ANALYZER_PY__
echo "[WRITE] backend/analyzer/reference_graph_analyzer.py"

if [[ -f "backend/analyzer/network_graph_analyzer.py" ]]; then
  cp "backend/analyzer/network_graph_analyzer.py" "backend/analyzer/network_graph_analyzer.py.bak.$STAMP"
  echo "[BACKUP] backend/analyzer/network_graph_analyzer.py.bak.$STAMP"
fi
cat > "backend/analyzer/network_graph_analyzer.py" <<'__CLOUDPATH_PHASE25_NETWORK_GRAPH_ANALYZER_PY__'
"""AWS 가상 인프라의 구성·배치·정책 연결 그래프 (Phase 2-5).

이 그래프는 topology/configuration graph이지 packet forwarding graph가 아니다.
모든 edges의 packet_traversable=False. 데이터가 불충분할 때
없는 리소스·연결을 추론해 만들어내지 않는다.
"""

from typing import Any, Sequence

from backend.analyzer.routing_analyzer import find_route_table, get_reference


VISIBLE_TYPES = {
    "vpc", "subnet", "route_table", "default_route_table", "internet_gateway",
    "nat_gateway", "instance", "network_interface", "security_group",
    "network_acl",
}

# 자원 속성에서 부모가 되는 리소스를 식별할 수 있는 경우에만 연결한다.
PARENT_RELATIONS = {
    "subnet": ("vpc_id", {"vpc"}, "contains", "structure"),
    "route_table": ("vpc_id", {"vpc"}, "contains", "structure"),
    "default_route_table": ("default_route_table_id", {"vpc"}, "contains", "structure"),
    "internet_gateway": ("vpc_id", {"vpc"}, "attached_to", "attachment"),
    "nat_gateway": ("subnet_id", {"subnet"}, "contains", "structure"),
    "instance": ("subnet_id", {"subnet"}, "contains", "structure"),
    "network_interface": ("subnet_id", {"subnet"}, "contains", "structure"),
    "security_group": ("vpc_id", {"vpc"}, "contains", "structure"),
    "network_acl": ("vpc_id", {"vpc"}, "contains", "structure"),
}

TARGET_KEYS = (
    "gateway_id", "nat_gateway_id", "transit_gateway_id",
    "vpc_peering_connection_id", "network_interface_id", "instance_id",
    "egress_only_gateway_id", "local_gateway_id", "carrier_gateway_id",
    "vpc_endpoint_id", "target",
)


def _issue(code: str, reason: str, **fields) -> dict:
    return {"status": "UNKNOWN", "code": code, "reason": reason, **fields}


def analyze_network_graph(resources: Sequence[Any]) -> dict:
    """배치/연결/정책 적용 관계를 생성한다. 실제 패킷 홉을 만들지 않는다."""
    index = {r.id: r for r in resources}
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str, str], dict] = {}
    issues: list[dict] = []
    route_rules: list[dict] = []

    if len(index) != len(resources):
        issues.append(_issue("DUPLICATE_RESOURCE_ID", "동일한 리소스 ID가 중복되었습니다."))

    for res in sorted(index.values(), key=lambda item: item.id):
        if res.resource_type not in VISIBLE_TYPES:
            continue
        nodes[res.id] = {
            "id": res.id,
            "resource_type": "route_table" if res.resource_type == "default_route_table" else res.resource_type,
            "original_resource_type": res.resource_type,
            "name": res.name,
            "provider": res.provider,
            "synthetic": False,
        }

    def add_edge(source: str, target: str, relation: str, kind: str, **extra):
        if source not in nodes or target not in nodes:
            issues.append(_issue(
                "UNRESOLVED_TOPOLOGY_LINK",
                "연결 양쪽의 리소스를 확인할 수 없어 표시하지 않았습니다.",
                source=source, target=target, relation=relation,
            ))
            return
        key = (source, target, relation, kind)
        if key not in edges:
            edges[key] = {
                "source": source,
                "target": target,
                "relation": relation,
                "kind": kind,
                "packet_traversable": False,
                **extra,
            }

    def resolve_parent(res, attr: str, expected: set[str]) -> str | None:
        raw = res.attributes.get(attr)
        if raw is None:
            return None
        ref = get_reference(raw)
        if not ref or ref not in index:
            issues.append(_issue(
                "UNRESOLVED_PARENT_REFERENCE",
                "부모 리소스 참조가 없거나 해석되지 않습니다.",
                resource=res.id, attribute=attr,
            ))
            return None
        if index[ref].resource_type not in expected:
            issues.append(_issue(
                "WRONG_PARENT_TYPE",
                "참조한 부모 리소스의 유형이 올바르지 않습니다.",
                resource=res.id, parent=ref, attribute=attr,
            ))
            return None
        return ref

    # 1. 네트워크 구조와 구성 리소스의 배치만 연결한다.
    for res in sorted(index.values(), key=lambda r: r.id):
        if res.id not in nodes or res.resource_type not in PARENT_RELATIONS:
            continue
        attr, expected, relation, kind = PARENT_RELATIONS[res.resource_type]
        parent = resolve_parent(res, attr, expected)
        if parent:
            add_edge(parent, res.id, relation, kind)

    # 2. Subnet에 적용되는 Route Table은 routing_analyzer와 같은 선택 규칙 사용.
    for subnet in sorted(
        (r for r in index.values() if r.resource_type == "subnet"),
        key=lambda r: r.id,
    ):
        vpc = get_reference(subnet.attributes.get("vpc_id"))
        if not vpc or vpc not in index or index[vpc].resource_type != "vpc":
            continue
        table_id = find_route_table(resources, subnet.id)
        if not table_id:
            issues.append(_issue(
                "UNRESOLVED_ROUTE_TABLE_SELECTION",
                "적용 Route Table을 결정하지 못했습니다.", subnet=subnet.id,
            ))
            continue
        if table_id.startswith("implicit_main:"):
            expected_id = f"implicit_main:{vpc}"
            if table_id != expected_id:
                issues.append(_issue("CROSS_VPC_ROUTE_TABLE", "다른 VPC의 기본 테이블을 참조합니다.", subnet=subnet.id))
                continue
            if table_id not in nodes:
                nodes[table_id] = {
                    "id": table_id,
                    "resource_type": "route_table",
                    "original_resource_type": "implicit_main_route_table",
                    "name": "AWS 기본 Main Route Table (가상)",
                    "provider": "aws",
                    "synthetic": True,
                }
                add_edge(vpc, table_id, "contains", "structure", inferred=True)
            provenance = "implicit_main"
        elif table_id in index and index[table_id].resource_type in {"route_table", "default_route_table"}:
            table = index[table_id]
            table_vpc_attr = "default_route_table_id" if table.resource_type == "default_route_table" else "vpc_id"
            table_vpc = get_reference(table.attributes.get(table_vpc_attr))
            if table_vpc != vpc:
                issues.append(_issue(
                    "CROSS_VPC_ROUTE_TABLE",
                    "Subnet과 Route Table이 동일 VPC에 속하는지 확인할 수 없습니다.",
                    subnet=subnet.id, route_table=table_id,
                ))
                continue
            explicit = any(
                r.resource_type == "route_table_association"
                and get_reference(r.attributes.get("subnet_id")) == subnet.id
                for r in resources
            )
            provenance = "explicit" if explicit else (
                "managed_default" if table.resource_type == "default_route_table" else "main_override"
            )
        else:
            issues.append(_issue(
                "UNRESOLVED_ROUTE_TABLE",
                "Route Table 리소스를 찾지 못했습니다.",
                subnet=subnet.id, route_table=table_id,
            ))
            continue
        add_edge(subnet.id, table_id, "uses_route_table", "routing_configuration", selection=provenance)

    # 3. 보안그룹 참조는 정책 적용 관계이지 패킷 전송 홉이 아니다.
    for res in sorted(index.values(), key=lambda r: r.id):
        if res.resource_type not in {"instance", "network_interface"}:
            continue
        for field in ("vpc_security_group_ids", "security_groups"):
            raw_ids = res.attributes.get(field, []) or []
            if not isinstance(raw_ids, list):
                raw_ids = [raw_ids]
            for value in raw_ids:
                sg_id = get_reference(value)
                if sg_id and sg_id in index and index[sg_id].resource_type == "security_group":
                    add_edge(sg_id, res.id, "applies_to", "policy_attachment")
                else:
                    issues.append(_issue(
                        "UNRESOLVED_SECURITY_GROUP",
                        "Security Group 적용 관계를 확인할 수 없습니다.",
                        resource=res.id, attribute=field,
                    ))

    # 4. 라우팅 규칙은 별도 데이터로 보존한다. Route Table -> Gateway 연결선을
    #    실제 패킷 이동선으로 만들지 않는다.
    def record_route(table_id: str, source: str, route: dict):
        destination = route.get("cidr_block") or route.get("destination_cidr_block")
        destinations_other = [k for k in ("destination_prefix_list_id", "ipv6_cidr_block", "destination_ipv6_cidr_block") if route.get(k)]
        targets = [(key, route[key]) for key in TARGET_KEYS if route.get(key) is not None]
        status = "RESOLVED"
        target = None
        target_kind = targets[0][0] if len(targets) == 1 else None
        if len(targets) != 1 or (destination is None and not destinations_other):
            status = "UNKNOWN"
        elif target_kind == "target" and targets[0][1] == "local":
            target = "local"
        elif target_kind == "gateway_id" and targets[0][1] == "local":
            target = "local"
        else:
            target = get_reference(targets[0][1])
            if target not in index:
                status = "UNKNOWN"
        if destination is None:
            status = "UNKNOWN"  # IPv4 이외 경로는 추후 단계에서 해석
        record = {
            "route_table": table_id,
            "source": source,
            "destination": destination,
            "target": target,
            "target_kind": target_kind,
            "status": status,
            "packet_traversable": False,
        }
        route_rules.append(record)
        if status == "UNKNOWN":
            issues.append(_issue(
                "UNRESOLVED_ROUTE_RULE", "라우팅 대상 또는 목적지 조건을 해석하지 못했습니다.",
                route_table=table_id, source=source,
            ))

    for res in sorted(index.values(), key=lambda r: r.id):
        if res.resource_type in {"route_table", "default_route_table"}:
            inline = res.attributes.get("route", []) or []
            if isinstance(inline, list):
                for route in inline:
                    if isinstance(route, dict):
                        record_route(res.id, res.id, route)
                    else:
                        issues.append(_issue("INVALID_ROUTE_BLOCK", "Route Block 형식이 올바르지 않습니다.", route_table=res.id))
            else:
                issues.append(_issue("INVALID_ROUTE_BLOCK", "Route Block이 목록이 아닙니다.", route_table=res.id))
        elif res.resource_type == "route":
            table_id = get_reference(res.attributes.get("route_table_id"))
            if table_id not in nodes or not table_id or nodes[table_id]["resource_type"] != "route_table":
                issues.append(_issue(
                    "UNRESOLVED_ROUTE_TABLE", "독립 Route의 Route Table 참조가 유효하지 않습니다.",
                    resource=res.id,
                ))
            else:
                record_route(table_id, res.id, res.attributes)

    return {
        "graph_type": "network_configuration_topology",
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": [edges[k] for k in sorted(edges)],
        "route_rules": sorted(route_rules, key=lambda item: (item["route_table"], item["source"], str(item["destination"]))),
        "issues": issues,
        "metadata": {
            "packet_path_available": False,
            "all_edges_are_configuration_relationships": True,
            "note": "Topology는 인프라 배치와 정책 관계이며 패킷 경유 경로가 아닙니다.",
        },
    }
__CLOUDPATH_PHASE25_NETWORK_GRAPH_ANALYZER_PY__
echo "[WRITE] backend/analyzer/network_graph_analyzer.py"

if [[ -f "backend/analyzer/graph_analyzer.py" ]]; then
  cp "backend/analyzer/graph_analyzer.py" "backend/analyzer/graph_analyzer.py.bak.$STAMP"
  echo "[BACKUP] backend/analyzer/graph_analyzer.py.bak.$STAMP"
fi
cat > "backend/analyzer/graph_analyzer.py" <<'__CLOUDPATH_PHASE25_GRAPH_ANALYZER_PY__'
"""Phase 2-5 정규화된 두 종류의 그래프를 제공하는 진입점."""

from backend.analyzer.network_graph_analyzer import analyze_network_graph
from backend.analyzer.reference_graph_analyzer import analyze_reference_graph


def analyze_graphs(resources):
    """Terraform 참조 관계와 AWS 네트워크 구성 관계를 각각 반환한다."""
    return {
        "reference_graph": analyze_reference_graph(resources),
        "network_graph": analyze_network_graph(resources),
    }
__CLOUDPATH_PHASE25_GRAPH_ANALYZER_PY__
echo "[WRITE] backend/analyzer/graph_analyzer.py"

if [[ -f "tests/test_graph_analyzer.py" ]]; then
  cp "tests/test_graph_analyzer.py" "tests/test_graph_analyzer.py.bak.$STAMP"
  echo "[BACKUP] tests/test_graph_analyzer.py.bak.$STAMP"
fi
cat > "tests/test_graph_analyzer.py" <<'__CLOUDPATH_PHASE25_TEST_GRAPH_ANALYZER_PY__'
"""Phase 2-5: 참조 그래프 / 네트워크 구성 그래프 분리 검증."""

import json

from backend.analyzer.graph_analyzer import analyze_graphs
from backend.analyzer.network_graph_analyzer import analyze_network_graph
from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
from backend.models.infrastructure import InfrastructureResource


def r(resource_id, resource_type, **attributes):
    return InfrastructureResource(
        id=resource_id,
        provider="aws",
        type="network",
        resource_type=resource_type,
        name=resource_id.split(".")[-1],
        attributes=attributes,
    )


def example():
    return [
        r("aws_vpc.main", "vpc", cidr_block="10.0.0.0/16"),
        r("aws_subnet.public", "subnet", vpc_id="${aws_vpc.main.id}", cidr_block="10.0.1.0/24"),
        r("aws_internet_gateway.igw", "internet_gateway", vpc_id="${aws_vpc.main.id}"),
        r("aws_route_table.public", "route_table", vpc_id="${aws_vpc.main.id}",
          route=[{"cidr_block": "0.0.0.0/0", "gateway_id": "${aws_internet_gateway.igw.id}"}]),
        r("aws_route_table_association.public", "route_table_association",
          subnet_id="${aws_subnet.public.id}", route_table_id="${aws_route_table.public.id}"),
    ]


def edge(graph, source, target, relation):
    return next(
        (e for e in graph["edges"] if e["source"] == source and e["target"] == target and e["relation"] == relation),
        None,
    )


def test_reference_graph_direction_and_path():
    graph = analyze_reference_graph(example())
    link = edge(graph, "aws_subnet.public", "aws_vpc.main", "references")
    assert link is not None
    assert link["attribute_paths"] == ["vpc_id"]
    assert link["packet_traversable"] is False


def test_reference_graph_nested_and_repeated_reference_deduplicated():
    resources = example() + [
        r("aws_security_group.web", "security_group", vpc_id="${aws_vpc.main.id}",
          ingress=[{"from": "${aws_subnet.public.id}", "to": "${aws_subnet.public.id}"}])
    ]
    graph = analyze_reference_graph(resources)
    link = edge(graph, "aws_security_group.web", "aws_subnet.public", "references")
    assert link["attribute_paths"] == ["ingress[0].from", "ingress[0].to"]
    assert len([e for e in graph["edges"] if e["source"] == "aws_security_group.web" and e["target"] == "aws_subnet.public"]) == 1


def test_reference_graph_unresolved_not_invented_as_node():
    resources = example() + [r("aws_instance.web", "instance", subnet_id="${aws_subnet.missing.id}")]
    graph = analyze_reference_graph(resources)
    assert not any(n["id"] == "aws_subnet.missing" for n in graph["nodes"])
    assert not any(e["target"] == "aws_subnet.missing" for e in graph["edges"])
    assert any(i["code"] == "UNRESOLVED_RESOURCE_REFERENCE" and i["target"] == "aws_subnet.missing" for i in graph["issues"])


def test_reference_graph_variables_are_not_fake_resource_nodes():
    resources = example() + [r("aws_instance.web", "instance", subnet_id="${var.subnet_id}")]
    graph = analyze_reference_graph(resources)
    assert any(item["expression_root"] == "var.subnet_id" for item in graph["external_inputs"])
    assert not any(n["id"] == "var.subnet_id" for n in graph["nodes"])


def test_network_graph_is_not_a_terraform_dependency_graph():
    graph = analyze_network_graph(example())
    assert edge(graph, "aws_vpc.main", "aws_subnet.public", "contains")
    assert edge(graph, "aws_subnet.public", "aws_route_table.public", "uses_route_table")
    assert not any(e["relation"] == "references" for e in graph["edges"])
    assert not any(e["packet_traversable"] for e in graph["edges"])
    assert graph["metadata"]["packet_path_available"] is False
    assert not any(e["source"] == "aws_route_table.public" and e["target"] == "aws_internet_gateway.igw" for e in graph["edges"])


def test_network_graph_route_rules_are_data_not_hops():
    graph = analyze_network_graph(example())
    assert len(graph["route_rules"]) == 1
    rule = graph["route_rules"][0]
    assert rule["status"] == "RESOLVED"
    assert rule["target"] == "aws_internet_gateway.igw"
    assert rule["packet_traversable"] is False


def test_network_graph_standalone_route_rule():
    resources = example()
    resources[3].attributes["route"] = []
    resources.append(r("aws_route.internet", "route",
                       route_table_id="${aws_route_table.public.id}",
                       destination_cidr_block="0.0.0.0/0",
                       gateway_id="${aws_internet_gateway.igw.id}"))
    graph = analyze_network_graph(resources)
    assert graph["route_rules"][0]["source"] == "aws_route.internet"
    assert graph["route_rules"][0]["status"] == "RESOLVED"
    assert not any(n["id"] == "aws_route.internet" for n in graph["nodes"])


def test_implicit_main_is_explicitly_synthetic_and_never_a_packet_hop():
    resources = [
        r("aws_vpc.main", "vpc", cidr_block="10.0.0.0/16"),
        r("aws_subnet.public", "subnet", vpc_id="${aws_vpc.main.id}", cidr_block="10.0.1.0/24"),
    ]
    graph = analyze_network_graph(resources)
    synthetic = next(n for n in graph["nodes"] if n["id"] == "implicit_main:aws_vpc.main")
    assert synthetic["synthetic"] is True
    link = edge(graph, "aws_subnet.public", "implicit_main:aws_vpc.main", "uses_route_table")
    assert link["selection"] == "implicit_main"
    assert link["packet_traversable"] is False


def test_managed_default_route_table_is_selected():
    resources = [
        r("aws_vpc.main", "vpc", cidr_block="10.0.0.0/16"),
        r("aws_subnet.public", "subnet", vpc_id="${aws_vpc.main.id}"),
        r("aws_default_route_table.main", "default_route_table",
          default_route_table_id="${aws_vpc.main.default_route_table_id}"),
    ]
    graph = analyze_network_graph(resources)
    link = edge(graph, "aws_subnet.public", "aws_default_route_table.main", "uses_route_table")
    assert link["selection"] == "managed_default"
    assert not any(n["synthetic"] for n in graph["nodes"])


def test_main_route_override_selected_without_explicit():
    resources = example()
    resources = [r for r in resources if r.resource_type != "route_table_association"]
    resources.append(r("aws_main_route_table_association.main", "main_route_table_association",
                       vpc_id="${aws_vpc.main.id}", route_table_id="${aws_route_table.public.id}"))
    graph = analyze_network_graph(resources)
    assert edge(graph, "aws_subnet.public", "aws_route_table.public", "uses_route_table")["selection"] == "main_override"


def test_conflicting_associations_are_unknown_not_arbitrarily_chosen():
    resources = example() + [
        r("aws_route_table_association.duplicate", "route_table_association",
          subnet_id="${aws_subnet.public.id}", route_table_id="${aws_route_table.public.id}")
    ]
    graph = analyze_network_graph(resources)
    assert not any(e["relation"] == "uses_route_table" for e in graph["edges"])
    assert any(issue["code"] == "UNRESOLVED_ROUTE_TABLE_SELECTION" for issue in graph["issues"])


def test_cross_vpc_association_rejected():
    resources = example() + [r("aws_vpc.other", "vpc", cidr_block="10.2.0.0/16")]
    resources[3].attributes["vpc_id"] = "${aws_vpc.other.id}"
    graph = analyze_network_graph(resources)
    assert not any(e["relation"] == "uses_route_table" for e in graph["edges"])
    assert any(i["code"] == "CROSS_VPC_ROUTE_TABLE" for i in graph["issues"])


def test_security_group_is_policy_attachment_not_packet_hop():
    resources = example() + [
        r("aws_security_group.web", "security_group", vpc_id="${aws_vpc.main.id}"),
        r("aws_instance.web", "instance", subnet_id="${aws_subnet.public.id}",
          vpc_security_group_ids=["${aws_security_group.web.id}"]),
    ]
    graph = analyze_network_graph(resources)
    assert edge(graph, "aws_subnet.public", "aws_instance.web", "contains")
    link = edge(graph, "aws_security_group.web", "aws_instance.web", "applies_to")
    assert link["kind"] == "policy_attachment"
    assert link["packet_traversable"] is False


def test_unresolved_route_target_is_reported_not_visualized():
    resources = example()
    resources[3].attributes["route"][0]["gateway_id"] = "${aws_internet_gateway.missing.id}"
    graph = analyze_network_graph(resources)
    assert graph["route_rules"][0]["status"] == "UNKNOWN"
    assert any(i["code"] == "UNRESOLVED_ROUTE_RULE" for i in graph["issues"])
    assert not any(n["id"] == "aws_internet_gateway.missing" for n in graph["nodes"])


def test_unresolved_parent_is_not_attached_to_fake_vpc():
    graph = analyze_network_graph([r("aws_subnet.lonely", "subnet", vpc_id="${var.vpc_id}")])
    assert not graph["edges"]
    assert any(i["code"] == "UNRESOLVED_PARENT_REFERENCE" for i in graph["issues"])


def test_combined_graphs_json_serializable_and_separate():
    graphs = analyze_graphs(example())
    assert set(graphs) == {"reference_graph", "network_graph"}
    assert json.loads(json.dumps(graphs, ensure_ascii=False))["network_graph"]["graph_type"] == "network_configuration_topology"
    assert graphs["reference_graph"]["graph_type"] == "resource_reference"
__CLOUDPATH_PHASE25_TEST_GRAPH_ANALYZER_PY__
echo "[WRITE] tests/test_graph_analyzer.py"

if [[ -f "docs/PHASE_2_5_DESIGN.md" ]]; then
  cp "docs/PHASE_2_5_DESIGN.md" "docs/PHASE_2_5_DESIGN.md.bak.$STAMP"
  echo "[BACKUP] docs/PHASE_2_5_DESIGN.md.bak.$STAMP"
fi
cat > "docs/PHASE_2_5_DESIGN.md" <<'__CLOUDPATH_PHASE25_PHASE_2_5_DESIGN_MD__'
# Phase 2-5 — 참조 그래프와 네트워크 구성 그래프의 분리

## 목적

CloudPath Analyzer의 배포 전 가상 인프라 재현·시각화를 위해 **Terraform 코드 참조**와 **AWS 네트워크 구성의 의미**를 분리한다.

- 실제 AWS 인프라를 생성하거나 AWS API를 호출하지 않는다.
- Phase 2-4의 `analyze_communication` 및 35개 기존 테스트 인터페이스를 수정하지 않는다.
- 두 그래프 모두 현재 **구성 그래프**이며, 실제 패킷 경로를 예측하는 forwarding graph는 아니다.
- `packet_traversable=false`를 모든 연결선에 적용하여 시각화가 구성 관계를 패킷 홉으로 잘못 표시하지 않도록 한다.

## 신규 파일

- `backend/analyzer/reference_graph_analyzer.py`: `analyze_reference_graph(resources)`
- `backend/analyzer/network_graph_analyzer.py`: `analyze_network_graph(resources)`
- `backend/analyzer/graph_analyzer.py`: `analyze_graphs(resources)`
- `tests/test_graph_analyzer.py`: 자동 검증 16개

모든 상대 경로의 프로젝트 루트는 `/home/soldesk/cloudpath-analyzer`이다.

## API

```python
from backend.iac.terraform_parser import parse_terraform
from backend.analyzer.graph_analyzer import analyze_graphs

resources = parse_terraform('samples/terraform/main.tf')
graphs = analyze_graphs(resources)
reference = graphs['reference_graph']
network = graphs['network_graph']
```

### Reference graph

- `nodes`: Terraform이 선언한 리소스만 수록
- `edges`: 어떤 리소스가 다른 리소스를 참조하는지 (`relation=references`)
- `attribute_paths`: 참조가 발견된 속성 경로
- `external_inputs`: `var`, `local`, `module`, `data` 등 현재 파서가 해석하지 않은 입력
- `issues`: 없는 리소스 참조·중복 ID 등

참조 대상이 없는 경우 **없는 리소스를 생성하지 않는다**. 예: `aws_subnet.missing` 참조는 그래프 연결선이 아니라 `issues`에 기록한다.

### Network graph

- `nodes`: VPC, Subnet, Route Table, IGW, NAT GW, EC2, ENI, SG, NACL 등 표시 가능한 리소스
- `edges`: `contains`, `attached_to`, `uses_route_table`, `applies_to` 등 의미론적 구성 관계
- `route_rules`: Route Table 인라인 경로와 별도 `aws_route` 경로의 목적지·대상 메타데이터
- `issues`: 부모 연결 실패, 중복 연결, VPC 불일치, 미해결 라우팅 대상
- `metadata.packet_path_available=false`: **현재는 패킷 경로를 생성하지 않음**

`aws_route` 및 Route Table Association은 별도 전달 홉이 아니라 **라우팅 구성**으로 해석한다. SG는 **정책 적용 관계**이며 패킷이 SG 노드로 직접 이동한다고 주장하지 않는다.

### 암묵적 Main Route Table

Subnet에 명시적 연결이 없고 별도 메인 테이블도 지정되지 않으면 `routing_analyzer.find_route_table()`과 같은 기준으로 `implicit_main:aws_vpc.*` 노드를 생성한다. 이 노드는 실제 AWS 리소스가 아니라 추론된 논리 객체이므로 `synthetic=true`로 표시한다. 기존 VPC의 실측 정보를 대체하지 않는다.

## Phase 2-4와의 관계

- `analyze_route`와 `analyze_communication`은 변경하지 않는다.
- 네트워크 그래프 연결선은 `forwarding.hops`로 자동 변환하지 않는다.
- 향후 패킷 경로 시뮬레이터는 그래프의 구성 관계와 `route_rules`를 **입력 자료**로 활용하되, IP/포트/라우팅/정책 평가를 거쳐 실제 예상 홉을 따로 계산해야 한다.
- `findings`, `evidence`, `coverage`, `PREDICTED_PATH` 및 `CONDITIONAL_CHECK` 구분은 계속 유지한다.

## 기존 API 호환성

기존 `backend/analyzer/topology_analyzer.py`의 `analyze_topology()`는 **변경하지 않는다**. 기존 단일 그래프는 과거 호환용으로 남아 있으며, **신규 시각화/패킷 분석에는 `analyze_graphs()`를 사용한다**. 전환 후 기존 출력의 사용 여부를 점검해 제거 또는 지원 중단을 결정한다.

## 자동 테스트

신규 테스트 16개는 다음을 검증한다.

- Terraform 참조와 속성 경로 인식, 중복 참조 제거, 미해결 참조 표시
- 변수 값을 임의로 리소스로 간주하지 않음
- 네트워크 배치 관계와 라우팅 구성 관계 분리
- 독립 `aws_route`, Main Route Table, 기본 Main Route Table 표시
- 중복 Association·다른 VPC 테이블 선택 방지
- SG 정책 연결선을 패킷 이동선으로 오인하지 않음
- 미확인 다음 홉은 `UNKNOWN` 유지
- 결과 JSON 직렬화 및 그래프의 독립성

사용자 환경 기준: 기존 35개 + 신규 16개 = 전체 **51개** 테스트 목표.

## 이번 단계에서 하지 않는 일

- 종단 간 패킷 경로, SG/NACL/IAM/CORS의 실제 판정
- HCL 변수·`for_each`·`count`·모듈 계산; Terraform Plan JSON 지원
- ENI/인스턴스/서브넷 간 실제 패킷 전달 홉 추론
- VPC 간 Peering/Transit Gateway/VPN/복수 CIDR/IPv6의 완전한 모델
- 미지원 서비스와 구성을 임의로 정상 연결 처리
- UI 구현 (Phase 3에 본격 착수)

## 다음 단계

- `Phase 3`: 동일 인프라 모델로 토폴로지를 시각화하는 기본 UI 구현
- 그래프의 시각적 관계와 실제 forwarding 결과가 분리되었는지 지속 검증
- 이후 SG/NACL과 Packet Forwarding 엔진을 단계적으로 연결
__CLOUDPATH_PHASE25_PHASE_2_5_DESIGN_MD__
echo "[WRITE] docs/PHASE_2_5_DESIGN.md"

if [[ -x .venv/bin/python ]]; then
  PYTHON=.venv/bin/python
else
  PYTHON=python
fi
echo "[CHECK] Python 문법 검사"
"$PYTHON" -m py_compile backend/analyzer/reference_graph_analyzer.py backend/analyzer/network_graph_analyzer.py backend/analyzer/graph_analyzer.py tests/test_graph_analyzer.py
echo "[TEST] 전체 pytest 실행"
"$PYTHON" -m pytest -v
echo "[OK] Phase 2-5 적용 완료"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git status --short
fi
