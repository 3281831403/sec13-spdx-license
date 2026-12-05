"""SPDX document admission: identifiers, license expressions and relationships."""

from __future__ import annotations

import hashlib

ERROR = "invalid spdx document"
STAGES = ("document", "packages", "relationships", "expressions", "policy", "verdict")
POLICIES = ("strict", "relaxed")
SPDX_VERSIONS = ("SPDX-2.2", "SPDX-2.3")
DATA_LICENSE = "CC0-1.0"
DOCUMENT_ID = "SPDXRef-DOCUMENT"
LICENSE_IDS = ("MIT", "Apache-2.0", "BSD-3-Clause", "GPL-2.0-only", "MPL-2.0")
EXCEPTIONS = ("Classpath-exception-2.0", "LLVM-exception")
REL_TYPES = ("DESCRIBES", "DEPENDS_ON", "CONTAINS")
CHECKSUM_ALGS = ("SHA1", "SHA256")
CHECKSUM_WIDTHS = {"SHA1": 40, "SHA256": 64}
ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
)
DEFAULT_POLICY = "strict"
MAX_ID = 48
MAX_NAME = 64
MAX_VERSION = 32
MAX_EXPR = 160
MAX_PACKAGES = 24
MAX_RELATIONS = 48
MAX_CLOCK = 10**10
MAX_DOC_VERSION = 10**6
PACKAGE_FIELDS = ("SPDXID", "name", "version", "licenseConcluded", "licenseDeclared", "checksums")
DOCUMENT_FIELDS = ("spdxVersion", "dataLicense", "version", "validUntil", "packages", "relationships")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the accepted versions, licenses and budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "spdx_versions": list(SPDX_VERSIONS),
        "data_license": DATA_LICENSE,
        "license_ids": list(LICENSE_IDS),
        "exceptions": list(EXCEPTIONS),
        "relationship_types": list(REL_TYPES),
        "checksum_algs": list(CHECKSUM_ALGS),
        "max_packages": MAX_PACKAGES,
        "stages": list(STAGES),
    }


def normalize_id(value):
    """Validate one SPDX element identifier and return it unchanged."""
    text = _text(value, MAX_ID)
    if not text.startswith("SPDXRef-"):
        raise ValueError(ERROR)
    suffix = text[len("SPDXRef-"):]
    if not 1 <= len(suffix) <= 40:
        raise ValueError(ERROR)
    if any(char not in ID_CHARS for char in suffix):
        raise ValueError(ERROR)
    if suffix[0] in ".-" or suffix[-1] in ".-":
        raise ValueError(ERROR)
    return text


def _tokens(text):
    tokens = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == " ":
            index += 1
            continue
        if char in "()":
            tokens.append(char)
            index += 1
            continue
        start = index
        while index < len(text) and text[index] not in " ()":
            index += 1
        tokens.append(text[start:index])
    return tokens


def _license_id(token):
    if token in LICENSE_IDS:
        return token
    if not token.startswith("LicenseRef-"):
        raise ValueError(ERROR)
    suffix = token[len("LicenseRef-"):]
    if not 1 <= len(suffix) <= 40:
        raise ValueError(ERROR)
    if any(char not in ID_CHARS for char in suffix):
        raise ValueError(ERROR)
    if suffix[0] in ".-" or suffix[-1] in ".-":
        raise ValueError(ERROR)
    return token


def _exception_id(token):
    if token not in EXCEPTIONS:
        raise ValueError(ERROR)
    return token


def _parse_factor(tokens, index):
    if index >= len(tokens):
        raise ValueError(ERROR)
    token = tokens[index]
    if token == "(":
        node, index = _parse_or(tokens, index + 1)
        if index >= len(tokens) or tokens[index] != ")":
            raise ValueError(ERROR)
        return node, index + 1
    if token in (")", "AND", "OR", "WITH"):
        raise ValueError(ERROR)
    base = _license_id(token)
    index += 1
    if index < len(tokens) and tokens[index] == "WITH":
        if index + 1 >= len(tokens):
            raise ValueError(ERROR)
        exception = _exception_id(tokens[index + 1])
        return ("with", base, exception), index + 2
    return ("id", base), index


def _parse_and(tokens, index):
    node, index = _parse_factor(tokens, index)
    while index < len(tokens) and tokens[index] == "AND":
        right, index = _parse_factor(tokens, index + 1)
        node = ("and", node, right)
    return node, index


def _parse_or(tokens, index):
    node, index = _parse_and(tokens, index)
    while index < len(tokens) and tokens[index] == "OR":
        right, index = _parse_and(tokens, index + 1)
        node = ("or", node, right)
    return node, index


def parse_expression(text):
    """Parse one license expression into an explicit operator tree."""
    if not isinstance(text, str) or not text.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(text) <= MAX_EXPR:
        raise ValueError(ERROR)
    tokens = _tokens(text)
    if not tokens:
        raise ValueError(ERROR)
    node, index = _parse_or(tokens, 0)
    if index != len(tokens):
        raise ValueError(ERROR)
    return node


def parse_document(document):
    """Validate the envelope of one SPDX document."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != set(DOCUMENT_FIELDS):
        raise ValueError(ERROR)
    spec = document["spdxVersion"]
    if not isinstance(spec, str) or spec not in SPDX_VERSIONS:
        raise ValueError(ERROR)
    if document["dataLicense"] != DATA_LICENSE:
        raise ValueError(ERROR)
    version = _count(document["version"], 1, MAX_DOC_VERSION)
    valid_until = _count(document["validUntil"], 0, MAX_CLOCK)
    packages = document["packages"]
    if not isinstance(packages, list) or not 1 <= len(packages) <= MAX_PACKAGES:
        raise ValueError(ERROR)
    relationships = document["relationships"]
    if not isinstance(relationships, list) or not 1 <= len(relationships) <= MAX_RELATIONS:
        raise ValueError(ERROR)
    return {
        "state": "document",
        "stage": "document",
        "stages": list(STAGES[:1]),
        "spec": spec,
        "version": version,
        "validUntil": valid_until,
        "raw_packages": list(packages),
        "raw_relationships": list(relationships),
    }


def _package(entry):
    if not isinstance(entry, dict) or set(entry) != set(PACKAGE_FIELDS):
        raise ValueError(ERROR)
    spdxid = normalize_id(entry["SPDXID"])
    name = _text(entry["name"], MAX_NAME)
    version = _text(entry["version"], MAX_VERSION)
    concluded = parse_expression(entry["licenseConcluded"])
    declared = parse_expression(entry["licenseDeclared"])
    raw = entry["checksums"]
    if not isinstance(raw, dict) or set(raw) != set(CHECKSUM_ALGS):
        raise ValueError(ERROR)
    checksums = {}
    for alg in CHECKSUM_ALGS:
        checksums[alg] = _hexid(raw[alg], CHECKSUM_WIDTHS[alg])
    return {
        "id": spdxid,
        "name": name,
        "version": version,
        "concluded": concluded,
        "declared": declared,
        "checksums": checksums,
    }


def parse_packages(state):
    """Normalize every package and reject identifier collisions."""
    if state.get("state") != "document":
        return state
    packages = []
    ids = []
    for entry in state["raw_packages"]:
        package = _package(entry)
        spdxid = package["id"]
        if spdxid in ids:
            raise ValueError(ERROR)
        ids.append(spdxid)
        packages.append(package)
    return {
        "state": "packages",
        "stage": "packages",
        "stages": list(STAGES[:2]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "packages": packages,
        "ids": sorted(ids),
        "raw_relationships": state["raw_relationships"],
    }


def check_relationships(state):
    """Build the package graph described by the relationship list."""
    if state.get("state") != "packages":
        return state
    ids = list(state["ids"])
    known = set(ids)
    raw = state["raw_relationships"]
    edges = {spdxid: [] for spdxid in ids}
    described = []
    seen = set()
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if set(entry) != {"spdxElementId", "relationshipType", "relatedSpdxElement"}:
            raise ValueError(ERROR)
        source = normalize_id(entry["spdxElementId"])
        target = normalize_id(entry["relatedSpdxElement"])
        kind = entry["relationshipType"]
        if kind not in REL_TYPES:
            raise ValueError(ERROR)
        triple = (source, kind, target)
        if triple in seen:
            raise ValueError(ERROR)
        seen.add(triple)
        if kind == "DESCRIBES":
            if source != DOCUMENT_ID or target not in known:
                raise ValueError(ERROR)
            described.append(target)
            continue
        if source == DOCUMENT_ID or target == DOCUMENT_ID:
            raise ValueError(ERROR)
        if source == target or source not in known or target not in known:
            raise ValueError(ERROR)
        edges[source].append(target)
    if len(described) != 1:
        raise ValueError(ERROR)
    root = described[0]
    levels = {spdxid: None for spdxid in ids}
    levels[root] = 0
    queue = [root]
    cursor = 0
    while cursor < len(queue):
        current = queue[cursor]
        cursor += 1
        for child in edges[current]:
            if levels[child] is None:
                levels[child] = levels[current] + 1
                queue.append(child)
    if any(levels[spdxid] is None for spdxid in ids):
        raise ValueError(ERROR)
    order = sorted(
        ids,
        key=lambda item: (levels[item] if levels[item] is not None else MAX_PACKAGES, item),
    )
    return {
        "state": "relationships",
        "stage": "relationships",
        "stages": list(STAGES[:3]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "packages": state["packages"],
        "root": root,
        "edges": {spdxid: list(edges[spdxid]) for spdxid in order},
        "levels": {spdxid: levels[spdxid] for spdxid in order},
        "order": order,
    }


def _evaluate(node, allowed):
    kind = node[0]
    if kind == "id":
        return node[1] in allowed
    if kind == "with":
        return node[1] in allowed and node[2] in EXCEPTIONS
    if kind == "and":
        return _evaluate(node[1], allowed) and _evaluate(node[2], allowed)
    return _evaluate(node[1], allowed) or _evaluate(node[2], allowed)


def evaluate_licenses(state, allowed):
    """Evaluate every concluded expression against the permitted set."""
    if state.get("state") != "relationships":
        return state
    if isinstance(allowed, str) or not isinstance(allowed, (list, tuple)):
        raise ValueError(ERROR)
    allow = []
    for item in allowed:
        if not isinstance(item, str) or item not in LICENSE_IDS:
            raise ValueError(ERROR)
        if item in allow:
            raise ValueError(ERROR)
        allow.append(item)
    if not allow:
        raise ValueError(ERROR)
    permitted = frozenset(allow)
    for package in state["packages"]:
        if not _evaluate(package["concluded"], permitted):
            raise ValueError(ERROR)
    return {
        "state": "expressions",
        "stage": "expressions",
        "stages": list(STAGES[:4]),
        "spec": state["spec"],
        "version": state["version"],
        "validUntil": state["validUntil"],
        "packages": state["packages"],
        "order": list(state["order"]),
        "root": state["root"],
        "allowed": sorted(allow),
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0, floor=1):
    """Judge declarations, freshness and anti rollback."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "expressions":
        return state
    now = _count(now, 0, MAX_CLOCK)
    floor = _count(floor, 1, MAX_DOC_VERSION)
    if state["validUntil"] <= now:
        raise ValueError(ERROR)
    if state["version"] < floor:
        raise ValueError(ERROR)
    permitted = frozenset(state["allowed"])
    weak = sorted(
        package["id"]
        for package in state["packages"]
        if not _evaluate(package["declared"], permitted)
    )
    if policy == "strict" and weak:
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:5]),
        "policy": policy,
        "version": state["version"],
        "validUntil": state["validUntil"],
        "packages": state["packages"],
        "order": list(state["order"]),
        "weak": weak,
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "order": [],
        "weak": [],
        "digest": "",
    }


def run_spdx(document, policy=DEFAULT_POLICY, now=0, floor=1, allowed=None):
    """Walk document, packages, relationships, expressions, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_document(document)
    except ValueError:
        return _reject("document", "malformed_document")
    try:
        packages = parse_packages(parsed)
    except ValueError:
        return _reject("packages", "malformed_package")
    try:
        graph = check_relationships(packages)
    except ValueError:
        return _reject("relationships", "broken_relationships")
    try:
        evaluated = evaluate_licenses(graph, tuple(LICENSE_IDS) if allowed is None else allowed)
    except ValueError:
        return _reject("expressions", "license_denied")
    try:
        judged = judge_policy(evaluated, policy, now, floor)
    except ValueError:
        return _reject("policy", "policy_denied")
    by_id = {package["id"]: package for package in judged["packages"]}
    joined = "|".join(
        f"{spdxid}={by_id[spdxid]['checksums']['SHA256']}" for spdxid in judged["order"]
    )
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "order": list(judged["order"]),
        "weak": list(judged["weak"]),
        "digest": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }