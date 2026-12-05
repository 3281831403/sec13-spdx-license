"""Public smoke tests for SPDX document admission."""

from __future__ import annotations

import hashlib

import pytest

from spdxdoc import (
    STAGES,
    check_relationships,
    evaluate_licenses,
    judge_policy,
    normalize_id,
    parse_document,
    parse_expression,
    parse_packages,
    profile,
    run_spdx,
)

SHA1A = "a" * 40
SHA1B = "b" * 40
SHA256A = "1" * 64
SHA256B = "2" * 64
SHA256C = "3" * 64
CORE = "SPDXRef-core"
LIB = "SPDXRef-lib"
TOOL = "SPDXRef-tool"
ROOT = "SPDXRef-DOCUMENT"


def pkg(spdxid, name, version, concluded="MIT", declared="MIT", sha1=SHA1A, sha256=SHA256A):
    return {
        "SPDXID": spdxid,
        "name": name,
        "version": version,
        "licenseConcluded": concluded,
        "licenseDeclared": declared,
        "checksums": {"SHA1": sha1, "SHA256": sha256},
    }


def rel(source, kind, target):
    return {
        "spdxElementId": source,
        "relationshipType": kind,
        "relatedSpdxElement": target,
    }


def doc(packages, relationships, valid_until=1000, version=4, spdx="SPDX-2.3"):
    return {
        "spdxVersion": spdx,
        "dataLicense": "CC0-1.0",
        "version": version,
        "validUntil": valid_until,
        "packages": list(packages),
        "relationships": list(relationships),
    }


def describe(*targets):
    return [rel(ROOT, "DESCRIBES", target) for target in targets]


def test_profile_identifiers_and_expression_atoms():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["spdx_versions"] == ["SPDX-2.2", "SPDX-2.3"]
    assert front["data_license"] == "CC0-1.0"
    assert front["checksum_algs"] == ["SHA1", "SHA256"]

    assert normalize_id("SPDXRef-core") == "SPDXRef-core"
    assert normalize_id("SPDXRef-A.b-9") == "SPDXRef-A.b-9"
    for bad in ("core", "SPDXRef-", "SPDXRef--x", "SPDXRef-x_1", "SPDXRef-" + "x" * 50):
        with pytest.raises(ValueError):
            normalize_id(bad)

    assert parse_expression("MIT") == ("id", "MIT")
    assert parse_expression("LicenseRef-acme") == ("id", "LicenseRef-acme")
    assert parse_expression("GPL-2.0-only WITH Classpath-exception-2.0") == (
        "with",
        "GPL-2.0-only",
        "Classpath-exception-2.0",
    )
    for bad in ("mit", "LicenseRef-", "LicenseRef-x_1", "MIT WITH nope", "MIT AND", "AND MIT"):
        with pytest.raises(ValueError):
            parse_expression(bad)


def test_expression_precedence_groups_and_association():
    mit = ("id", "MIT")
    apache = ("id", "Apache-2.0")
    bsd = ("id", "BSD-3-Clause")

    assert parse_expression("MIT OR Apache-2.0 AND BSD-3-Clause") == (
        "or",
        mit,
        ("and", apache, bsd),
    )
    assert parse_expression("MIT AND Apache-2.0 OR BSD-3-Clause") == (
        "or",
        ("and", mit, apache),
        bsd,
    )
    assert parse_expression("MIT AND Apache-2.0 AND BSD-3-Clause") == (
        "and",
        ("and", mit, apache),
        bsd,
    )
    assert parse_expression("(MIT OR Apache-2.0) AND BSD-3-Clause") == (
        "and",
        ("or", mit, apache),
        bsd,
    )
    assert parse_expression("((MIT))") == mit
    assert parse_expression("MIT OR (Apache-2.0 AND BSD-3-Clause)") == (
        "or",
        mit,
        ("and", apache, bsd),
    )
    with pytest.raises(ValueError):
        parse_expression("MIT AND (Apache-2.0")
    with pytest.raises(ValueError):
        parse_expression("()")


def test_package_shape_identifiers_and_checksums():
    packages = [pkg(CORE, "core", "1.0"), pkg(LIB, "lib", "2.0", sha256=SHA256B)]
    state = parse_packages(parse_document(doc(packages, describe(CORE))))
    assert state["state"] == "packages" and state["stages"] == list(STAGES[:2])
    assert [item["id"] for item in state["packages"]] == [CORE, LIB]
    assert state["ids"] == [CORE, LIB]

    twins = [
        pkg("SPDXRef-Core", "core", "1.0"),
        pkg("SPDXRef-core", "core", "2.0"),
        pkg(LIB, "lib", "2.0"),
    ]
    assert len(parse_packages(parse_document(doc(twins, describe(LIB))))["packages"]) == 3

    with pytest.raises(ValueError):
        parse_packages(parse_document(doc([pkg(CORE, "core", "1.0"), pkg(CORE, "core", "2.0")], describe(CORE))))

    for bad in (
        pkg(CORE, "core", "1.0", sha1="a" * 39),
        pkg(CORE, "core", "1.0", sha1="A" * 40),
        pkg(CORE, "core", "1.0", sha256="b" * 63),
        pkg(CORE, "core", "1.0", sha256="C" * 64),
        pkg(CORE, "core", "1.0", concluded="MIT OR"),
        pkg(CORE, "core", "1.0", declared="MIT AND (Apache-2.0"),
    ):
        with pytest.raises(ValueError):
            parse_packages(parse_document(doc([bad], describe(CORE))))

    missing = pkg(CORE, "core", "1.0")
    del missing["checksums"]["SHA1"]
    with pytest.raises(ValueError):
        parse_packages(parse_document(doc([missing], describe(CORE))))


def test_relationships_root_reachability_and_duplicates():
    packages = [pkg(CORE, "core", "1.0"), pkg(LIB, "lib", "2.0"), pkg(TOOL, "tool", "3.0")]
    edges = describe(CORE) + [rel(CORE, "DEPENDS_ON", LIB), rel(LIB, "CONTAINS", TOOL)]
    graph = check_relationships(parse_packages(parse_document(doc(packages, edges))))
    assert graph["state"] == "relationships" and graph["stages"] == list(STAGES[:3])
    assert graph["root"] == CORE
    assert graph["order"] == [CORE, LIB, TOOL]
    assert graph["levels"] == {CORE: 0, LIB: 1, TOOL: 2}
    assert graph["edges"][CORE] == [LIB]

    unreachable = describe(CORE) + [rel(CORE, "DEPENDS_ON", LIB)]
    with pytest.raises(ValueError):
        check_relationships(parse_packages(parse_document(doc(packages, unreachable))))

    doubled = describe(CORE) + [
        rel(CORE, "DEPENDS_ON", LIB),
        rel(LIB, "CONTAINS", TOOL),
        rel(CORE, "DEPENDS_ON", LIB),
    ]
    with pytest.raises(ValueError):
        check_relationships(parse_packages(parse_document(doc(packages, doubled))))

    for broken in (
        describe(CORE, LIB),
        [rel(CORE, "DEPENDS_ON", LIB)],
        describe(CORE) + [rel(CORE, "CONTAINS", CORE)],
        describe(CORE) + [rel(CORE, "MENTIONS", LIB)],
        describe(CORE) + [rel(CORE, "CONTAINS", "SPDXRef-ghost")],
        describe(CORE) + [rel(ROOT, "DEPENDS_ON", LIB)],
    ):
        with pytest.raises(ValueError):
            check_relationships(parse_packages(parse_document(doc(packages, broken))))


def test_expression_evaluation_policy_and_verdict():
    packages = [
        pkg(CORE, "core", "1.0", "(MIT OR Apache-2.0)", "MIT"),
        pkg(LIB, "lib", "2.0", "MIT", "GPL-2.0-only", sha256=SHA256B),
        pkg(TOOL, "tool", "3.0", "MIT", "MIT", sha256=SHA256C),
    ]
    document = doc(
        packages,
        describe(CORE) + [rel(CORE, "DEPENDS_ON", LIB), rel(LIB, "CONTAINS", TOOL)],
    )
    graph = check_relationships(parse_packages(parse_document(document)))

    narrow = evaluate_licenses(graph, ("MIT",))
    assert narrow["state"] == "expressions" and narrow["stages"] == list(STAGES[:4])
    assert narrow["allowed"] == ["MIT"]
    judged = judge_policy(narrow, "relaxed", now=0)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:5])
    assert judged["weak"] == [LIB]

    with pytest.raises(ValueError):
        judge_policy(narrow, "strict", now=0)
    with pytest.raises(ValueError):
        judge_policy(narrow, "relaxed", now=1000)
    assert judge_policy(narrow, "relaxed", now=999)["weak"] == [LIB]
    with pytest.raises(ValueError):
        judge_policy(narrow, "relaxed", now=0, floor=5)
    with pytest.raises(ValueError):
        judge_policy(narrow, "loose")

    wide = evaluate_licenses(graph, ("MIT", "Apache-2.0"))
    assert wide["allowed"] == ["Apache-2.0", "MIT"]
    out = run_spdx(document, "relaxed", now=0, allowed=("MIT", "Apache-2.0"))
    assert out["state"] == "accepted" and out["stages"] == list(STAGES)
    assert out["order"] == [CORE, LIB, TOOL] and out["weak"] == [LIB]
    joined = "|".join(
        f"{spdxid}={digest}"
        for spdxid, digest in ((CORE, SHA256A), (LIB, SHA256B), (TOOL, SHA256C))
    )
    assert out["digest"] == hashlib.sha256(joined.encode("ascii")).hexdigest()

    denied = run_spdx(document, "relaxed", now=0, allowed=("Apache-2.0",))
    assert denied["state"] == "rejected" and denied["stage"] == "expressions"
    assert denied["stages"] == list(STAGES[:4])
    assert denied["order"] == [] and denied["weak"] == [] and denied["digest"] == ""

    stopped = run_spdx(dict(document, dataLicense="MIT"), "relaxed", now=0)
    assert stopped["stage"] == "document" and stopped["stages"] == ["document"]