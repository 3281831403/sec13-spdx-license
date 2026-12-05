"""Public interface for the sec13-spdx-license exercise."""

from .tags import (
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

__all__ = [
    "STAGES",
    "check_relationships",
    "evaluate_licenses",
    "judge_policy",
    "normalize_id",
    "parse_document",
    "parse_expression",
    "parse_packages",
    "profile",
    "run_spdx",
]