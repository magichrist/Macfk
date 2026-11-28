"""Schema validation tests for the frozen JSON schemas (agent-00 owned).

Valid examples must pass; invalid instances (missing severity, arbitrary
confidence float, unknown status, missing required fields) must fail.
"""

from ._schema_support import EXAMPLES, load_json, validator_for

SCHEMA_TO_VALID = {
    "module_manifest.schema.json": "valid/module_manifest.json",
    "observation.schema.json": "valid/observation.json",
    "event.schema.json": "valid/event.json",
    "finding.schema.json": "valid/finding.json",
    "evidence.schema.json": "valid/evidence.json",
    "ioc.schema.json": "valid/ioc.json",
    "detection_rule.schema.json": "valid/detection_rule.json",
    "module_result.schema.json": "valid/module_result.json",
}

INVALID_CASES = [
    ("finding.schema.json", "invalid/finding_missing_severity.json"),
    ("ioc.schema.json", "invalid/ioc_confidence_float.json"),
    ("module_result.schema.json", "invalid/module_result_unknown_status.json"),
    ("observation.schema.json", "invalid/observation_missing_timestamp.json"),
    ("detection_rule.schema.json", "invalid/detection_rule_confidence_float.json"),
]


def test_valid_examples_pass_their_schemas() -> None:
    for schema_name, example_rel in SCHEMA_TO_VALID.items():
        validator = validator_for(schema_name)
        instance = load_json(EXAMPLES / example_rel)
        errors = sorted(validator.iter_errors(instance), key=lambda e: str(e.path))
        assert not errors, (
            f"{example_rel} failed {schema_name}: {errors[0].message if errors else ''}"
        )


def test_invalid_instances_fail() -> None:
    for schema_name, invalid_rel in INVALID_CASES:
        validator = validator_for(schema_name)
        instance = load_json(EXAMPLES / invalid_rel)
        assert not validator.is_valid(instance), (
            f"{invalid_rel} unexpectedly passed {schema_name}"
        )


def test_missing_severity_fails_finding_schema() -> None:
    validator = validator_for("finding.schema.json")
    instance = load_json(EXAMPLES / "invalid/finding_missing_severity.json")
    errors = list(validator.iter_errors(instance))
    assert errors, "finding without severity should fail"
    assert any("required" in e.message for e in errors), errors


def test_arbitrary_confidence_float_fails() -> None:
    cases = [
        ("ioc.schema.json", "invalid/ioc_confidence_float.json"),
        ("detection_rule.schema.json", "invalid/detection_rule_confidence_float.json"),
    ]
    for schema_name, invalid_rel in cases:
        validator = validator_for(schema_name)
        instance = load_json(EXAMPLES / invalid_rel)
        errors = list(validator.iter_errors(instance))
        assert errors, f"{invalid_rel} should fail {schema_name}"
        assert any(
            "confidence" in str(e.path) or "not of type" in e.message for e in errors
        ), errors


def test_unknown_status_fails_module_result_schema() -> None:
    validator = validator_for("module_result.schema.json")
    instance = load_json(EXAMPLES / "invalid/module_result_unknown_status.json")
    errors = list(validator.iter_errors(instance))
    assert errors, "unknown module result status should fail"
    assert any("not one of" in e.message for e in errors), errors
