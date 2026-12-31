"""Validate additive placement and power fixtures with an offline schema registry."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource


HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


schemas = (
    HERE / "schema.json",
    HERE / "runtime-placement.schema.json",
    HERE.parent / "schema.json",
    HERE.parents[2] / "vendor" / "runtime-hosted-v1.schema.json",
)
registry = Registry()
for path in schemas:
    schema = read(path)
    Draft202012Validator.check_schema(schema)
    registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))

wire_id = read(schemas[0])["$id"]
checks = 0
for path in sorted((HERE / "fixtures").glob("*.json")):
    fixtures = read(path)
    for group in ("valid", "invalid"):
        for case in fixtures[group]:
            ref = case["schema"]
            if not ref.startswith("https://"):
                ref = wire_id + "#/$defs/" + ref
            validator = Draft202012Validator({"$ref": ref}, registry=registry,
                                            format_checker=FormatChecker())
            errors = list(validator.iter_errors(case["value"]))
            assert (not errors) == (group == "valid"), (path.name, ref, errors)
            checks += 1
print(f"Validated {checks} placement and power examples.")
