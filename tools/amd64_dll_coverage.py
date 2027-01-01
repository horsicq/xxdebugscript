#!/usr/bin/env python3
"""Fail-closed AMD64 non-UPX and DLL reconstruction evidence matrix.

A family passes only when every declared producer configuration and adapter has
current capture artifacts, independently checked structure/reference files, and
separate fresh-session execution evidence at an alternate image base.
"""

import argparse
import importlib.util
import json
import os
import sys
from collections import Counter
from pathlib import Path

import native_pe_route_matrix as native
import pack_corpus_runner as runner

SCHEMA = "xxdebugscript.amd64_dll_coverage.v1"
REPORT_SCHEMA = "xxdebugscript.amd64_dll_coverage_report.v1"
EVIDENCE_SCHEMA = "xxdebugscript.amd64_dll_evidence.v1"
ROLES = ("exe", "dll")


class CoverageError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise CoverageError(message)


def sha256_file(path):
    return native.sha256_file(path)


def read_json(path):
    return native.read_json(path)


def is_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(
        character in "0123456789abcdef" for character in value)


def positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def stage(errors, details=None):
    return {"status": "failed" if errors else "passed", "errors": errors,
            "details": details or {}}


def validate_structure(path, role):
    """Inspect the actual output, never trust counts supplied by evidence."""
    layout, checks, error = runner.inspect_pe_detailed(path)
    errors = []
    if error:
        errors.append(error)
    if not layout:
        return {"role": role, "errors": errors}, errors
    if layout.get("machine") != 0x8664:
        errors.append("output is not AMD64")
    if not layout.get("entry_rva"):
        errors.append("entry point is empty")
    is_dll = bool(layout.get("characteristics", 0) & 0x2000)
    if role == "dll" and not is_dll:
        errors.append("COFF DLL characteristic is absent")
    if role == "exe" and is_dll:
        errors.append("evidence role is exe but output is a DLL")
    relocations = checks.get("relocations", {})
    if not positive_int(relocations.get("dir64_entries")):
        errors.append("DIR64 relocations are absent")
    if relocations.get("dir64_complete") is not True:
        errors.append("one or more absolute AMD64 pointers lack DIR64 relocations")
    alternate = relocations.get("alternate_base") or {}
    if not alternate.get("checked") or not alternate.get("ok"):
        errors.append("alternate-base DIR64 validation did not pass")
    delay = checks.get("delay_imports", {})
    if role == "dll":
        exports = checks.get("exports", {})
        tls = checks.get("tls", {})
        if not positive_int(exports.get("named")):
            errors.append("named exports are absent")
        if not positive_int(exports.get("ordinal_only")):
            errors.append("ordinal-only exports are absent")
        if not positive_int(exports.get("forwarded")):
            errors.append("forwarded exports are absent")
        if not positive_int(tls.get("callbacks")):
            errors.append("TLS callbacks are absent")
        if not positive_int(delay.get("descriptor_count")):
            errors.append("delay imports are absent")
    if role == "dll" and delay.get("descriptor_count") and 4 not in delay.get("iat_alignments", []):
        errors.append("the DLL fixture does not exercise a four-byte-aligned AMD64 IAT")
    details = {
        "role": role,
        "machine": "amd64" if layout.get("machine") == 0x8664 else layout.get("machine"),
        "dll": is_dll,
        "entry_rva": layout.get("entry_rva"),
        "exports": checks.get("exports"),
        "delay_imports": delay,
        "relocations": relocations,
        "tls": checks.get("tls"),
        "errors": errors,
    }
    return details, errors


def artifact(record, field, corpus):
    """Return (relative path, current hash, error) for a replayable artifact."""
    relative = record.get(field)
    expected = record.get(field + "_sha256")
    if not isinstance(relative, str) or not relative or os.path.isabs(relative):
        return "", "", field + " must be a relative corpus path"
    normalized = os.path.normpath(relative)
    if normalized == ".." or normalized.startswith(".." + os.sep):
        return "", "", field + " escapes the corpus"
    if not is_digest(expected):
        return "", "", field + "_sha256 is missing or invalid"
    path = Path(corpus) / normalized
    if not path.is_file():
        return relative, "", field + " is missing: " + relative
    current = sha256_file(path)
    if current != expected:
        return relative, current, field + " hash differs from current corpus content"
    return relative.replace(os.sep, "/"), current, ""


def load_evidence(path):
    if not path:
        return []
    records = native.load_records(path)
    for number, record in records:
        require(record.get("schema") == EVIDENCE_SCHEMA,
                "evidence line %d has the wrong schema" % number)
    return records


def capture_stage(record, family, configuration, route, corpus):
    errors = []
    capture = record.get("capture")
    if not isinstance(capture, dict):
        return stage(["capture evidence is missing"])
    if record.get("status") != "verified" or capture.get("status") != "passed":
        errors.append("capture/unpack status is not verified/passed")
    if capture.get("owned") is not True:
        errors.append("capture is not declared owned/reference-licensed")
    if capture.get("producer") != family["producer"]:
        errors.append("capture producer differs from the reviewed family")
    if capture.get("producer_version") != configuration["producer_version"]:
        errors.append("capture producer version differs from the configuration")
    if capture.get("options") != configuration["options"]:
        errors.append("capture options differ from the configuration")
    if not isinstance(capture.get("captured_at"), str) or not capture["captured_at"]:
        errors.append("capture timestamp is missing")
    if record.get("script_sha256") != route["script_sha256"]:
        errors.append("script hash is stale")
    input_path, input_hash, artifact_error = artifact(record, "input", corpus)
    if artifact_error:
        errors.append(artifact_error)
    return stage(errors, {"input": input_path, "input_sha256": input_hash,
                          "captured_at": capture.get("captured_at")})


def structure_stage(record, configuration, corpus):
    errors = []
    structure = record.get("structure")
    if not isinstance(structure, dict):
        return stage(["structural comparison evidence is missing"])
    if structure.get("status") != "passed" or structure.get("reference_match") is not True:
        errors.append("structural comparison is not passed/reference-matched")
    output_path, output_hash, output_error = artifact(record, "output", corpus)
    reference_path, reference_hash, reference_error = artifact(record, "reference", corpus)
    if output_error:
        errors.append(output_error)
    if reference_error:
        errors.append(reference_error)
    details = {}
    if not output_error:
        details, inspect_errors = validate_structure(Path(corpus) / output_path, configuration["role"])
        errors.extend(inspect_errors)
    if not output_error and not reference_error:
        output_layout, output_layout_error = runner.inspect_pe(Path(corpus) / output_path)
        reference_layout, reference_layout_error = runner.inspect_pe(Path(corpus) / reference_path)
        if output_layout_error or reference_layout_error:
            errors.append("cannot compare output/reference layouts")
        else:
            match, mismatches = runner.compare_reference(output_layout, reference_layout)
            details["layout_match"] = match
            if mismatches:
                errors.append("reference layout mismatch: " + ", ".join(mismatches))
    details["output"] = output_path
    details["output_sha256"] = output_hash
    details["reference"] = reference_path
    details["reference_sha256"] = reference_hash
    return stage(errors, details)


def fresh_session_stage(record, configuration, structure_result):
    errors = []
    fresh = record.get("fresh_session")
    if not isinstance(fresh, dict):
        return stage(["fresh-session execution evidence is missing"])
    if fresh.get("status") != "passed":
        errors.append("fresh-session execution did not pass")
    if fresh.get("new_process") is not True:
        errors.append("execution was not demonstrated in a new process")
    if fresh.get("alternate_base") is not True:
        errors.append("execution at an alternate image base was not demonstrated")
    expected_output = structure_result["details"].get("output_sha256")
    if not expected_output or fresh.get("output_sha256") != expected_output:
        errors.append("fresh-session evidence is not bound to the checked output")
    if not isinstance(fresh.get("started_at"), str) or not fresh["started_at"]:
        errors.append("fresh-session start timestamp is missing")
    if configuration["role"] == "dll":
        for field in ("dll_main", "named_exports", "ordinal_exports", "forwarded_exports"):
            if fresh.get(field) is not True:
                errors.append("fresh-session DLL check failed or is missing: " + field)
        if not positive_int(fresh.get("tls_callbacks")):
            errors.append("fresh-session TLS callback execution is absent")
        if not positive_int(fresh.get("delay_imports")):
            errors.append("fresh-session delay-import execution is absent")
    return stage(errors, {"started_at": fresh.get("started_at"),
                          "output_sha256": fresh.get("output_sha256")})


def evaluate_record(record, family, configuration, route, corpus):
    capture = capture_stage(record, family, configuration, route, corpus)
    structure = structure_stage(record, configuration, corpus)
    fresh = fresh_session_stage(record, configuration, structure)
    return {"capture": capture, "structure": structure, "fresh_session": fresh}


def validate_manifest(manifest, manifest_path):
    manifest_path = Path(manifest_path).resolve()
    source_root = manifest_path.parent
    require(manifest.get("schema") == SCHEMA, "unsupported AMD64/DLL coverage schema")
    native_path = source_root / manifest.get("native_manifest", "native-pe-routes.json")
    native_manifest = read_json(native_path)
    native.validate_manifest(native_manifest, native_path)
    native_routes = {route["script"]: route for route in native_manifest["routes"]}
    expected = {script for script, route in native_routes.items()
                if "amd64" in route["machine_types"] and script != "PE/packer_UPX_win.ds"}
    families = manifest.get("families")
    require(isinstance(families, list), "families must be a list")
    family_map = {}
    for family in families:
        require(isinstance(family, dict), "family entries must be objects")
        script = family.get("script")
        require(script in expected, "family is not a non-UPX AMD64 native route: %r" % script)
        require(script not in family_map, "duplicate family: %s" % script)
        require(family.get("producer") == native_routes[script]["producer"],
                "%s producer differs from native manifest" % script)
        configurations = family.get("configurations")
        require(isinstance(configurations, list), "%s configurations must be a list" % script)
        identifiers = set()
        for configuration in configurations:
            require(isinstance(configuration, dict), "%s configuration must be an object" % script)
            identifier = configuration.get("id")
            require(isinstance(identifier, str) and identifier and identifier not in identifiers,
                    "%s has an empty/duplicate configuration id" % script)
            identifiers.add(identifier)
            require(isinstance(configuration.get("producer_version"), str)
                    and configuration["producer_version"], "%s needs a producer version" % identifier)
            require(isinstance(configuration.get("options"), str), "%s needs options" % identifier)
            require(configuration.get("role") in ROLES, "%s has an invalid role" % identifier)
        family_map[script] = family
    require(set(family_map) == expected,
            "non-UPX AMD64 family classification differs: missing=%s stale=%s" %
            (sorted(expected - set(family_map)), sorted(set(family_map) - expected)))

    references = manifest.get("reference_fixtures")
    require(isinstance(references, list) and references, "reference_fixtures must be nonempty")
    reference_reports = []
    for reference in references:
        require(isinstance(reference, dict), "reference fixture must be an object")
        for field in ("path", "sha256", "generator", "generator_sha256", "producer",
                      "producer_version", "options"):
            require(isinstance(reference.get(field), str) and reference[field],
                    "reference fixture lacks " + field)
        path = source_root / reference["path"]
        generator_path = source_root / reference["generator"]
        require(path.is_file() and sha256_file(path) == reference["sha256"],
                "reference fixture is missing or stale: %s" % path)
        require(generator_path.is_file() and sha256_file(generator_path) == reference["generator_sha256"],
                "reference generator is missing or stale: %s" % generator_path)
        spec = importlib.util.spec_from_file_location("owned_amd64_dll_fixture", str(generator_path))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        require(module.build() == path.read_bytes(),
                "owned fixture is not reproducible from its generator: %s" % path)
        details, errors = validate_structure(path, "dll")
        reference_reports.append({"path": reference["path"], "sha256": reference["sha256"],
                                  "producer": reference["producer"],
                                  "producer_version": reference["producer_version"],
                                  "options": reference["options"],
                                  "status": "failed" if errors else "passed",
                                  "structure": details})
    return {"source_root": source_root, "native_routes": native_routes,
            "families": family_map, "reference_reports": reference_reports}


AMD64_FAMILY_NOTES = {
    "PE/packer_MPRESS_win.ds":
        "AMD64 x64 EXE replay is verified via native-pe-routes.json public_test fixtures, but strict "
        "three-stage AMD64/DLL evidence is not declared: MPress 2.19 refuses DLLs with TLS callbacks "
        "('TLS callbacks are not supported in this version'), and its DLL dumps have forwarder strings "
        "outside DataDirectory[0] bounds and stripped live .reloc (no alternate-base load); MPress x64 "
        "DLL .pdata Unwind V2 records are now accepted by the rebuilder",
    "PE/packer_UPX_win.ds":
        "UPX is excluded from the non-UPX family set",
}


def adapter_reason(adapter_report):
    if adapter_report["status"] == "passed":
        return ""
    if not adapter_report.get("latest"):
        return "%s: missing_fixture (no evidence records for this configuration and adapter)" % adapter_report["adapter"]
    stage_problems = []
    for name, result in adapter_report["latest"].get("stages", {}).items():
        if result.get("status") != "passed":
            errors = result.get("errors") or ["stage status=%s" % result.get("status")]
            stage_problems.append("%s: %s" % (name, "; ".join(str(e)[:200] for e in errors[:2])))
    if not stage_problems:
        stage_problems.append("adapter status=%s" % adapter_report["status"])
    return "%s: %s" % (adapter_report["adapter"], " | ".join(stage_problems))


def build_report(manifest_path, evidence_path=None, corpus=None):
    manifest_path = Path(manifest_path).resolve()
    manifest = read_json(manifest_path)
    validated = validate_manifest(manifest, manifest_path)
    require(bool(evidence_path) == bool(corpus), "external evidence needs both --evidence and --corpus")
    records = load_evidence(evidence_path)
    attached = set()
    family_reports = []
    for script in sorted(validated["families"]):
        family = validated["families"][script]
        route = validated["native_routes"][script]
        configuration_reports = []
        for configuration in family["configurations"]:
            adapter_reports = []
            for adapter in route["adapters"]:
                candidates = []
                for number, record in records:
                    if (record.get("script") == script and record.get("adapter") == adapter
                            and record.get("configuration") == configuration["id"]):
                        candidates.append((number, record))
                        attached.add(number)
                candidates.sort(key=lambda item: (str(item[1].get("timestamp") or ""), item[0]))
                if candidates:
                    number, latest = candidates[-1]
                    stages = evaluate_record(latest, family, configuration, route, corpus)
                    status = ("passed" if all(item["status"] == "passed" for item in stages.values())
                              else "failed")
                    result = {"line": number, "timestamp": latest.get("timestamp"), "stages": stages}
                else:
                    status = "missing_fixture"
                    result = None
                adapter_entry = {"adapter": adapter, "status": status, "latest": result}
                adapter_entry["reason"] = adapter_reason(adapter_entry)
                adapter_reports.append(adapter_entry)
            states = [item["status"] for item in adapter_reports]
            config_status = ("passed" if states and all(value == "passed" for value in states)
                             else "failed" if "failed" in states else "missing_fixture")
            config_report = dict(configuration, execution=adapter_reports, status=config_status)
            config_report["reason"] = ("" if config_status == "passed" else
                                       "; ".join(item["reason"] for item in adapter_reports if item["reason"]))
            configuration_reports.append(config_report)
        states = [item["status"] for item in configuration_reports]
        status = ("passed" if states and all(value == "passed" for value in states)
                  else "failed" if "failed" in states else "missing_fixture")
        if status == "passed":
            reason = ""
        elif not configuration_reports:
            reason = ("no producer configurations with replayable AMD64/DLL capture evidence are declared "
                      "for this family; left unverified, not considered working")
            note = AMD64_FAMILY_NOTES.get(script)
            if note:
                reason += "; " + note
        else:
            reason = "; ".join(item["reason"] for item in configuration_reports if item["reason"])
        family_reports.append({"script": script, "producer": family["producer"], "status": status,
                               "configurations": configuration_reports, "reason": reason})
    status_counts = Counter(item["status"] for item in family_reports)
    stage_counts = Counter()
    for family in family_reports:
        for configuration in family["configurations"]:
            for adapter in configuration["execution"]:
                if adapter["latest"]:
                    for name, result in adapter["latest"]["stages"].items():
                        stage_counts[name + ":" + result["status"]] += 1
    unattached = [{"line": number, "script": record.get("script"),
                   "configuration": record.get("configuration")}
                  for number, record in records if number not in attached]
    report = {
        "schema": REPORT_SCHEMA,
        "manifest_sha256": sha256_file(manifest_path),
        "summary": {
            "families": len(family_reports),
            "status_counts": dict(sorted(status_counts.items())),
            "verified_families": status_counts["passed"],
            "reference_fixtures": len(validated["reference_reports"]),
            "passed_reference_fixtures": sum(item["status"] == "passed"
                                              for item in validated["reference_reports"]),
            "records": len(records),
            "attached_records": len(attached),
            "unattached_records": len(unattached),
            "stage_status_counts": dict(sorted(stage_counts.items())),
        },
        "reference_fixtures": validated["reference_reports"],
        "rebuild_backlog": [item["script"] for item in family_reports if item["status"] != "passed"],
        "unattached": unattached,
        "families": family_reports,
    }
    return report


def main(argv=None):
    default_manifest = Path(__file__).resolve().parent.parent / "amd64-dll-coverage.json"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(default_manifest))
    parser.add_argument("--evidence", help="AMD64/DLL JSON Lines evidence")
    parser.add_argument("--corpus", help="current external capture/output/reference files")
    parser.add_argument("--output", required=True)
    parser.add_argument("--require-all-verified", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = build_report(args.manifest, args.evidence, args.corpus)
        native.write_report(report, args.output)
        print("AMD64 non-UPX/DLL families: %d; verified: %d; backlog: %d" %
              (report["summary"]["families"], report["summary"]["verified_families"],
               len(report["rebuild_backlog"])))
        if args.require_all_verified and report["rebuild_backlog"]:
            print("AMD64/DLL evidence is incomplete", file=sys.stderr)
            return 1
        if report["summary"]["passed_reference_fixtures"] != report["summary"]["reference_fixtures"]:
            return 2
        return 0
    except (CoverageError, native.MatrixError, OSError, ValueError) as error:
        print("AMD64/DLL coverage matrix: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
