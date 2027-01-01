#!/usr/bin/env python3
"""Validate and report native PE script routes and their replayable evidence.

Public fixture evidence comes from pack_corpus_runner JSONL records.  An
external corpus must supply both its mapping database and current files: a
verified record without a matching, replayable fixture is never a pass.
"""

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pack_corpus_runner

SCHEMA = "xxdebugscript.native_pe_routes.v1"
REPORT_SCHEMA = "xxdebugscript.native_pe_route_report.v1"
ADAPTERS = ("--emul", "--debug-emul")
COVERAGE_CLASSES = ("public_test", "external_private_corpus", "documentation_only",
                    "no_replayable_fixture")
EXCLUSIONS = ("managed", "test_utility", "example")
MACHINES = ("i386", "amd64", "ia64", "arm", "arm64")
ROLES = ("exe", "dll")
FAILURE_STATUSES = set(pack_corpus_runner.FAILURE_STATUSES)


class MatrixError(ValueError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slash(value):
    return str(value or "").replace("\\", "/")


def basename(value):
    return slash(value).rstrip("/").rsplit("/", 1)[-1]


def normalized(value):
    if not value:
        return ""
    return os.path.normcase(os.path.normpath(str(value)))


def is_list_of_strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def require(condition, message):
    if not condition:
        raise MatrixError(message)


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as stream:
            value = json.load(stream)
    except (OSError, json.JSONDecodeError) as error:
        raise MatrixError("cannot read JSON %s: %s" % (path, error))
    require(isinstance(value, dict), "%s must contain an object" % path)
    return value


def validate_manifest(manifest, manifest_path):
    """Validate metadata, hashes and complete PE script classification."""
    manifest_path = Path(manifest_path).resolve()
    source_root = manifest_path.parent
    require(manifest.get("schema") == SCHEMA, "unsupported native route manifest schema")
    require(manifest.get("adapters") == list(ADAPTERS),
            "manifest adapters must list --emul and --debug-emul in order")
    require(tuple(manifest.get("coverage_classes", ())) == COVERAGE_CLASSES,
            "manifest coverage classes are incomplete")
    script_root = source_root / manifest.get("script_root", "debugscripts")
    fixture_root = source_root / manifest.get("fixture_root", ".")
    routes = manifest.get("routes")
    excluded = manifest.get("excluded_scripts")
    require(isinstance(routes, list) and routes, "manifest routes must be a nonempty list")
    require(isinstance(excluded, dict), "manifest excluded_scripts must be an object")

    route_names = set()
    script_hashes = {}
    for route in routes:
        require(isinstance(route, dict), "each route must be an object")
        script = route.get("script")
        require(isinstance(script, str) and script.startswith("PE/") and script.endswith(".ds")
                and "/" not in script[3:], "invalid native route script: %r" % script)
        require(script not in route_names, "duplicate native route: %s" % script)
        route_names.add(script)
        for field in ("producer", "script_version", "kind", "version_scope", "options",
                      "coverage", "priority", "script_sha256"):
            require(isinstance(route.get(field), str), "%s lacks string %s" % (script, field))
        require(route["producer"] and route["kind"] and route["priority"],
                "%s has empty producer/kind/priority" % script)
        require(route["coverage"] in COVERAGE_CLASSES, "%s has invalid coverage" % script)
        require(is_list_of_strings(route.get("machine_types"))
                and set(route["machine_types"]) <= set(MACHINES),
                "%s has invalid machine_types" % script)
        require(is_list_of_strings(route.get("roles")) and set(route["roles"]) <= set(ROLES),
                "%s has invalid roles" % script)
        require(is_list_of_strings(route.get("producer_versions")),
                "%s has invalid producer_versions" % script)
        require(is_list_of_strings(route.get("adapters"))
                and len(set(route["adapters"])) == len(route["adapters"])
                and set(route["adapters"]) <= set(ADAPTERS),
                "%s has invalid adapters" % script)
        require(isinstance(route.get("rebuild"), bool), "%s rebuild must be boolean" % script)
        script_path = script_root / script
        require(script_path.is_file(), "%s does not exist at %s" % (script, script_path))
        script_hash = sha256_file(script_path)
        require(route["script_sha256"] == script_hash,
                "%s metadata hash is stale; review and refresh the manifest" % script)
        script_hashes[script] = script_hash

        fixtures = route.get("fixtures")
        require(isinstance(fixtures, dict), "%s lacks fixtures" % script)
        require(isinstance(fixtures.get("positive"), list)
                and isinstance(fixtures.get("negative"), list),
                "%s positive/negative fixtures must be lists" % script)
        for fixture in fixtures["positive"]:
            require(isinstance(fixture, dict), "%s positive fixture must be an object" % script)
            for field in ("path", "sha256", "machine", "role", "producer_version", "options"):
                require(isinstance(fixture.get(field), str),
                        "%s positive fixture lacks string %s" % (script, field))
            require(fixture["machine"] in MACHINES and fixture["role"] in ROLES,
                    "%s positive fixture has invalid machine/role" % script)
            require(len(fixture["sha256"]) == 64 and fixture["producer_version"],
                    "%s positive fixture needs a SHA-256 and producer version" % script)
            path = fixture_root / fixture["path"]
            require(path.is_file(), "%s fixture is missing: %s" % (script, path))
            require(sha256_file(path) == fixture["sha256"],
                    "%s fixture hash differs from manifest: %s" % (script, path))
        for fixture in fixtures["negative"]:
            require(isinstance(fixture, dict) and isinstance(fixture.get("path"), str)
                    and is_list_of_strings(fixture.get("cases")) and fixture["cases"],
                    "%s negative fixture needs a path and cases" % script)
            require((fixture_root / fixture["path"]).is_file(),
                    "%s negative fixture is missing: %s" % (script, fixture["path"]))
        if route["coverage"] == "public_test":
            require(fixtures["positive"] and route["adapters"],
                    "%s public coverage needs positive fixtures and adapters" % script)
        elif route["coverage"] in ("documentation_only", "no_replayable_fixture"):
            require(not fixtures["positive"],
                    "%s declares %s with positive fixtures" % (script, route["coverage"]))

    for script, classification in excluded.items():
        require(isinstance(script, str) and script.startswith("PE/") and script.endswith(".ds"),
                "invalid excluded script: %r" % script)
        require(classification in EXCLUSIONS, "%s has invalid exclusion" % script)
        require(script not in route_names, "%s is both routed and excluded" % script)
    actual = {"PE/" + path.name for path in (script_root / "PE").glob("*.ds") if path.is_file()}
    classified = route_names | set(excluded)
    require(actual == classified,
            "PE script classification differs: missing=%s stale=%s" %
            (sorted(actual - classified), sorted(classified - actual)))
    return {
        "source_root": source_root,
        "script_root": script_root,
        "fixture_root": fixture_root,
        "script_hashes": script_hashes,
        "route_names": route_names,
    }


def load_records(path):
    if not path:
        return []
    records = []
    try:
        with open(path, "r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise MatrixError("invalid JSONL at %s:%d: %s" % (path, line_number, error))
                require(isinstance(record, dict), "JSONL record at line %d is not an object" % line_number)
                records.append((line_number, record))
    except OSError as error:
        raise MatrixError("cannot read results %s: %s" % (path, error))
    return records


def public_fixture(route, fixture):
    path = Path(fixture["path"])
    return {
        "source": "public_test",
        "path": fixture["path"],
        "sha256": fixture["sha256"],
        "options": fixture["options"],
        "adapters": list(route["adapters"]),
        "input_names": {normalized(fixture["path"]), normalized(path.name)},
        "basename": path.name,
        "reference": "",
        "reference_sha256": "",
        "script_paths": set(),
        "match_basename": True,
        "exists": True,
    }


def external_fixtures(routes_by_basename, database, corpus, script_dir):
    """Turn external database rows into current, hash-checked fixtures."""
    rows = pack_corpus_runner.load_database(database, corpus, "")
    # Keep every database row: duplicate rows share evidence but remain visible.
    fixtures = {}
    ignored = []
    for number, row in enumerate(rows, 1):
        route = routes_by_basename.get(basename(row["script"]).casefold())
        if route is None:
            ignored.append({"row": number, "reason": "not_a_native_route"})
            continue
        adapter = row.get("adapter") or "--emul"
        if adapter not in route["adapters"]:
            ignored.append({"row": number, "reason": "unsupported_adapter"})
            continue
        script_path = row["script"]
        if not os.path.isabs(script_path):
            script_path = os.path.join(script_dir, script_path)
        input_path = row["input"] if os.path.isabs(row["input"]) else os.path.join(corpus, row["input"])
        reference = row.get("reference") or ""
        reference_path = reference if not reference or os.path.isabs(reference) else os.path.join(corpus, reference)
        exists = os.path.isfile(input_path)
        fixture = {
            "source": "external_private_corpus",
            "path": slash(row["input"]),
            "sha256": sha256_file(input_path) if exists else "",
            "options": row.get("options") or "",
            "adapters": [adapter],
            "input_names": {normalized(row["input"]), normalized(input_path)},
            "basename": basename(row["input"]),
            "reference": normalized(reference_path),
            "reference_sha256": sha256_file(reference_path) if reference_path and os.path.isfile(reference_path) else "",
            "script_paths": {normalized(script_path)},
            "match_basename": False,
            "exists": exists,
            "database_row": number,
        }
        fixtures.setdefault(route["script"], []).append(fixture)
    return fixtures, ignored


def record_adapter(record):
    return record.get("adapter_text", record.get("adapter", "--emul"))


def record_key(item):
    number, record = item
    return str(record.get("timestamp") or ""), number


def matches(record, route, fixture):
    if basename(record.get("script", "")).casefold() != basename(route["script"]).casefold():
        return False
    if fixture["script_paths"] and normalized(record.get("script", "")) not in fixture["script_paths"]:
        return False
    if record_adapter(record) not in fixture["adapters"]:
        return False
    if (record.get("options") or "") != fixture["options"]:
        return False
    record_input = normalized(record.get("input", ""))
    if (record_input not in fixture["input_names"] and
            (not fixture["match_basename"] or basename(record_input) != fixture["basename"])):
        return False
    record_reference = normalized(record.get("reference", ""))
    return record_reference == fixture["reference"]


def evidence_problem(record, fixture, script_hash):
    if not fixture["exists"] or not fixture["sha256"]:
        return "fixture_missing"
    if record.get("script_sha256") != script_hash:
        return "script_changed"
    if record.get("sha256") != fixture["sha256"]:
        return "input_changed"
    if fixture["reference"] and not fixture["reference_sha256"]:
        return "reference_missing"
    if fixture["reference_sha256"] or record.get("reference_sha256"):
        if record.get("reference_sha256") != fixture["reference_sha256"]:
            return "reference_changed"
    return ""


def sanitized_record(record, fixture, problem=""):
    result = {
        "timestamp": record.get("timestamp"),
        "status": record.get("status", "unknown"),
        "adapter": record_adapter(record),
        "fixture": fixture["path"],
        "coverage": fixture["source"],
        "sha256": record.get("sha256", ""),
        "script_sha256": record.get("script_sha256", ""),
        "reference_sha256": record.get("reference_sha256", ""),
        "output_sha256": record.get("output_sha256", ""),
        "options": record.get("options") or "",
        "attempt": record.get("attempt"),
        "returncode": record.get("returncode"),
        "error": record.get("error"),
    }
    if problem:
        result["evidence_error"] = problem
    return result


def evaluate_fixture(route, fixture, records, script_hash):
    candidates = [item for item in records if matches(item[1], route, fixture)]
    candidates.sort(key=record_key)
    verified = []
    for item in candidates:
        record = item[1]
        if record.get("status") == "verified" and not evidence_problem(record, fixture, script_hash):
            verified.append(item)
    latest = candidates[-1] if candidates else None
    last_verified = verified[-1] if verified else None
    state = "unverified"
    latest_out = None
    if latest:
        record = latest[1]
        problem = evidence_problem(record, fixture, script_hash)
        if problem:
            state = "stale" if problem != "fixture_missing" else "missing_fixture"
        elif record.get("status") == "verified":
            state = "verified"
        elif record.get("status") == "duplicate":
            state = "duplicate"
        else:
            state = "failed"
        latest_out = sanitized_record(record, fixture, problem)
    return {
        "fixture": fixture["path"],
        "coverage": fixture["source"],
        "database_row": fixture.get("database_row"),
        "status": state,
        "latest_result": latest_out,
        "last_verified": (sanitized_record(last_verified[1], fixture) if last_verified else None),
        "_candidates": [item[0] for item in candidates],
    }


def adapter_status(fixtures):
    if not fixtures:
        return "unverified"
    states = [fixture["status"] for fixture in fixtures]
    if all(state == "verified" for state in states):
        return "verified"
    if any(state == "failed" for state in states):
        return "failed"
    if any(state in ("stale", "missing_fixture") for state in states):
        return "stale"
    if any(state == "verified" for state in states):
        return "partial"
    if any(state == "duplicate" for state in states):
        return "duplicate"
    return "unverified"


def route_status(adapters):
    if not adapters:
        return "unverified"
    states = [adapter["status"] for adapter in adapters]
    if all(state == "verified" for state in states):
        return "verified"
    if any(state == "failed" for state in states):
        return "failed"
    if any(state == "stale" for state in states):
        return "stale"
    if any(state in ("verified", "partial") for state in states):
        return "partial"
    return "unverified"


KNOWN_ROUTE_REASONS = {
    "PE/protector_VMProtect_win.ds":
        "disabled fail-closed VMProtect entry point: accepts only externally supplied transition "
        "information and marks remaining virtualized code; no automatic profiles exist and the result "
        "is not devirtualization",
    "PE/protector_VMProtect_win_auto.ds":
        "no validated VMProtect auto-unpack profile is enabled; no owned file with known producer version, "
        "options and unprotected original is supplied, and output would not be devirtualization",
    "PE/protector_PESpin_win.ds":
        "on the available PESpin 1.33 corpus (in_bcc/in_fpc/in_nim/in_rust/in_tcc) the unpack script fails "
        "with 'target exited before the restored entry was reached' or 'invalid Delphi RTL resume state' "
        "(script scope is restored MSVC/Delphi code); PESpin 1.33 emulation is covered by a separate test",
    "PE/packer_Petite_win.ds":
        "Petite candidates unpack in both adapters, but the corpus folder supplies no pack.log/pack.bat "
        "and the producer version cannot be verified from evidence",
    "PE/protector_QuickPack_NT_win.ds":
        "QuickPack 0.1 candidates in F:/tests/packers are rejected (they are not QuickPack NT)",
}


def adapter_reason(adapter_report):
    if adapter_report["status"] == "verified":
        return ""
    fixtures = adapter_report["fixtures"]
    adapter = adapter_report["adapter"]
    if not fixtures:
        return "%s: no positive fixture is declared for this adapter" % adapter
    counts = Counter(item["status"] for item in fixtures)
    detail = ", ".join("%s=%d" % pair for pair in sorted(counts.items()))
    errors = []
    for item in fixtures:
        latest = item.get("latest_result") or {}
        message = latest.get("evidence_error") or latest.get("error")
        if not message and item["status"] == "verified":
            continue
        if not message:
            message = "fixture status %s without a passing record" % item["status"]
        message = str(message)
        if message not in errors and len(errors) < 2:
            errors.append(message[:240])
    text = "%s: status=%s (%s)" % (adapter, adapter_report["status"], detail)
    if errors:
        text += "; " + " | ".join(errors)
    return text


def route_reason(route, route_report, adapter_reports):
    if route_report["status"] == "verified":
        return ""
    parts = [adapter_reason(adapter) for adapter in adapter_reports
             if adapter["status"] != "verified"]
    parts = [part for part in parts if part]
    if not adapter_reports:
        parts.append("route declares no verification adapters")
    if route["fixtures"]["positive"] and not any(item.get("latest_result") for adapter in adapter_reports
                                                 for item in adapter["fixtures"]):
        parts.append("declared positive fixtures have no records in the supplied results; "
                     "run pack_corpus_runner with --verify-command and pass --results")
    if not route["fixtures"]["positive"] and route["coverage"] != "external_private_corpus":
        parts.append("no verified replayable positive fixture is attached for this route (coverage=%s); "
                     "left unverified, not considered working" % route["coverage"])
    known = KNOWN_ROUTE_REASONS.get(route["script"])
    if known:
        parts.append(known)
    if not parts:
        parts.append("route is not verified in the supplied results (status=%s)" % route_report["status"])
    return "; ".join(parts)


def build_report(manifest_path, results_path=None, database=None, corpus=None, script_dir=None):
    manifest_path = Path(manifest_path).resolve()
    manifest = read_json(manifest_path)
    validated = validate_manifest(manifest, manifest_path)
    require(bool(database) == bool(corpus), "external evidence needs both --database and --corpus")
    records = load_records(results_path)
    routes = manifest["routes"]
    by_basename = {basename(route["script"]).casefold(): route for route in routes}
    require(len(by_basename) == len(routes), "native route basenames must be unique")
    external = {}
    ignored_rows = []
    if database:
        external, ignored_rows = external_fixtures(
            by_basename, database, corpus,
            script_dir or str(validated["script_root"] / "PE"))

    route_reports = []
    attached_lines = set()
    for route in routes:
        fixtures = [public_fixture(route, fixture) for fixture in route["fixtures"]["positive"]]
        fixtures.extend(external.get(route["script"], []))
        adapter_reports = []
        for adapter in route["adapters"]:
            selected = [dict(fixture, adapters=[adapter]) for fixture in fixtures
                        if adapter in fixture["adapters"]]
            fixture_reports = [evaluate_fixture(route, fixture, records,
                                                validated["script_hashes"][route["script"]])
                               for fixture in selected]
            for fixture_report in fixture_reports:
                attached_lines.update(fixture_report.pop("_candidates"))
            latest_items = [(item["latest_result"], item) for item in fixture_reports
                            if item["latest_result"]]
            verified_items = [(item["last_verified"], item) for item in fixture_reports
                              if item["last_verified"]]
            latest_items.sort(key=lambda pair: (str(pair[0].get("timestamp") or ""),
                                                pair[1]["fixture"]))
            verified_items.sort(key=lambda pair: (str(pair[0].get("timestamp") or ""),
                                                  pair[1]["fixture"]))
            adapter_entry = {
                "adapter": adapter,
                "status": adapter_status(fixture_reports),
                "fixtures": fixture_reports,
                "latest_result": latest_items[-1][0] if latest_items else None,
                "last_verified": verified_items[-1][0] if verified_items else None,
            }
            adapter_entry["reason"] = adapter_reason(adapter_entry)
            adapter_reports.append(adapter_entry)
        effective_coverage = route["coverage"]
        if effective_coverage != "public_test" and external.get(route["script"]):
            effective_coverage = "external_private_corpus"
        route_report = {key: value for key, value in route.items() if key != "fixtures"}
        route_report["coverage"] = effective_coverage
        route_report["declared_coverage"] = route["coverage"]
        route_report["fixtures"] = route["fixtures"]
        route_report["execution"] = adapter_reports
        route_report["status"] = route_status(adapter_reports)
        latest = [item["latest_result"] for item in adapter_reports if item["latest_result"]]
        verified = [item["last_verified"] for item in adapter_reports if item["last_verified"]]
        latest.sort(key=lambda item: str(item.get("timestamp") or ""))
        verified.sort(key=lambda item: str(item.get("timestamp") or ""))
        route_report["latest_result"] = latest[-1] if latest else None
        route_report["last_verified"] = verified[-1] if verified else None
        route_report["reason"] = route_reason(route, route_report, adapter_reports)
        route_reports.append(route_report)

    status_counts = Counter(route["status"] for route in route_reports)
    coverage_counts = Counter(route["coverage"] for route in route_reports)
    adapter_counts = Counter(item["status"] for route in route_reports for item in route["execution"])
    priority_counts = Counter(route["priority"] for route in route_reports if route["status"] != "verified")
    unattached = []
    for number, record in records:
        if number not in attached_lines:
            unattached.append({"line": number, "script": basename(record.get("script", "")),
                               "input": record.get("input", ""), "adapter": record_adapter(record)})
    report = {
        "schema": REPORT_SCHEMA,
        "manifest_schema": SCHEMA,
        "manifest_sha256": sha256_file(manifest_path),
        "generated_at": utc_now(),
        "complete_classification": True,
        "summary": {
            "routes": len(route_reports),
            "excluded_scripts": len(manifest["excluded_scripts"]),
            "rebuild_routes": sum(route["rebuild"] for route in route_reports),
            "verified_routes": status_counts["verified"],
            "status_counts": dict(sorted(status_counts.items())),
            "coverage_counts": dict(sorted(coverage_counts.items())),
            "adapter_status_counts": dict(sorted(adapter_counts.items())),
            "unverified_priority_counts": dict(sorted(priority_counts.items())),
            "records": len(records),
            "attached_records": len(attached_lines),
            "unattached_records": len(unattached),
            "ignored_external_rows": len(ignored_rows),
        },
        "rebuild_backlog": [route["script"] for route in route_reports
                            if route["rebuild"] and route["status"] != "verified"],
        "unattached": unattached,
        "ignored_external_rows": ignored_rows,
        "routes": route_reports,
    }
    return report


def write_report(report, output):
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if output == "-":
        sys.stdout.write(text)
        return
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv=None):
    default_manifest = Path(__file__).resolve().parent.parent / "native-pe-routes.json"
    parser = argparse.ArgumentParser(description="Report native PE route and fixture verification")
    parser.add_argument("--manifest", default=str(default_manifest))
    parser.add_argument("--results", help="pack_corpus_runner JSON Lines history")
    parser.add_argument("--database", help="external corpus CSV/TSV/JSON mapping database")
    parser.add_argument("--corpus", help="external corpus root; required with --database")
    parser.add_argument("--script-dir", help="base for external database script paths")
    parser.add_argument("--output", required=True, help="report JSON path, or - for stdout")
    parser.add_argument("--require-verified", action="append", default=[], metavar="ROUTE",
                        help="fail unless every declared adapter for ROUTE is verified")
    parser.add_argument("--require-all-verified", action="store_true",
                        help="fail unless every route and declared adapter is verified")
    args = parser.parse_args(argv)
    try:
        report = build_report(args.manifest, args.results, args.database, args.corpus, args.script_dir)
        write_report(report, args.output)
        failures = []
        by_name = {route["script"]: route for route in report["routes"]}
        for name in args.require_verified:
            if name not in by_name:
                raise MatrixError("required route is not in the manifest: %s" % name)
            if by_name[name]["status"] != "verified":
                failures.append("%s=%s" % (name, by_name[name]["status"]))
        if args.require_all_verified:
            failures.extend(route["script"] + "=" + route["status"]
                            for route in report["routes"] if route["status"] != "verified")
        if failures:
            print("native PE route evidence is incomplete: " + ", ".join(failures), file=sys.stderr)
            return 1
        print("native PE routes: %d; verified: %d; unverified/non-passing: %d" %
              (report["summary"]["routes"], report["summary"]["verified_routes"],
               report["summary"]["routes"] - report["summary"]["verified_routes"]))
        return 0
    except (MatrixError, OSError) as error:
        print("native PE route matrix: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
