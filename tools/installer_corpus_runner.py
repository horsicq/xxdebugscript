#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run installer and self-extractor scripts on an external corpus.

Every sample is started in its own directory by CXWindowsEmulator with the
script of its route from installer-corpus.json.  A sample is verified when the
script succeeds and a file of the known payload appears with the same SHA-256.
The corpus is never executed by the host.

    installer_corpus_runner.py --emulator EXE --corpus DIR --output RESULTS.jsonl
    installer_corpus_runner.py --check RESULTS.jsonl
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "xxdebugscript.installer_corpus.v1"


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_routes(manifest):
    data = json.loads(Path(manifest).read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA or not data.get("routes"):
        raise ValueError(f"{manifest}: not a {SCHEMA} manifest")
    return data["routes"]


def route_key(item):
    return item["script"], item["files"], item["options"]


def read_payload(corpus):
    files = sorted(path for path in (Path(corpus) / "_payload").iterdir() if path.is_file())
    if not files:
        raise ValueError(f"{corpus}: the payload directory is empty")
    return {sha256_file(path): path.name for path in files}


def run_sample(emulator, corpus, scripts, payload, route, sample, timeout):
    script = Path(scripts) / route["script"]
    result = {**{name: route[name] for name in ("script", "files", "options")}, "script_sha256": sha256_file(script),
              "sample": sample.relative_to(corpus).as_posix(), "sha256": sha256_file(sample), "payload": [], "status": "failed", "error": ""}
    with tempfile.TemporaryDirectory(prefix="installer_") as name:
        # Reports go beside the directory that the guest sees.
        base, work = Path(name), Path(name) / "guest"
        work.mkdir()
        shutil.copyfile(sample, work / sample.name)
        for volume in route.get("volumes", ()):
            if (sample.parent / volume).is_file():
                shutil.copyfile(sample.parent / volume, work / volume)
        command = [str(emulator), "--max-steps", "0", "--workdir", str(work), "--ui-script", str(script)]
        if route["options"]:
            command += ["--script-options", route["options"].replace("{reports}", base.as_posix())]
        try:
            process = subprocess.run(command + [str(work / sample.name)], cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            result["error"] = "timeout"
            return result
        found = {payload.get(sha256_file(path)) for path in base.rglob("*") if path.is_file()}
        result["payload"] = sorted(found - {None})
        if process.returncode:
            lines = process.stdout.decode("utf-8", "replace").replace(work.as_posix(), "").replace(str(work), "").strip().split("\n")
            result["error"] = lines[-1].strip()[:300] or f"exit code {process.returncode}"
        elif not result["payload"]:
            result["error"] = "no payload file was extracted"
        else:
            result["status"] = "verified"
    return result


def run_corpus(emulator, corpus, scripts, routes, timeout=300, jobs=4):
    corpus = Path(corpus).resolve()
    payload = read_payload(corpus)
    # A sample belongs to the first route that names it.
    samples = {}
    for route in routes:
        for sample in sorted(corpus.glob(route["files"])):
            if sample.is_file():
                samples.setdefault(sample, route)
    with ThreadPoolExecutor(jobs) as pool:
        return list(pool.map(lambda item: run_sample(Path(emulator).resolve(), corpus, scripts, payload, item[1], item[0], timeout),
                             samples.items()))


def check_results(results, routes, scripts):
    """The reasons why recorded results do not prove every route today."""
    problems = []
    keys = {route_key(route) for route in routes}
    for result in results:
        if route_key(result) not in keys:
            problems.append(f"{result['sample']}: its route is not in the manifest")
        elif result["script_sha256"] != sha256_file(Path(scripts) / result["script"]):
            problems.append(f"{result['sample']}: {result['script']} has changed since the run")
        elif result["status"] != "verified" or not result["payload"]:
            problems.append(f"{result['sample']}: {result['error'] or result['status']}")
    proved = {route_key(result) for result in results}
    problems += [f"{route['script']} {route['files']}: no sample was run" for route in routes if route_key(route) not in proved]
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", default=ROOT / "installer-corpus.json")
    parser.add_argument("--scripts", default=ROOT / "debugscripts")
    parser.add_argument("--emulator")
    parser.add_argument("--corpus")
    parser.add_argument("--output")
    parser.add_argument("--check", metavar="RESULTS", help="check recorded results, run nothing")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)
    routes = read_routes(args.manifest)
    if args.check:
        results = [json.loads(line) for line in Path(args.check).read_text(encoding="utf-8").splitlines() if line]
    elif args.emulator and args.corpus:
        results = run_corpus(args.emulator, args.corpus, args.scripts, routes, args.timeout, args.jobs)
        if args.output:
            Path(args.output).write_bytes("".join(json.dumps(result, sort_keys=True) + "\n" for result in results).encode())
    else:
        parser.error("--emulator and --corpus, or --check, are required")
    totals = Counter((result["script"], result["status"]) for result in results)
    for (script, status), count in sorted(totals.items()):
        print(f"{script}: {count} {status}")
    problems = check_results(results, routes, args.scripts)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
