#!/usr/bin/env python3
"""Move the pypi and npm servers of servers/ to the latest stable version of
their package, then rebuild the catalog.

    python3 scripts/update_packages.py              update the server.json files
    python3 scripts/update_packages.py --check      only list what is behind
    python3 scripts/update_packages.py --summary F  also write a Markdown summary to F

Pre-releases are skipped. Used by the weekly workflow, which proposes the
change as a pull request: nothing reaches main without a review.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STABLE = re.compile(r"^\d+(\.\d+)*$")


def get_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "mcp-bundles", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def latest(registry: str, identifier: str) -> str | None:
    """Latest stable version of a package, or None."""
    if registry == "pypi":
        version = get_json(f"https://pypi.org/pypi/{urllib.parse.quote(identifier)}/json")["info"]["version"]
    elif registry == "npm":
        version = get_json("https://registry.npmjs.org/" + urllib.parse.quote(identifier, safe="@") + "/latest")["version"]
    else:
        return None
    return version if STABLE.match(str(version)) else None


def package_url(registry: str, identifier: str, version: str) -> str:
    if registry == "pypi":
        return f"https://pypi.org/project/{identifier}/{version}/"
    return f"https://www.npmjs.com/package/{identifier}/v/{version}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="only list the servers that are behind")
    parser.add_argument("--summary", help="write a Markdown summary of the changes to this file")
    args = parser.parse_args()
    changes, errors = [], []
    for path in sorted((ROOT / "servers").glob("*/server.json")):
        server = json.loads(path.read_text(encoding="utf-8"))
        packages = server.get("packages") or []
        if len(packages) != 1:
            continue
        package = packages[0]
        try:
            version = latest(package["registryType"], package["identifier"])
        except (OSError, ValueError, KeyError) as err:
            errors.append(f"{path.parent.name}: {err}")
            continue
        if not version or version == package["version"]:
            continue
        changes.append((path.parent.name, package["registryType"], package["identifier"], package["version"], version))
        print(f"{path.parent.name}: {package['version']} -> {version}")
        if not args.check:
            package["version"] = server["version"] = version
            path.write_text(json.dumps(server, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for error in errors:
        print(f"warning: {error}", file=sys.stderr)
    if changes and not args.check:
        subprocess.run([sys.executable, str(ROOT / "scripts" / "build.py")], check=True)
    if args.summary:
        lines = ["| Server | Package | From | To |", "|---|---|---|---|"]
        lines += [f"| {name} | `{ident}` ({reg}) | {old} | [{new}]({package_url(reg, ident, new)}) |"
                  for name, reg, ident, old, new in changes]
        if errors:
            lines += ["", "Not checked: " + "; ".join(errors)]
        Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")
    if not changes:
        print("every package is up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
