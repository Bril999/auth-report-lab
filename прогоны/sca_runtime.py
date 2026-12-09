"""Generate a CycloneDX 1.6 inventory from a locally built Ubuntu Noble AUTH image."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

DIRECT_PACKAGES = {"libdrogon1t64", "libcurl4t64", "libssl3t64"}
REVIEW_PACKAGES = DIRECT_PACKAGES | {
    "libtrantor1", "libjsoncpp25", "libpq5", "ca-certificates",
}
DPKG_FIELDS = (
    r"${db:Status-Status}\t${Package}\t${Version}\t${Architecture}"
    r"\t${source:Package}\t${source:Version}\n"
)
CVE_API = "https://api.osv.dev/v1/querybatch"


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def docker(*args):
    return subprocess.check_output(["docker", *args])


def in_image(image, program, *args):
    return docker("run", "--rm", "--network", "none", "--entrypoint", program, image, *args)


def prop(name, value):
    return {"name": name, "value": value}


def map_licenses(path, packages):
    if path is None:
        return {}
    rows = json.loads(path.read_text(encoding="utf-8"))
    active = {(p["name"], p["version"], p["arch"]): p for p in packages}
    verified = {}
    for row in rows:
        key = (row["name"], row["version"], row["arch"])
        package = active[key]
        if not row.get("copyright_sha256") or row["copyright_sha256"] != package["copyright_sha256"]:
            raise ValueError(f"License evidence changed for {key}")
        if row["category"] not in {"permissive", "reciprocal_or_restrictive", "mixed"}:
            raise ValueError(f"Unknown license category for {key}")
        if not row["expression"].strip():
            raise ValueError(f"Empty SPDX expression for {key}")
        verified[key] = row
    return verified


def osv_scan(packages, output):
    sources = sorted({(p["source"], p["source_version"]) for p in packages})
    decisions = []
    for offset in range(0, len(sources), 50):
        batch = sources[offset:offset + 50]
        queries = [
            {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": name}, "version": version}
            for name, version in batch
        ]
        hits = [set() for _ in queries]
        pending = list(enumerate(queries))
        while pending:
            request = Request(
                CVE_API,
                json.dumps({"queries": [q for _, q in pending]}).encode(),
                {"Content-Type": "application/json"},
            )
            with urlopen(request, timeout=60) as response:
                results = json.load(response)["results"]
            if len(results) != len(pending):
                raise ValueError("OSV response count differs from query count")
            next_page = []
            for (index, query), result in zip(pending, results):
                hits[index].update(v["id"] for v in result.get("vulns", []))
                if token := result.get("next_page_token"):
                    if token == query.get("page_token"):
                        raise ValueError("OSV returned the same page token twice")
                    next_page.append((index, dict(query, page_token=token)))
            pending = next_page
        decisions.extend(
            {"source": name, "version": version, "osv_ids": sorted(ids)}
            for (name, version), ids in zip(batch, hits)
        )
    write_json(output / "osv-results.json", decisions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="Local Docker tag or immutable image ID")
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "sca-runtime")
    parser.add_argument("--licenses", type=Path, help="Reviewed JSON matching the saved copyright hashes")
    parser.add_argument("--osv", action="store_true", help="Query OSV for the installed Ubuntu source packages")
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    metadata = json.loads(docker("image", "inspect", args.image))[0]
    image = metadata["Id"]
    distro = in_image(image, "/bin/cat", "/etc/os-release").decode()
    if "ID=ubuntu" not in distro.splitlines() or "VERSION_CODENAME=noble" not in distro.splitlines():
        raise ValueError("Expected Ubuntu Noble image")
    records = in_image(image, "dpkg-query", "-W", f"-f={DPKG_FIELDS}").decode()
    (output / "dpkg-query.tsv").write_text(records, encoding="utf-8")
    (output / "ldd.txt").write_bytes(in_image(image, "ldd", "/app/smp_auth"))
    write_json(output / "image.json", {"id": image, "architecture": metadata["Architecture"],
                                      "repo_digests": metadata.get("RepoDigests") or []})
    packages = []
    for status, name, version, arch, source, source_version in csv.reader(records.splitlines(), delimiter="\t"):
        if status != "installed":
            continue
        copyright_bytes = in_image(image, "/bin/sh", "-ec",
                                   'p="/usr/share/doc/$1/copyright"; if test -r "$p"; then cat "$p"; fi', "sh", name)
        file = f"{name}_{arch}.txt"
        if copyright_bytes:
            directory = output / "copyright"
            directory.mkdir(exist_ok=True)
            (directory / file).write_bytes(copyright_bytes)
        packages.append({
            "name": name, "version": version, "arch": arch,
            "source": source, "source_version": source_version,
            "copyright": f"copyright/{file}" if copyright_bytes else None,
            "copyright_sha256": sha256(copyright_bytes).hexdigest() if copyright_bytes else None,
        })
    missing = REVIEW_PACKAGES - {p["name"] for p in packages}
    if missing:
        raise ValueError("Declared runtime packages absent: " + ", ".join(sorted(missing)))
    write_json(output / "packages.json", packages)
    licenses = map_licenses(args.licenses, packages)
    components = []
    direct = []
    for p in packages:
        name, version, arch = p["name"], p["version"], p["arch"]
        qualifiers = urlencode({"arch": arch, "distro": "ubuntu-24.04"})
        ref = f"pkg:deb/ubuntu/{name}@{quote(version, safe='.-_~')}?{qualifiers}"
        component = {
            "type": "library" if name.startswith("lib") else "application",
            "bom-ref": ref, "purl": ref, "name": name, "version": version,
            "properties": [prop("auth:source-package", p["source"]),
                           prop("auth:source-version", p["source_version"])],
        }
        if p["copyright_sha256"]:
            component["properties"].append(prop("auth:copyright-sha256", p["copyright_sha256"]))
        if review := licenses.get((name, version, arch)):
            component["licenses"] = [{"expression": review["expression"]}]
        components.append(component)
        if name in DIRECT_PACKAGES:
            direct.append(ref)
    root_ref = "pkg:generic/secure-messaging-platform-auth@0.1.0"
    write_json(output / "SBOM-изделия.runtime.cdx.json", {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {"type": "application", "name": "smp_auth", "version": "0.1.0",
                          "purl": root_ref, "bom-ref": root_ref,
                          "properties": [prop("auth:docker-image-id", image)]},
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": direct}],
        "compositions": [{"aggregate": "incomplete", "assemblies": [root_ref]}],
    })
    write_json(output / "license-metrics.json", {
        "components": len(packages),
        "reviewed": len(licenses),
        "unknown": len(packages) - len(licenses),
        "copyright_missing": sum(p["copyright"] is None for p in packages),
        "by_category": dict(Counter(x["category"] for x in licenses.values())),
        "by_spdx_expression": dict(Counter(x["expression"] for x in licenses.values())),
    })
    if args.osv:
        osv_scan(packages, output)


if __name__ == "__main__":
    main()
