#!/usr/bin/env python3
"""Generates the compact MITRE ATT&CK Enterprise catalog used by the coverage view (V3 Phase 5).

Downloads MITRE's official STIX bundle for one pinned ATT&CK version and keeps only what the matrix
needs: tactics in matrix order, and active (not revoked, not deprecated) techniques and sub-techniques
with their tactics. Output: backend/detection-service/src/main/resources/attack/enterprise-attack.json

Usage: scripts/generate-attack-catalog.py [version]   (default: the pinned VERSION below)
ATT&CK is (c) The MITRE Corporation, used under its terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""
import json
import pathlib
import sys
import urllib.request

VERSION = sys.argv[1] if len(sys.argv) > 1 else "20.1"
URL = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{VERSION}.json"
OUT = pathlib.Path(__file__).resolve().parent.parent / "backend/detection-service/src/main/resources/attack/enterprise-attack.json"


def external_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def active(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


with urllib.request.urlopen(URL) as response:
    bundle = json.load(response)
objects = bundle["objects"]

matrix = next(o for o in objects if o["type"] == "x-mitre-matrix" and active(o))
tactics_by_ref = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic" and active(o)}
tactics = [{"id": external_id(tactics_by_ref[ref]), "name": tactics_by_ref[ref]["name"],
            "shortName": tactics_by_ref[ref]["x_mitre_shortname"]}
           for ref in matrix["tactic_refs"]]
short_to_id = {t["shortName"]: t["id"] for t in tactics}

techniques = []
for o in objects:
    if o["type"] != "attack-pattern" or not active(o):
        continue
    tid = external_id(o)
    if not tid:
        continue
    phases = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
    techniques.append({"id": tid, "name": o["name"], "tactics": [short_to_id[p] for p in phases if p in short_to_id]})
techniques.sort(key=lambda t: [int(x) if x.isdigit() else x for x in t["id"].replace("T", "").split(".")])

catalog = {
    "attackVersion": VERSION,
    "source": URL,
    "copyright": "MITRE ATT&CK (c) The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.",
    "tactics": tactics,
    "techniques": techniques,
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(catalog, separators=(",", ":")) + "\n")
subs = sum(1 for t in techniques if "." in t["id"])
print(f"ATT&CK {VERSION}: {len(tactics)} tactics, {len(techniques) - subs} techniques, {subs} sub-techniques -> {OUT} ({OUT.stat().st_size // 1024} KB)")
