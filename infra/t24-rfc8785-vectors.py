"""T24: RFC 8785 vectors through the browser canonicaliser (Node) and the backend one (Python rfc8785).

    PYTHONPATH=backend python infra/t24-rfc8785-vectors.py

Vectors from RFC 8785 sections 3.2.2 (string escaping, literals) and 3.2.3 (property sorting by
UTF-16 code units). The project profile allows only safe integers, so the RFC float vector must be
refused by the browser side; lone surrogates and duplicate fields must be refused by both.
"""
import json
import subprocess
from pathlib import Path

import rfc8785

ROOT = Path(__file__).resolve().parent.parent
checks = []

# Built with escapes so the bytes are exact regardless of editor encoding.
STRING = chr(0x20AC) + "$" + chr(0x0F) + chr(0x0A) + "A'" + "B" + chr(0x22) + chr(0x5C) + chr(0x5C) + chr(0x22) + "/"
SORTING = {chr(0x20AC): "Euro Sign", chr(0x0D): "Carriage Return", chr(0xFB33): "Hebrew Letter Dalet With Dagesh",
           "1": "One", chr(0x1F600): "Emoji: Grinning Face", chr(0x80): "Control",
           chr(0xF6): "Latin Small Letter O With Diaeresis"}
VECTORS = {
    "rfc-3.2.2-string-and-literals": {"literals": [None, True, False], "string": STRING},
    "rfc-3.2.3-sorting": SORTING,
    "project-integers-and-nesting": {"b": [3, -1, 0], "a": {"z": 9007199254740991, "y": []}},
}
EXPECTED_SORT = ["Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis",
                 "Euro Sign", "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"]

NODE = r"""
import { canonicalize } from './frontend/crypto/src/encoding.js'
const input = JSON.parse(await new Promise(r => { let d=''; process.stdin.on('data', c => d += c); process.stdin.on('end', () => r(d)) }))
const out = {}
for (const [name, value] of Object.entries(input.vectors)) out[name] = canonicalize(value)
const refused = {}
for (const [name, value] of Object.entries({ float: 4.5, rfc_float_array: [333333333.3333333, 1e30, 0.002], lone_surrogate: 'a\ud800b', sparse: [1, , 3] })) {
  try { canonicalize(value); refused[name] = false } catch { refused[name] = true }
}
process.stdout.write(JSON.stringify({ out, refused }))
"""


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


result = subprocess.run(["node", "--input-type=module", "-e", NODE], cwd=ROOT, capture_output=True,
                        input=json.dumps({"vectors": VECTORS}).encode(), check=True)
node = json.loads(result.stdout)
for name, value in VECTORS.items():
    python_bytes = rfc8785.dumps(value)
    ok(f"{name}: browser and backend produce identical bytes ({len(python_bytes)} B)",
       node["out"][name].encode("utf-8") == python_bytes)
BS, QT = chr(0x5C), chr(0x22)  # backslash and double quote, spelled out to avoid escape mistakes
EXPECTED_STRING = ('{"literals":[null,true,false],"string":' + QT + chr(0x20AC) + "$" + BS + "u000f" + BS + "n"
                   + "A'B" + BS + QT + BS + BS + BS + BS + BS + QT + "/" + QT + "}")
ok("rfc-3.2.2: output equals the RFC's expected canonical text byte for byte",
   rfc8785.dumps(VECTORS["rfc-3.2.2-string-and-literals"]) == EXPECTED_STRING.encode("utf-8"))
ok("rfc-3.2.3: properties sorted by UTF-16 code units in the RFC order",
   list(json.loads(rfc8785.dumps(SORTING)).values()) == EXPECTED_SORT)
for name, refused in node["refused"].items():
    ok(f"browser profile refuses {name}", refused)
try:
    rfc8785.dumps("a\ud800b")
    ok("backend refuses a lone surrogate", False)
except Exception:
    ok("backend refuses a lone surrogate", True)
from app.files.http_support import unique_json  # noqa: E402
try:
    json.loads('{"file_id": "a", "file_id": "b"}', object_pairs_hook=unique_json)
    ok("backend refuses duplicate JSON fields in signed data", False)
except Exception:
    ok("backend refuses duplicate JSON fields in signed data", True)
print(f"\nT24 RESULT: {sum(checks)}/{len(checks)} checks passed")
