"""Generate the CONNECT manifest used by setup and Settings from public build metadata."""
import json
from pathlib import Path
import sys

manifest = json.loads(Path(__file__).with_name("connect.json").read_text(encoding="utf-8"))
manifest["version"] = sys.argv[1]
if not sys.argv[2]:
    del manifest["updates"]
text = json.dumps(manifest, separators=(",", ":"))
print("package app.solcrypt;")
print("final class SolRegistration { static final String JSON = " + json.dumps(text) + "; }")
