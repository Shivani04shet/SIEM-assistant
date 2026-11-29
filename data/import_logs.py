"""Load logs.csv into a local Elasticsearch index (no extra packages needed).
Usage: python import_logs.py logs.csv
"""
import csv, json, sys, urllib.request

ES = "http://localhost:9200"
INDEX = "siem_logs"

def call(method, path, body=None, ctype="application/json"):
    req = urllib.request.Request(ES + path, data=body, method=method, headers={"Content-Type": ctype})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())

mapping = {"mappings": {"properties": {
    "timestamp": {"type": "date"}, "host": {"type": "keyword"}, "user": {"type": "keyword"},
    "src_ip": {"type": "keyword"}, "event_type": {"type": "keyword"},
    "status": {"type": "keyword"}, "message": {"type": "text"}}}}

try:
    call("DELETE", "/" + INDEX)
except Exception:
    pass
call("PUT", "/" + INDEX, json.dumps(mapping).encode())

lines = []
with open(sys.argv[1], newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        lines.append(json.dumps({"index": {"_index": INDEX}}))
        lines.append(json.dumps(row))
res = call("POST", "/_bulk?refresh=true", ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
print("errors:", res["errors"], "| indexed:", len(res["items"]))
print("count:", call("GET", "/" + INDEX + "/_count")["count"], "(expect 420)")
