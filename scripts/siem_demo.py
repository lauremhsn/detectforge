"""Push DetectForge rules into a real SIEM (Kibana / Elastic Security) and read back its alerts.

Closes the loop the parity check leaves open: there, Elasticsearch ran each exported query by hand;
here the rules become Kibana detection rules that run on their own schedule, and the alerts come from
Elastic's detection engine, as a SOC would see them.

    docker compose -f docker-compose.siem.yml up -d
    df scripts/siem_demo.py --json data/eval/results/siem_demo.json    # approved AND rejected rules
    df scripts/siem_demo.py --rules approved                             # one set only

Each run starts clean: earlier DetectForge rules and alerts are removed first, and events keep stable
ids, so a rerun never double-counts. Logs loaded (time-stamped now, so the rules' look-back window sees
them): the attack library and its disguises, the synthetic look-alikes (data/eval/*.jsonl), and the
real Sysmon records from the evaluation VM. In the VM records, a command line that is one of our attacks
is the VM's own attack run (labelled attack, as in scripts/reviewer_check.py); everything else is real
normal activity. Alerts are counted once per (rule, event), split three ways: attacks caught,
synthetic look-alikes, and real normal activity (the false alarms an analyst would actually see).
Lives outside the package, so the code fingerprint in each run's setup key is unchanged.
"""

import argparse
import base64
import contextlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import yaml
from elastic_parity import MAPPING, _put_path, referenced_fields

from detectforge.rules.convert import convert_rule
from detectforge.rules.parse import RuleError

INDEX = "detectforge-sysmon"
ALERTS = ".alerts-security.alerts-default"
SEVERITY = {"informational": ("low", 21), "low": ("low", 21), "medium": ("medium", 47),
            "high": ("high", 73), "critical": ("critical", 99)}  # fmt: skip
LOGS = ["results/sysmon_events.jsonl", "results/admin_session.jsonl"]
# Also written to event.dataset, a field Kibana indexes in alerts, so an analyst can filter on it there,
# e.g. event.dataset : "detectforge.normal_activity" shows only the false alarms on real activity.
DATASET = {
    "attack": "detectforge.attack",
    "lookalike": "detectforge.lookalike",
    "normal": "detectforge.normal_activity",
}


class Client:
    def __init__(self, es: str, kibana: str, password: str) -> None:
        self.es, self.kibana = es.rstrip("/"), kibana.rstrip("/")
        token = base64.b64encode(f"elastic:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "kbn-xsrf": "true"}

    def call(self, url: str, method: str = "GET", body: dict | str | None = None) -> dict:
        headers = dict(self.headers, **{"Content-Type": "application/json"})
        data = None
        if isinstance(body, str):
            data, headers["Content-Type"] = body.encode(), "application/x-ndjson"
        elif body is not None:
            data = json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
            return json.loads(raw) if raw else {}

    def wait(self, seconds: int = 300) -> None:
        deadline = time.time() + seconds
        for name, url in [("Elasticsearch", f"{self.es}/_cluster/health"),
                          ("Kibana", f"{self.kibana}/api/status")]:  # fmt: skip
            while True:
                try:
                    status = self.call(url)
                    if (
                        name == "Elasticsearch"
                        or status.get("status", {}).get("overall", {}).get("level") == "available"
                    ):
                        break
                except (urllib.error.URLError, ConnectionError, TimeoutError, ValueError):
                    pass
                if time.time() > deadline:
                    raise SystemExit(f"{name} did not answer at {url}; is the compose stack up?")
                time.sleep(5)
            print(f"{name} is up")


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8-sig").splitlines() if x.strip()]


def documents(data_dir: Path) -> list[dict]:
    """Every event as an ECS process-start document, time-stamped now, with what it really is."""
    now = datetime.now(UTC).isoformat()
    ev = data_dir / "eval"
    attack_files = ("base_events.jsonl", "mutations.jsonl", "results/stacked_events.jsonl")
    attack_lines = {e["command_line"] for f in attack_files for e in _lines(ev / f)}
    docs = []
    for path in sorted(ev.glob("*.jsonl")) + [ev / p for p in LOGS]:
        vm_log = path.parent.name == "results"
        for n, e in enumerate(_lines(path)):
            process = {"executable": e.get("image"), "command_line": e.get("command_line")}
            if e.get("original_file_name"):
                process["pe"] = {"original_file_name": e["original_file_name"]}
            process["parent"] = {"executable": e.get("parent_image")}
            if e.get("parent_command_line"):
                process["parent"]["command_line"] = e["parent_command_line"]
            source = path.stem
            if vm_log:
                kind = "attack" if e.get("command_line") in attack_lines else "normal"
            else:
                kind = "attack" if e.get("label") == "attack" else "lookalike"
            docs.append({
                "@timestamp": now,
                "event_id": f"{source}-{n}" if vm_log else e["event_id"],
                "event": {"category": "process", "type": "start", "code": "1", "dataset": DATASET[kind]},
                "process": process,
                "labels": {"detectforge_label": kind, "detectforge_source": source},
            })  # fmt: skip
    return docs


def load(client: Client, docs: list[dict], fields: set[str]) -> None:
    with contextlib.suppress(urllib.error.HTTPError):
        client.call(f"{client.es}/{INDEX}", "DELETE")
    mapping = json.loads(json.dumps(MAPPING))
    props = mapping["mappings"]["properties"]
    props["event"] = {"properties": {k: {"type": "keyword"} for k in ("category", "type", "code", "dataset")}}
    props["labels"] = {
        "properties": {k: {"type": "keyword"} for k in ("detectforge_label", "detectforge_source")}
    }
    for field in sorted(fields):
        _put_path(props, field)
    client.call(f"{client.es}/{INDEX}", "PUT", mapping)
    for start in range(0, len(docs), 2000):
        lines = []
        for d in docs[start : start + 2000]:
            lines += [json.dumps({"index": {"_index": INDEX, "_id": d["event_id"]}}), json.dumps(d)]
        if client.call(f"{client.es}/_bulk?refresh=true", "POST", "\n".join(lines) + "\n").get("errors"):
            raise SystemExit("bulk load reported errors")
    print(f"Loaded {len(docs)} events into {INDEX}")


def push(client: Client, name: str, rule_yaml: str, tag: str) -> list[str]:
    """Create one Kibana EQL detection rule per exported query; return the Kibana rule names."""
    meta = yaml.safe_load(rule_yaml)
    if not isinstance(meta, dict):
        raise RuleError("not a Sigma rule")
    severity, risk = SEVERITY.get(str(meta.get("level", "medium")).lower(), ("medium", 47))
    names = []
    for i, query in enumerate(convert_rule(rule_yaml, "eql")):
        rule_id = f"detectforge-{tag}-{name}-{i}"
        title = f"[DetectForge {tag}] {meta.get('title', name)}" + (f" ({i + 1})" if i else "")
        with contextlib.suppress(urllib.error.HTTPError):
            client.call(f"{client.kibana}/api/detection_engine/rules?rule_id={rule_id}", "DELETE")
        client.call(f"{client.kibana}/api/detection_engine/rules", "POST", {
            "rule_id": rule_id, "name": title, "description": str(meta.get("description", title))[:1000],
            "type": "eql", "language": "eql", "query": query, "index": [INDEX],
            "severity": severity, "risk_score": risk, "from": "now-1d", "interval": "2m",
            "max_signals": 1000, "enabled": True, "tags": ["DetectForge", tag],
        })  # fmt: skip
        names.append(title)
    return names


def clean(client: Client) -> None:
    """Remove earlier DetectForge rules and their alerts, so this run is counted on its own."""
    with contextlib.suppress(urllib.error.HTTPError):
        client.call(f"{client.kibana}/api/detection_engine/rules/_bulk_action", "POST",
                    {"action": "delete", "query": 'alert.attributes.tags:"DetectForge"'})  # fmt: skip
    with contextlib.suppress(urllib.error.HTTPError):
        client.call(f"{client.es}/{ALERTS}/_delete_by_query?refresh=true&conflicts=proceed", "POST",
                    {"query": {"term": {"kibana.alert.rule.tags": "DetectForge"}}})  # fmt: skip


def _get(s: dict, dotted: str):
    if dotted in s:
        return s[dotted]
    for part in dotted.split("."):
        s = s.get(part, {}) if isinstance(s, dict) else {}
    return s or None


def alerts(client: Client) -> dict[str, dict[str, set[str]]]:
    """Per rule ("[tag] title"): the distinct events it alerted on, by what each event really is."""
    # Read from _source: the alerts index doesn't map our custom label field.
    body = {"size": 10000, "query": {"term": {"kibana.alert.rule.tags": "DetectForge"}}}
    try:
        result = client.call(f"{client.es}/{ALERTS}/_search", "POST", body)
    except urllib.error.HTTPError:
        return {}  # the alerts index appears with the first alert
    seen: dict[str, dict[str, set[str]]] = {}
    for hit in result["hits"]["hits"]:
        s = hit["_source"]
        rule = f"{_get(s, 'kibana.alert.rule.name')} ({str(_get(s, 'kibana.alert.rule.rule_id'))[-10:]})"
        kind = _get(s, "labels.detectforge_label") or "?"
        seen.setdefault(rule, {}).setdefault(kind, set()).add(str(_get(s, "event_id")))
    return seen


def rules_by_decision(runs_dir: Path, wanted: str) -> dict[str, str]:
    """The final rule of every run whose latest review decision is `wanted` (approved or rejected)."""
    rules = {}
    for review in sorted(runs_dir.glob("*.review.json")):
        history = json.loads(review.read_text(encoding="utf-8"))
        stem = review.name.removesuffix(".review.json")
        rule = runs_dir / f"{stem}.yml"
        text = rule.read_text(encoding="utf-8") if rule.exists() else ""
        # a run that stopped before producing a rule leaves an empty file: nothing to push
        if history and history[-1]["decision"] == wanted and text.strip():
            rules[stem[:8]] = text
    return rules


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--es", default="http://localhost:9200")
    p.add_argument("--kibana", default="http://localhost:5601")
    p.add_argument("--data-dir", type=Path, default=Path("data"))
    p.add_argument("--rules", choices=["both", "approved", "rejected"], default="both")
    p.add_argument("--wait", type=int, default=240, help="seconds to wait for the rules to run")
    p.add_argument("--json", type=Path, help="save the alert counts here")
    args = p.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    client = Client(args.es, args.kibana, os.environ.get("SIEM_PASSWORD", "detectforge-local"))
    client.wait()

    tags = ["approved", "rejected"] if args.rules == "both" else [args.rules]
    sets = {tag: rules_by_decision(args.data_dir / "runs", tag) for tag in tags}
    if not any(sets.values()):
        raise SystemExit(f"No {args.rules} rules in {args.data_dir / 'runs'}")
    fields: set[str] = set()
    for text in (t for rules in sets.values() for t in rules.values()):
        with contextlib.suppress(RuleError, yaml.YAMLError):
            fields |= referenced_fields(convert_rule(text, "eql"))
    clean(client)
    docs = documents(args.data_dir)
    load(client, docs, fields)
    totals = {
        k: sum(d["labels"]["detectforge_label"] == k for d in docs) for k in ("attack", "lookalike", "normal")
    }
    print(f"  {totals['attack']} attacks, {totals['lookalike']} synthetic look-alikes, "
          f"{totals['normal']} real normal records from the VM")  # fmt: skip

    pushed: dict[str, int] = {}
    failed = []
    for tag, rules in sets.items():
        pushed[tag] = 0
        for name, text in rules.items():
            try:
                pushed[tag] += len(push(client, name, text, tag))
            except (RuleError, yaml.YAMLError, urllib.error.HTTPError) as e:
                failed.append(f"{tag} {name}: {e}")
        print(f"Pushed {pushed[tag]} Kibana rules from {len(rules)} {tag} rules")
    for f in failed:
        print("  not pushed:", f)

    print(f"Waiting up to {args.wait}s for the detection engine to run them…")
    deadline, counts, stable = time.time() + args.wait, {}, 0
    while time.time() < deadline:
        time.sleep(20)
        new = alerts(client)
        stable = stable + 1 if new == counts and new else 0
        counts = new
        if stable >= 3:  # no change for a minute: every rule has run
            break
    n = {rule: {k: len(v) for k, v in kinds.items()} for rule, kinds in counts.items()}
    summary = {}
    for tag in sets:
        mine = {r: c for r, c in n.items() if r.startswith(f"[DetectForge {tag}]")}
        summary[tag] = {
            "kibana_rules": pushed[tag],
            "rules_alerting": len(mine),
            "rules_alerting_on_real_normal_activity": sum(1 for c in mine.values() if c.get("normal")),
            "alerts_on_real_normal_activity": sum(c.get("normal", 0) for c in mine.values()),
            "alerts_on_lookalikes": sum(c.get("lookalike", 0) for c in mine.values()),
            "alerts_on_attacks": sum(c.get("attack", 0) for c in mine.values()),
        }
    print("\nPer rule (distinct events): attacks / look-alikes / real normal activity")
    for rule, c in sorted(n.items(), key=lambda kv: (-kv[1].get("normal", 0), kv[0])):
        print(f"  {c.get('attack', 0):>4} {c.get('lookalike', 0):>4} {c.get('normal', 0):>4}  {rule}")
    for tag, t in summary.items():
        print(f"\n{tag}: {t['kibana_rules']} rules in Kibana, {t['rules_alerting_on_real_normal_activity']} "
              f"fire on real normal activity ({t['alerts_on_real_normal_activity']} alerts); "
              f"{t['alerts_on_attacks']} attack detections, "
              f"{t['alerts_on_lookalikes']} on look-alikes")  # fmt: skip
    print(f"\nSee them in Kibana: {args.kibana}/app/security/alerts (user elastic)")
    if args.json:
        args.json.write_text(json.dumps({"events": totals, "summary": summary, "failed": failed,
                                         "per_rule": n}, indent=2), encoding="utf-8")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
