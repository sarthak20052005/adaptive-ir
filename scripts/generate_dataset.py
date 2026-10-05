#!/usr/bin/env python3
"""
generate_dataset.py  --  Member 1 (Sarthak Anand): Data & Attack Simulation

Generates synthetic, MITRE ATT&CK-aligned security-event sequences.

Inputs  (data/):  technique_mapping.json, attack_scenarios.json
Outputs (data/):
    raw_events.csv        training/test pool (many randomized sequences)
    demo_events.csv       the 10 fixed demonstration scenarios (S01-S10)
    demo_incidents.json   the same 10 scenarios as API-ready JSON
    dataset_manifest.json version, seed, counts, checksums

Design notes
  * Fully deterministic: the same --seed always produces byte-identical files.
  * Sequence label = tactic of the LAST ATTACK event (benign noise is ignored).
  * Realism knobs (see --ambiguity / noise): benign noise events, ambiguous
    "generic" commands that keep the true label, variable chain length and timing.
    Without them a Random Forest would score ~100% and the evaluation would be meaningless.
  * The 10 demo scenarios are hand-defined and never mixed into the training pool.

Usage:
    python scripts/generate_dataset.py                 # defaults
    python scripts/generate_dataset.py --per-combo 30 --seed 7
"""
import argparse
import csv
import hashlib
import json
import random
import re
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

DATASET_VERSION = "1.0.0"
FIELDS = ["event_id", "timestamp", "sequence_id", "asset_id", "event_type", "source",
          "user", "process", "command", "source_ip", "destination_ip", "technique", "tactic"]
FILE_NAMES = ["svcupdate", "winlog", "msedgeupd", "taskhost32", "data_bk", "report_q3", "syscache"]
TARGET_USERS = ["jdoe", "asmith", "rpatel", "mkhan", "administrator", "svc_sql"]
BENIGN_LABEL = "Benign"
PLACEHOLDER = re.compile(r"@(\w+)@")


def load_json(name):
    with open(DATA / name, encoding="utf-8") as f:
        return json.load(f)


class Generator:
    def __init__(self, seed, ambiguity=0.12, trailing_noise=0.10):
        self.seed = seed
        self.ambiguity = ambiguity
        self.trailing_noise = trailing_noise
        self.map = load_json("technique_mapping.json")
        self.scn = load_json("attack_scenarios.json")
        self.techs = self.map["techniques"]
        self.tactic_techs = self.map["tactic_to_techniques"]
        self.generic = self.map["generic_templates"]
        self.benign = self.map["benign_templates"]
        self.assets = {a["asset_id"]: a for a in self.scn["assets"]}
        self.pivots = self.scn["attacker_infrastructure"]["internal_pivot_ips"]

    # ------------------------------------------------------------ helpers
    def _context(self, rng, asset, user):
        others = [a for a in self.assets.values() if a["asset_id"] != asset["asset_id"]]
        other = rng.choice(others)
        ext_net = rng.choice(["203.0.113", "198.51.100"])
        return {
            "user": user.split("\\")[-1],
            "file": rng.choice(FILE_NAMES),
            "n": "%02d" % rng.randint(1, 99),
            "ext": "%s.%d" % (ext_net, rng.randint(10, 250)),
            "pivot": rng.choice(self.pivots),
            "host": asset["hostname"],
            "dst": other["ip"],
            "tgt_user": rng.choice(TARGET_USERS),
        }

    @staticmethod
    def _fill(text, ctx):
        return PLACEHOLDER.sub(lambda m: str(ctx.get(m.group(1), m.group(0))), text)

    def _build_event(self, tpl, ctx, asset, user, technique, tactic):
        command = self._fill(tpl["command"], ctx)
        net = tpl["net"]
        if net == "to_external":
            src, dst = asset["ip"], ctx["ext"]
        elif net == "to_internal":
            src, dst = asset["ip"], ctx["dst"]
        elif net == "from_pivot":
            src, dst = ctx["pivot"], asset["ip"]
        else:
            src, dst = asset["ip"], ""
        return {
            "asset_id": asset["asset_id"], "event_type": tpl["event_type"], "source": tpl["source"],
            "user": user, "process": tpl["process"], "command": command,
            "source_ip": src, "destination_ip": dst, "technique": technique, "tactic": tactic,
        }

    def _event_user(self, rng, tpl, base_user, admin_user):
        if tpl["process"] in ("lsass.exe", "System", "svchost.exe") and rng.random() < 0.5:
            return "NT AUTHORITY\\SYSTEM"
        return admin_user if rng.random() < 0.25 else base_user

    # ------------------------------------------------------- one random sequence
    def make_training_sequence(self, final_tactic, asset_id, spec_id, start):
        rng = random.Random("%s|train|%s" % (self.seed, spec_id))
        asset = self.assets[asset_id]
        base_user = rng.choice(asset["typical_users"])
        admin_user = "CORP\\adm.ops"
        ctx = self._context(rng, asset, base_user)

        chain = rng.choice(self.scn["training_chains"][final_tactic])
        planned = []  # (tactic, technique, template)
        for si, tactic in enumerate(chain):
            last_stage = si == len(chain) - 1
            n = rng.choices([1, 2], [0.65, 0.35])[0] if last_stage else rng.choices([1, 2, 3], [0.5, 0.35, 0.15])[0]
            for _ in range(n):
                tid = rng.choice(self.tactic_techs[tactic])
                tpl = rng.choice(self.techs[tid]["templates"])
                if rng.random() < self.ambiguity:
                    tpl = rng.choice(self.generic)   # keep label, blur the evidence
                planned.append((tactic, tid, tpl))

        # benign noise: 0-3 events before the final attack event, sometimes one after it
        for _ in range(rng.choices([0, 1, 2, 3], [0.25, 0.35, 0.25, 0.15])[0]):
            planned.insert(rng.randint(0, len(planned) - 1), (BENIGN_LABEL, "", rng.choice(self.benign)))
        if rng.random() < self.trailing_noise:
            planned.append((BENIGN_LABEL, "", rng.choice(self.benign)))
        while len(planned) < 3:
            planned.insert(0, (BENIGN_LABEL, "", rng.choice(self.benign)))

        return self._materialize(rng, planned, ctx, asset, base_user, admin_user, start)

    # ---------------------------------------------------------- one demo scenario
    def make_demo_sequence(self, sc, start):
        rng = random.Random("%s|demo|%s" % (self.seed, sc["scenario_id"]))
        asset = self.assets[sc["asset_id"]]
        ctx = self._context(rng, asset, sc["user"])
        ctx["pivot"] = self.pivots[0]
        planned = []
        for item in sc["events"]:
            if "benign" in item:
                planned.append((BENIGN_LABEL, "", self.benign[item["benign"] % len(self.benign)]))
            else:
                tid = item["technique"]
                tpls = self.techs[tid]["templates"]
                planned.append((self.techs[tid]["tactic"], tid, tpls[item["template"] % len(tpls)]))
        return self._materialize(rng, planned, ctx, asset, sc["user"], sc["user"], start, demo=True)

    # --------------------------------------------------- timestamps + event rows
    def _materialize(self, rng, planned, ctx, asset, base_user, admin_user, start, demo=False):
        rows, ts, prev = [], start, None
        for tactic, tid, tpl in planned:
            if prev is None:
                gap = 0
            elif tactic == BENIGN_LABEL or prev == BENIGN_LABEL:
                gap = rng.uniform(5, 600)
            elif tactic == prev:
                gap = rng.uniform(2, 90)
            else:
                gap = rng.uniform(60, 2400)
            ts = ts + timedelta(seconds=gap)
            user = base_user if demo else self._event_user(rng, tpl, base_user, admin_user)
            ev = self._build_event(tpl, ctx, asset, user, tid, tactic)
            ev["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
            rows.append(ev)
            prev = tactic
        return rows


def final_attack_tactic(rows):
    for r in reversed(rows):
        if r["tactic"] != BENIGN_LABEL:
            return r["tactic"]


def write_csv(path, sequences, id_format="EVT-%07d"):
    n = 0
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        for rows in sequences:
            for r in rows:
                n += 1
                r["event_id"] = id_format % n
                w.writerow({k: r[k] for k in FIELDS})
    return n


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--per-combo", type=int, default=24, help="sequences per (tactic, asset) pair")
    ap.add_argument("--ambiguity", type=float, default=0.12, help="chance an attack event uses an ambiguous generic command")
    args = ap.parse_args()

    g = Generator(args.seed, ambiguity=args.ambiguity)
    master = random.Random("%s|master" % args.seed)
    tactics = [t["name"] for t in g.map["tactics"]]

    # ---- training pool: (tactic x asset x per_combo), shuffled so IDs carry no label information
    specs = [(t, a, k) for t in tactics for a in g.assets for k in range(args.per_combo)]
    master.shuffle(specs)
    base = datetime(2026, 1, 5)
    sequences, seq_ids = [], []
    for i, (tactic, asset_id, k) in enumerate(specs, 1):
        sid = "SEQ-%05d" % i
        start = base + timedelta(seconds=master.uniform(0, 75 * 86400))
        rows = g.make_training_sequence(tactic, asset_id, "%s|%s|%d" % (tactic, asset_id, k), start)
        for r in rows:
            r["sequence_id"] = sid
        assert final_attack_tactic(rows) == tactic
        sequences.append(rows)
        seq_ids.append(sid)
    n_raw = write_csv(DATA / "raw_events.csv", sequences)

    # ---- fixed demo scenarios
    demo_seqs, incidents = [], []
    for j, sc in enumerate(g.scn["demo_scenarios"]):
        rows = g.make_demo_sequence(sc, datetime(2026, 3, 2, 9, 0, 0) + timedelta(days=j))
        for r in rows:
            r["sequence_id"] = sc["sequence_id"]
        assert final_attack_tactic(rows) == sc["final_tactic"], sc["scenario_id"]
        demo_seqs.append(rows)
    n_demo = write_csv(DATA / "demo_events.csv", demo_seqs, id_format="EVT-D%05d")
    for sc, rows in zip(g.scn["demo_scenarios"], demo_seqs):
        incidents.append({
            "incident_id": sc["sequence_id"], "scenario_id": sc["scenario_id"], "name": sc["name"],
            "asset_id": sc["asset_id"], "expected_tactic": sc["final_tactic"],
            "expected_priority": sc["expected_priority"],
            "events": [{k: r[k] for k in FIELDS if k not in ("technique", "tactic")} for r in rows],
        })
    (DATA / "demo_incidents.json").write_text(json.dumps(incidents, indent=2), encoding="utf-8")

    manifest = {
        "dataset_version": DATASET_VERSION, "seed": args.seed, "per_combo": args.per_combo,
        "ambiguity": args.ambiguity,
        "n_training_sequences": len(sequences), "n_raw_events": n_raw,
        "n_demo_sequences": len(demo_seqs), "n_demo_events": n_demo,
        "sha256": {"raw_events.csv": sha256(DATA / "raw_events.csv"),
                   "demo_events.csv": sha256(DATA / "demo_events.csv")},
    }
    (DATA / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("raw_events.csv : %d sequences, %d events" % (len(sequences), n_raw))
    print("demo_events.csv: %d sequences, %d events" % (len(demo_seqs), n_demo))
    print("dataset version %s, seed %d" % (DATASET_VERSION, args.seed))


if __name__ == "__main__":
    main()
