#!/usr/bin/env python3
"""
preprocessing.py  --  Member 1 (Sarthak Anand): Data & Attack Simulation

Turns raw event logs into ML-ready data and runs the data-quality checks.

Inputs  (data/): raw_events.csv, demo_events.csv, technique_mapping.json, attack_scenarios.json
Outputs (data/):
    processed_events.csv  one row per event: normalized time, encoded categoricals, cleaned command
    sequences.csv         one row per sequence: features + label + train/test/demo split
    encoders.json         categorical vocabularies (so ML + API encode identically)
    quality_report.json   result of every data-quality check

IMPORTANT for the ML member:
  * Columns starting with `label_` are ground truth / reference only. Do NOT use them as features:
    `label_technique*` and `label_tactic_seq` would leak the answer.
  * Label = tactic of the last ATTACK event in the sequence (benign noise ignored).
  * Split is by sequence (never by event) and stratified by label. Demo scenarios have split="demo".

Usage:
    python scripts/preprocessing.py
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_dataset import FILE_NAMES, FIELDS, BENIGN_LABEL, DATASET_VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
TEST_FRACTION = 0.20
SPLIT_SEED = 42
REQUIRED = ["event_id", "timestamp", "sequence_id", "asset_id", "event_type", "source",
            "user", "process", "command", "source_ip", "tactic"]

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
USER_PATH_RE = re.compile(r"(\\users\\)[^\\]+")
HOST_RE = re.compile(r"\b(?:ws|dev|web|fs|db|cdb|dc)-\d{2}(?:\.corp\.local)?\b")
FILE_RE = re.compile(r"\b(?:%s)\b" % "|".join(FILE_NAMES))
NUM_RE = re.compile(r"(?<=[a-z_])\d{1,2}\b")


def load_json(name):
    with open(DATA / name, encoding="utf-8") as f:
        return json.load(f)


def normalize_command(cmd):
    """Lower-case and strip volatile values (IPs, hostnames, user folders, random file names)."""
    c = str(cmd).lower()
    c = IP_RE.sub("<ip>", c)
    c = HOST_RE.sub("<host>", c)
    c = USER_PATH_RE.sub(r"\1<user>", c)
    c = FILE_RE.sub("<file>", c)
    c = NUM_RE.sub("<n>", c)
    return re.sub(r"\s+", " ", c).strip()


def user_type(u):
    u = str(u).lower()
    if "system" in u:
        return 2
    if "adm" in u or "administrator" in u:
        return 1
    return 0


def build_vocab(series_list):
    values = sorted(set().union(*[set(s.dropna().astype(str)) for s in series_list]))
    return {v: i + 1 for i, v in enumerate(values)}  # 0 is reserved for "unknown"


# --------------------------------------------------------------------------- events
def build_events(raw, demo, tactic_ids, vocabs):
    df = pd.concat([raw.assign(dataset="train_pool"), demo.assign(dataset="demo")], ignore_index=True)
    df["technique"] = df["technique"].fillna("")
    df["destination_ip"] = df["destination_ip"].fillna("")
    ts = pd.to_datetime(df["timestamp"])
    df["_ts"] = ts
    df = df.sort_values(["sequence_id", "_ts", "event_id"]).reset_index(drop=True)

    g = df.groupby("sequence_id")["_ts"]
    df["ts_epoch"] = (df["_ts"].astype("int64") // 10**9).astype("int64")
    df["seconds_since_start"] = (df["_ts"] - g.transform("min")).dt.total_seconds().round(1)
    df["gap_sec"] = g.diff().dt.total_seconds().fillna(0).round(1)
    df["hour_of_day"] = df["_ts"].dt.hour
    df["position"] = df.groupby("sequence_id").cumcount()
    df["seq_len"] = df.groupby("sequence_id")["position"].transform("count")
    df["is_last"] = (df["position"] == df["seq_len"] - 1).astype(int)

    df["command_norm"] = df["command"].map(normalize_command)
    for col in ("event_type", "source", "process", "asset_id"):
        df[col + "_id"] = df[col].map(vocabs[col]).fillna(0).astype(int)
    df["user_type"] = df["user"].map(user_type)
    df["has_dest_ip"] = (df["destination_ip"] != "").astype(int)
    df["dest_is_external"] = (~df["destination_ip"].str.startswith("10.") & (df["destination_ip"] != "")).astype(int)
    df["src_is_pivot"] = (df["source_ip"] != df["asset_id"].map(vocabs["_asset_ip"])).astype(int)
    df["label_technique"] = df["technique"]
    df["label_tactic"] = df["tactic"]
    df["label_tactic_id"] = df["tactic"].map(tactic_ids).fillna(-1).astype(int)  # Benign -> -1
    return df


# ------------------------------------------------------------------------ sequences
def build_sequences(ev, event_types, tactic_ids):
    rows = []
    for sid, g in ev.groupby("sequence_id", sort=True):
        g = g.sort_values("position")
        attack = g[g["tactic"] != BENIGN_LABEL]
        last_attack = attack.iloc[-1]
        last = g.iloc[-1]
        r = {
            "sequence_id": sid,
            "asset_id": g["asset_id"].iloc[0],
            "dataset": g["dataset"].iloc[0],
            "n_events": len(g),
            "duration_sec": float(g["seconds_since_start"].max()),
            "mean_gap_sec": round(float(g["gap_sec"].iloc[1:].mean()), 1),
            "max_gap_sec": float(g["gap_sec"].max()),
            "n_unique_processes": g["process"].nunique(),
            "n_unique_users": g["user"].nunique(),
            "n_external_dest": int(g["dest_is_external"].sum()),
            "n_pivot_src_events": int(g["src_is_pivot"].sum()),
            "n_admin_user_events": int((g["user_type"] == 1).sum()),
            "n_system_user_events": int((g["user_type"] == 2).sum()),
            "last_event_type": last["event_type"],
            "last_event_type_id": int(last["event_type_id"]),
            "last_process": last["process"],
            "last_process_id": int(last["process_id"]),
            "last_gap_sec": float(last["gap_sec"]),
            "last_command_norm": last["command_norm"],
            "event_type_seq": " ".join(g["event_type"]),
            "process_seq": " ".join(g["process"]),
            "command_seq": " ||| ".join(g["command_norm"]),
        }
        for et in event_types:
            r["count_" + et] = int((g["event_type"] == et).sum())
        r["label_tactic"] = last_attack["tactic"]
        r["label_id"] = tactic_ids[last_attack["tactic"]]
        r["label_technique_seq"] = " ".join(attack["technique"])
        r["label_tactic_seq"] = " ".join(t.replace(" ", "_") for t in g["tactic"])
        rows.append(r)
    seq = pd.DataFrame(rows)
    seq["split"] = assign_split(seq)
    cols = [c for c in seq.columns if c not in ("dataset",)]
    return seq[cols]


def assign_split(seq, seed=SPLIT_SEED, test_fraction=TEST_FRACTION):
    """Stratified train/test split by sequence. Demo sequences are kept out of both."""
    rng = np.random.RandomState(seed)
    split = pd.Series("demo", index=seq.index)
    pool = seq[seq["dataset"] == "train_pool"]
    for _, grp in pool.groupby("label_tactic"):
        ids = grp.sort_values("sequence_id").index.to_numpy().copy()
        rng.shuffle(ids)
        n_test = int(round(len(ids) * test_fraction))
        split.loc[ids[:n_test]] = "test"
        split.loc[ids[n_test:]] = "train"
    return split


# --------------------------------------------------------------------- quality checks
def run_quality_checks(raw, demo, ev, seq, mapping, scenarios):
    results = []

    def check(name, ok, detail=""):
        results.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": str(detail)})

    both = pd.concat([raw, demo], ignore_index=True)
    nulls = both[REQUIRED].isna().sum()
    nulls = nulls[nulls > 0].to_dict()
    check("no nulls in required fields", not nulls, nulls or "none")
    check("event_id unique", both["event_id"].is_unique, "%d events" % len(both))
    check("schema matches agreed 13 fields", list(raw.columns) == FIELDS and list(demo.columns) == FIELDS, ", ".join(raw.columns))

    tech_tactic = {t: v["tactic"] for t, v in mapping["techniques"].items()}
    att = both[both["tactic"] != BENIGN_LABEL]
    bad = att[att["technique"].map(tech_tactic) != att["tactic"]]
    check("every technique maps to its labelled tactic", bad.empty, "%d mismatches" % len(bad))
    ben = both[both["tactic"] == BENIGN_LABEL]
    check("benign events carry no technique", ben["technique"].fillna("").eq("").all(), "%d benign events" % len(ben))

    mono = ev.groupby("sequence_id")["_ts"].apply(lambda s: s.is_monotonic_increasing).all()
    check("timestamps ordered within every sequence", bool(mono))

    known = {a["asset_id"] for a in scenarios["assets"]}
    check("all asset_ids exist in attack_scenarios.json assets", set(both["asset_id"]) <= known, sorted(set(both["asset_id"])))
    cfg = ROOT / "config" / "assets.json"
    if cfg.exists():
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "assets" in data:
                data = data["assets"]
            ids = set(data.keys()) if isinstance(data, dict) else {a.get("asset_id") or a.get("id") for a in data}
            missing = sorted(set(both["asset_id"]) - ids)
            check("asset_ids exist in config/assets.json (Aman)", not missing, missing or "all present")
        except Exception as exc:  # noqa: BLE001
            check("asset_ids exist in config/assets.json (Aman)", False, "could not parse: %s" % exc)
    else:
        check("asset_ids exist in config/assets.json (Aman)", True, "SKIPPED - config/assets.json not found yet")

    check("min sequence length >= 3", int(seq["n_events"].min()) >= 3, "min=%d max=%d" % (seq["n_events"].min(), seq["n_events"].max()))
    tactics = [t["name"] for t in mapping["tactics"]]
    check("all 8 tactics present as labels", set(seq["label_tactic"]) == set(tactics), seq["label_tactic"].nunique())

    pool = seq[seq["split"] != "demo"]
    counts = pool["label_tactic"].value_counts()
    check("class balance (max/min <= 1.5)", counts.max() / counts.min() <= 1.5, counts.to_dict())

    last_attack = ev[ev["tactic"] != BENIGN_LABEL].groupby("sequence_id")["tactic"].last()
    lab = seq.set_index("sequence_id")["label_tactic"]
    check("sequence label == tactic of last attack event", bool((last_attack == lab.loc[last_attack.index]).all()))

    sp = seq[seq["split"].isin(["train", "test"])]
    check("train/test non-empty and disjoint by sequence", sp["sequence_id"].is_unique and set(sp["split"]) == {"train", "test"},
          sp["split"].value_counts().to_dict())
    check("demo sequences kept out of train/test", set(seq[seq["dataset"] == "demo"]["split"]) == {"demo"} if "dataset" in seq else True)
    check("demo scenarios S01-S10 all present", len(demo["sequence_id"].unique()) == 10, sorted(demo["sequence_id"].unique()))

    dup_seq = seq.duplicated(subset=["event_type_seq", "command_seq", "asset_id"], keep=False).sum()
    check("near-duplicate sequences < 5%", dup_seq / len(seq) < 0.05, "%d of %d" % (dup_seq, len(seq)))
    return results


# ------------------------------------------------------------------------------ main
def main():
    mapping, scenarios = load_json("technique_mapping.json"), load_json("attack_scenarios.json")
    raw = pd.read_csv(DATA / "raw_events.csv", dtype=str, keep_default_na=False)
    demo = pd.read_csv(DATA / "demo_events.csv", dtype=str, keep_default_na=False)
    raw_chk = raw.replace("", np.nan)  # blank = missing, for the null check only

    tactic_ids = {t["name"]: t["id"] for t in mapping["tactics"]}
    both = pd.concat([raw, demo], ignore_index=True)
    vocabs = {c: build_vocab([both[c]]) for c in ("event_type", "source", "process", "asset_id")}
    vocabs["_asset_ip"] = {a["asset_id"]: a["ip"] for a in scenarios["assets"]}

    ev = build_events(raw, demo, tactic_ids, vocabs)
    event_types = sorted(vocabs["event_type"])
    seq = build_sequences(ev, event_types, tactic_ids)

    # dataset flag is needed by the checks, then dropped from the public file
    seq_with_ds = seq.merge(ev.groupby("sequence_id")["dataset"].first().reset_index(), on="sequence_id")
    report = run_quality_checks(raw_chk, demo.replace("", np.nan), ev, seq_with_ds, mapping, scenarios)

    event_cols = ["event_id", "sequence_id", "asset_id", "asset_id_id", "timestamp", "ts_epoch", "seconds_since_start",
                  "gap_sec", "hour_of_day", "position", "seq_len", "is_last", "event_type", "event_type_id",
                  "source", "source_id", "user", "user_type", "process", "process_id", "command", "command_norm",
                  "source_ip", "destination_ip", "has_dest_ip", "dest_is_external", "src_is_pivot",
                  "label_technique", "label_tactic", "label_tactic_id"]
    ev[event_cols].to_csv(DATA / "processed_events.csv", index=False, lineterminator="\n")
    seq.to_csv(DATA / "sequences.csv", index=False, lineterminator="\n")

    enc = {k: v for k, v in vocabs.items() if not k.startswith("_")}
    enc["tactic"] = tactic_ids
    enc["note"] = "0 = unknown value. Tactic ids follow the project order; Benign events use -1 in processed_events.csv."
    (DATA / "encoders.json").write_text(json.dumps(enc, indent=2), encoding="utf-8")

    n_fail = sum(r["status"] == "FAIL" for r in report)
    (DATA / "quality_report.json").write_text(json.dumps(
        {"dataset_version": DATASET_VERSION, "passed": len(report) - n_fail, "failed": n_fail, "checks": report}, indent=2),
        encoding="utf-8")

    mf = DATA / "dataset_manifest.json"
    if mf.exists():
        m = json.loads(mf.read_text(encoding="utf-8"))
        m["n_sequences_csv_rows"] = len(seq)
        m["split_counts"] = seq["split"].value_counts().to_dict()
        m["sha256"].update({"sequences.csv": hashlib.sha256((DATA / "sequences.csv").read_bytes()).hexdigest()})
        mf.write_text(json.dumps(m, indent=2), encoding="utf-8")

    print("processed_events.csv: %d rows | sequences.csv: %d rows" % (len(ev), len(seq)))
    print("split:", seq["split"].value_counts().to_dict())
    for r in report:
        print("  [%s] %s  (%s)" % (r["status"], r["check"], r["detail"]))
    if n_fail:
        print("\n%d data-quality check(s) FAILED" % n_fail)
        sys.exit(1)
    print("\nAll %d data-quality checks passed." % len(report))


if __name__ == "__main__":
    main()
