# Dataset Documentation (Member 1: Data & Attack Simulation)

**Owner:** Sarthak Anand | **Dataset version:** 1.0.0 | **Seed:** 42 | **Type:** synthetic, MITRE ATT&CK-aligned

## How to rebuild (deterministic)

```bash
pip install pandas numpy
python scripts/generate_dataset.py     # raw_events.csv, demo_events.csv, demo_incidents.json, manifest
python scripts/preprocessing.py        # processed_events.csv, sequences.csv, encoders.json, quality_report.json
```

Same seed gives byte-identical output. Changing the seed, `--per-combo` or `--ambiguity` creates a **new dataset version**:
record it (and the evaluation results) before replacing anything.

## Files

| File | What it is |
|---|---|
| `technique_mapping.json` | 8 tactics, 36 techniques mapped to tactics, 75 event templates, generic (ambiguous) and benign templates |
| `attack_scenarios.json` | 7 assets, attacker infrastructure, training kill-chains per tactic, the 10 demo scenarios |
| `raw_events.csv` | Training/test pool: 1,344 sequences, 8,385 events (13-field agreed schema) |
| `demo_events.csv` | The 10 fixed demo scenarios (50 events), same schema, never used for training |
| `demo_incidents.json` | The 10 demo scenarios as API-ready JSON (`incident_id`, `asset_id`, `events[]`, expected tactic/priority) |
| `processed_events.csv` | One row per event: normalized time, encoded categoricals, cleaned command |
| `sequences.csv` | One row per sequence: features + label + `split` (train / test / demo) |
| `encoders.json` | Categorical vocabularies (0 = unknown) so ML and the API encode identically |
| `quality_report.json` | Result of all 16 data-quality checks |
| `dataset_manifest.json` | Version, seed, counts, SHA-256 checksums |

## Event schema (integration contract: do not rename fields)

`event_id, timestamp, sequence_id, asset_id, event_type, source, user, process, command, source_ip, destination_ip, technique, tactic`

`sequence_id` is used as `incident_id` downstream (e.g. `DEMO-S03`). Benign events have `technique = ""` and `tactic = "Benign"`.

## Label definition

Sequence label = **tactic of the last attack event** (benign noise is ignored, including benign events that occur after it).
Tactic ids: Execution 0, Persistence 1, Credential Access 2, Discovery 3, Lateral Movement 4, Collection 5, Exfiltration 6, Impact 7.

## For the ML member: leakage warning

Columns starting with `label_` are ground truth. `label_technique_seq` and `label_tactic_seq` reveal the answer and
**must not be used as features**. In `processed_events.csv`, `label_technique` / `label_tactic` / `label_tactic_id` are also labels only.
Split is by sequence, stratified by label (80/20), seed 42.

## How realism is controlled

- Variable chain length (3 to 15 events), variable timing (seconds within a stage, minutes between stages).
- 0 to 3 benign noise events per sequence, sometimes one trailing benign event.
- 12% of attack events use an **ambiguous generic command** (e.g. `cmd.exe /c dir`) while keeping the true label,
  so the tactic cannot always be read from a single event.
- Sanity check (scratch Random Forest, not a deliverable): about 74% accuracy on numeric features only, about 88% with
  text features. Learnable, but not trivially perfect.

## Known limitations (state these in the viva)

- Synthetic data: results describe this dataset only and do not claim real-world SOC performance.
- Balanced classes by construction (168 sequences per tactic); real incident data is heavily imbalanced.
- Tactic-asset combinations are uniform, so some are unrealistic (e.g. Impact on a dev VM).
- Asset `criticality_hint` values in `attack_scenarios.json` are suggestions; `config/assets.json` (Aman) is the source of truth.
- Technique IDs and commands are illustrative; verify IDs against attack.mitre.org.
- Demo scenarios come from the same generator as training data, so they are in-distribution.

## Data-quality checks (run by `preprocessing.py`)

No nulls in required fields, unique `event_id`, schema match, technique-to-tactic consistency, benign events carry no technique,
timestamp ordering, asset IDs known (also checked against `config/assets.json` once it exists), minimum sequence length,
all 8 tactics present, class balance, label equals last attack tactic, train/test disjoint by sequence, demo excluded from
train/test, all 10 demo scenarios present, near-duplicate rate below 5%.
