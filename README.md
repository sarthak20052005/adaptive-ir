# Adaptive Incident Response Playbook Generation

PBL project: predicts the MITRE ATT&CK tactic from a security-event sequence, combines it with asset
criticality, and generates a prioritized incident-response playbook.

## Team

| Member | Module | Folders |
|---|---|---|
| Sarthak Anand | Data and Attack Simulation | data/, scripts/ |
| Omprasad Tilak | Machine Learning | ml/, models/ |
| Aman Gupta | Decision Intelligence | decision/, config/ |
| Shreyash Ghare | Playbook, Backend, Dashboard | playbooks/, backend/, frontend/ |

## Quick start

    pip install -r requirements.txt
    python scripts/generate_dataset.py
    python scripts/preprocessing.py

See data/DATASET_README.md for the dataset schema and label definition.
