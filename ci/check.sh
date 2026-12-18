#!/usr/bin/env bash
set -euo pipefail
bash scripts/install-lxc.sh --check-release
python3 -m unittest discover -s tests -v
python3 -m compileall -q app

bash -n scripts/setup-host-firewall.sh
python3 -m py_compile scripts/netsec-host-firewall-collect.py

python3 -m py_compile scripts/netsec-host-security-collect.py

bash -n scripts/setup-host-health.sh
python3 -m py_compile scripts/netsec-host-health-collect.py

bash -n scripts/setup-broken-arrow.sh
python3 -m py_compile scripts/netsec-broken-arrow.py

bash -n scripts/setup-investigation.sh
python3 -m py_compile scripts/netsec-investigation-collect.py
