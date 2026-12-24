#!/bin/sh
set -eu
# Run from a verified, extracted AccountingPlus release candidate.
command -v python3 >/dev/null 2>&1 || { echo 'Python 3 is required (included in Ubuntu 24.04 server).'; exit 1; }
exec python3 "$(dirname "$0")/accountingplus.py" install "$@"
