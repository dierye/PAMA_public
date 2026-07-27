#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAMA_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VENV_DIR="${PAMA_DIR}/.venv"

unset PYTHONHOME
unset PYTHONPATH
export VIRTUAL_ENV="${VENV_DIR}"
export PATH="${VENV_DIR}/bin:${PATH}"

cd "${PAMA_DIR}"
exec "${VENV_DIR}/bin/python" "${PAMA_DIR}/src/external_detectors/prompt_baseline_cli.py" "$@"
