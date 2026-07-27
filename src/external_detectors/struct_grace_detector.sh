#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAMA_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PROJECT_DIR="${STRUCT_GRACE_DIR:-$(cd "${PAMA_DIR}/.." && pwd)/Struct_GRACE}"
VENV_DIR="${PROJECT_DIR}/.venv"

unset PYTHONHOME
unset PYTHONPATH
export VIRTUAL_ENV="${VENV_DIR}"
export PATH="${VENV_DIR}/bin:${PATH}"

cd "${PROJECT_DIR}"
exec "${VENV_DIR}/bin/python" "${PAMA_DIR}/src/external_detectors/struct_grace_cli.py" "$@"
