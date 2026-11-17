#!/usr/bin/env bash
# Ejecutar tests de FireNet-AI usando el Python del entorno virtual activo
# Uso: ./run_tests.sh [archivo_test] [opciones_pytest]
# Ejemplo: ./run_tests.sh tests/test_policy_firewall.py

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${SCRIPT_DIR}/.venv/bin/python3"
TESTS=${1:-"tests/test_policy_firewall.py"}

if [ ! -f "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

PYTHONPATH="${SCRIPT_DIR}" "${PYTHON_BIN}" -m pytest "${TESTS}" "${@:2}"
