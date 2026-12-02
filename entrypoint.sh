
#!/bin/bash

set -e

cd /app

echo "[FireNet-AI] Iniciando sistema..."

source /app/.venv/bin/activate

mkdir -p models logs

if [ ! -f models/firenet_best_model.pkl ]; then
    echo "[FireNet-AI] Entrenando modelo..."
    python -m src.ml.train
else
    echo "[FireNet-AI] Modelo disponible."
fi

echo "[FireNet-AI] Configurando topologia..."
fish lab/topology/setup_netns.fish setup

echo "[FireNet-AI] Esperando interfaces IPv6..."
sleep 3

echo "[FireNet-AI] Verificando conectividad..."
fish lab/topology/setup_netns.fish test

echo "[FireNet-AI] Iniciando pipeline..."

exec ip netns exec gateway /app/.venv/bin/python \
    -m src.pipeline \
    --interface veth-gw-c \
    --netns gateway \
    --dry-run
