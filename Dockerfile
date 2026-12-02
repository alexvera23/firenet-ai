FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Herramientas de red (netns, nftables), fish, sudo y conversor de gráficas
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    nftables \
    fish \
    sudo \
    iputils-ping \
    procps \
    librsvg2-bin \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Instalar dependencias Python en /app/.venv para mantener compatibilidad con runner.py
RUN python -m venv /app/.venv \
    && /app/.venv/bin/pip install --no-cache-dir --upgrade pip \
    && /app/.venv/bin/pip install --no-cache-dir \
        pytest \
        joblib \
        pandas \
        scikit-learn \
        xgboost \
        scapy \
        numpy \
        psutil \
        scipy

ENV PATH="/app/.venv/bin:$PATH"

COPY . /app

RUN chmod +x /app/run_tests.sh /app/lab/topology/setup_netns.fish

CMD ["bash", "/app/entrypoint.sh"]