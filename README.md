<p align="center">
  <strong>🔥 FireNet-AI</strong><br>
  <em>Firewall Adaptativo de Filtrado Dinámico IPv4/IPv6 con Machine Learning e Integración Kernel <code>nftables</code></em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-blue?logo=python" alt="Python 3.12+"/>
  <img src="https://img.shields.io/badge/OS-Arch%20Linux-1793D1?logo=archlinux" alt="Arch Linux"/>
  <img src="https://img.shields.io/badge/Kernel-nftables-green" alt="nftables"/>
  <img src="https://img.shields.io/badge/ML-MLP%20|%20RF%20|%20XGBoost-orange" alt="ML Models"/>
  <img src="https://img.shields.io/badge/Fase-5%20Completada-brightgreen" alt="Fase 5"/>
</p>

---

## 📋 Resumen

**FireNet-AI** es un sistema de firewall adaptativo en tiempo real que combina un clasificador neuronal (Perceptrón Multicapa — MLP) con el subsistema `nftables` del kernel Linux para detectar y bloquear automáticamente ataques de red en topologías dual-stack IPv4/IPv6.

A diferencia de los firewalls estáticos tradicionales, FireNet-AI:

- **Detecta** amenazas emergentes mediante inferencia ML sobre flujos bidireccionales (14 características por flujo).
- **Reacciona** en milisegundos inyectando reglas dinámicas `nftables` con TTL automático (rollback garantizado).
- **Protege** contra falsos positivos mediante un Motor de Políticas de 6 estados con allowlist, persistencia temporal, cooldown y rate limiting.
- **Auditabilidad completa** con registro estructurado JSON de cada decisión en `logs/audit.jsonl`.

### Resultados Principales

| Métrica | Valor |
|:--------|:-----:|
| **F1-Score (MLP)** | 1.0000 |
| **Precisión / Recall** | 1.0000 / 1.0000 |
| **FPR** | 0.00% |
| **Latencia de inferencia** | 1.09 ms/flujo |
| **Tiempo de bloqueo E2 (BruteForce)** | 14 ms |
| **Tiempo de bloqueo E1 (PortScan)** | 280 ms |
| **Sobrecarga latencia de red** | +3.67 µs (p=0.3802, no significativo) |

> 📄 **Manuscrito científico completo**: [`docs/FireNet-AI_Manuscrito_Final.docx`](docs/FireNet-AI_Manuscrito_Final.docx)

---

## 🏗️ Arquitectura del Sistema

```
Tráfico de Red ──► [ Sniffer Scapy L2/L3 ]
                         │
                         ▼
             [ FlowExtractor (Ventana 2.0s) ]
             Vector: 14 Características (pps, bps, syn_flag...)
                         │
                         ▼
             [ Inferencia MLP (1.09 ms) ] ──► Score [0.0, 1.0]
                         │
                         ▼
             [ Motor de Políticas (PolicyEngine) ]
             ├─ Umbral Mínimo: T = 0.85
             ├─ Allowlist: Gateways e IPs protegidas
             ├─ Persistencia: ≥ 2 alertas consecutivas
             ├─ Cooldown: 5 s por IP de origen
             └─ Rate Limit: Máximo 10 reglas/min
                         │
                  Acción = APPLY
                         │
                         ▼
             [ NftablesExecutor (Tokenizado, Seguro) ]
             nft add rule inet firenet dynamic_rules
                 ip saddr <IP> drop comment "firenet_id=<ID> timeout=60s"
                         │
                         ▼
             Registro → logs/audit.jsonl
```

### Principios de Seguridad

| Principio | Implementación |
|:----------|:---------------|
| **Separación de privilegios** | El clasificador ML opera sin privilegios; solo `NftablesExecutor` requiere `CAP_NET_ADMIN` |
| **Reglas temporales (TTL)** | Cada regla expira automáticamente en 60 s — rollback garantizado |
| **Allowlist inmutable** | IPs de gateway y servicios críticos nunca son bloqueadas |
| **Persistencia temporal** | Se requieren ≥ 2 detecciones consecutivas antes de aplicar regla (anti-flapping) |
| **Cooldown por IP** | 5 segundos entre acciones sobre la misma IP origen |
| **Rate limiting** | Máximo 10 reglas dinámicas por minuto |
| **Auditoría** | Cada decisión (OBSERVE/ALERT/APPLY/EXPIRE) registrada en `audit.jsonl` |

---

## 📁 Estructura del Repositorio

```
firenet-ai/
├── README.md                        # ← Este archivo
├── requirements.txt                 # Dependencias Python del proyecto
├── pytest.ini                       # Configuración de pytest
├── run_tests.sh                     # Script para ejecutar toda la suite de tests
│
├── lab/                             # Infraestructura de laboratorio
│   ├── topology/
│   │   └── setup_netns.fish         # Creación de namespaces de red (client, gateway, attacker, target)
│   ├── firewall-baseline/
│   │   └── nftables.conf            # Reglas estáticas de referencia (línea base)
│   └── traffic-scenarios/
│       ├── generator.py             # Generador de tráfico para escenarios E0–E5
│       └── collect_dataset.py       # Extractor de dataset desde capturas .pcap
│
├── data/
│   ├── raw/                         # Capturas .pcap por escenario (E0–E5)
│   ├── processed/
│   │   └── dataset_v1.csv           # Dataset consolidado (3,906 flujos, 14 features)
│   └── schemas/
│       └── dataset_schema.json      # Esquema JSON del dataset
│
├── src/                             # Código fuente del sistema
│   ├── capture/
│   │   └── sniffer.py               # Captura de paquetes con Scapy (L2/L3)
│   ├── features/
│   │   └── extractor.py             # FlowExtractor: ventanas deslizantes → vector 14-dim
│   ├── ml/
│   │   ├── train.py                 # Entrenamiento comparativo (RF, XGBoost, MLP)
│   │   └── evaluate.py              # Evaluación con métricas y matriz de confusión
│   ├── policy/
│   │   └── engine.py                # PolicyEngine: máquina de estados de 6 fases
│   ├── firewall/
│   │   └── executor.py              # NftablesExecutor: inyección tokenizada de reglas
│   ├── monitoring/
│   │   └── dashboard.py             # Tablero CLI en tiempo real
│   ├── pipeline.py                  # Pipeline completo sniffer→ML→policy→nftables
│   └── models.py                    # Definiciones de modelos
│
├── models/
│   ├── firenet_best_model.pkl       # Modelo MLP entrenado (serializado)
│   └── model_metadata.json          # Metadatos: features, métricas, timestamp
│
├── tests/
│   ├── test_ml.py                   # Tests unitarios del módulo ML
│   └── test_policy_firewall.py      # Tests de integración Policy + Firewall
│
├── experiments/
│   ├── runner.py                    # Orquestador de campaña (baseline vs adaptive)
│   ├── ablation.py                  # Pruebas de ablación (A1, A3, A4, A6)
│   ├── analysis/
│   │   ├── plot_results.py          # Generación de figuras (fig1–fig4)
│   │   └── stats.py                 # Análisis estadístico (Shapiro-Wilk, t-test)
│   ├── configs/                     # Configuraciones de campañas
│   └── runs/                        # Resultados experimentales (JSON)
│       ├── RUN_TRAIN_EVAL_*.json    # Resultados de entrenamiento/evaluación
│       ├── exp_baseline_*.json      # Ejecuciones línea base estática
│       ├── exp_adaptive_*.json      # Ejecuciones FireNet-AI adaptativo
│       └── ablation_summary.json    # Resumen de pruebas de ablación
│
├── logs/
│   └── audit.jsonl                  # Log de auditoría estructurado
│
└── docs/
    ├── paper_draft.md               # Fuente del manuscrito científico
    ├── FireNet-AI_Manuscrito_Final.docx  # Manuscrito final compilado
    ├── ROADMAP.md                   # Plan de ejecución por fases
    └── figures/                     # Figuras generadas
        ├── fig1_confusion_matrix.png
        ├── fig2_model_comparison.png
        ├── fig3_latency_ttb.png
        └── fig4_ablation.png
```

---

## ⚙️ Requisitos e Instalación

### Dependencias del Sistema (Arch Linux)

```bash
# Paquetes del sistema
sudo pacman -S iproute2 nftables python tcpdump fish

# Verificar versiones
nft --version        # >= 1.0
ip -V                # iproute2
python3 --version    # >= 3.12
```

### Entorno Virtual Python

```bash
# Crear y activar entorno virtual
python3 -m venv .venv
source .venv/bin/activate    # bash/zsh
# source .venv/bin/activate.fish  # fish shell

# Instalar dependencias
pip install -r requirements.txt
```

---

## 🚀 Guía de Ejecución Paso a Paso (Reproducibilidad)

### Fase 1 — Infraestructura de Red (Namespaces)

```bash
# Crear topología de 4 namespaces con forwarding IPv4/IPv6
sudo fish lab/topology/setup_netns.fish

# Verificar conectividad
sudo ip netns exec client ping -c 3 10.0.2.10        # IPv4
sudo ip netns exec client ping -c 3 fd00:2::10        # IPv6
sudo ip netns exec gateway nft list ruleset            # Reglas base
```

**Topología creada:**
```
[ client: 10.0.1.10 / fd00:1::10 ]
        │  veth-c-gw
        ▼
┌───────────────────────────────────────────┐
│   GATEWAY (ns: gateway)                    │
│   IP Forwarding IPv4 & IPv6               │
│   nftables: table inet firenet            │
│   Cadena: dynamic_rules [priority -1]     │
└───────────────────────────────────────────┘
        ▲                        │
        │ veth-a-gw              │ veth-gw-t
        │                        ▼
[ attacker: 10.0.3.10 ]  [ target: 10.0.2.10 ]
  fd00:3::10               fd00:2::10
```

### Fase 2 — Dataset y Entrenamiento ML

```bash
# 1. Generar tráfico por escenario (E0–E5) — requiere namespaces activos
sudo python3 lab/traffic-scenarios/generator.py

# 2. Extraer features desde capturas .pcap → dataset_v1.csv
python3 lab/traffic-scenarios/collect_dataset.py

# 3. Entrenar y evaluar modelos comparativos (RF, XGBoost, MLP)
python3 src/ml/train.py
python3 src/ml/evaluate.py

# Resultado: models/firenet_best_model.pkl (MLP seleccionado)
#            models/model_metadata.json
#            experiments/runs/RUN_TRAIN_EVAL_*.json
```

### Fase 3 — Tests y Pipeline en Vivo

```bash
# 1. Ejecutar suite de tests unitarios e integración
pytest -v

# 2. Pipeline en modo dry-run (sin escribir reglas nftables)
python3 src/pipeline.py --dry-run

# 3. Pipeline activo con nftables (requiere CAP_NET_ADMIN)
sudo python3 src/pipeline.py
```

### Fase 4 — Campaña Experimental Comparativa

```bash
# 1. Ejecutar campaña línea base estática
python3 experiments/runner.py baseline

# 2. Ejecutar campaña FireNet-AI adaptativo
python3 experiments/runner.py adaptive

# 3. Ejecutar pruebas de ablación
python3 experiments/ablation.py

# Resultados en: experiments/runs/exp_baseline_*.json
#                experiments/runs/exp_adaptive_*.json
#                experiments/runs/ablation_summary.json
```

### Fase 5 — Visualización, Monitoreo y Documentación

```bash
# 1. Tablero de monitoreo CLI en tiempo real
python3 src/monitoring/dashboard.py

# 2. Generar figuras desde resultados experimentales
python3 experiments/analysis/plot_results.py
# → docs/figures/fig1_confusion_matrix.png
# → docs/figures/fig2_model_comparison.png
# → docs/figures/fig3_latency_ttb.png
# → docs/figures/fig4_ablation.png

# 3. Generar manuscrito final (.docx)
python3 docs/generate_manuscript.py
# → docs/FireNet-AI_Manuscrito_Final.docx
```

---

## 📊 Resumen de Resultados Principales

### Comparación de Modelos de Detección

| Modelo | Precisión | Recall | F1-Score | ROC-AUC | FPR | Latencia Inferencia |
|:-------|:---------:|:------:|:--------:|:-------:|:---:|:-------------------:|
| Random Forest | 1.0000 | 0.2745 | 0.4308 | 1.0000 | 0.00% | 27.97 ms |
| XGBoost | 0.9882 | 0.2745 | 0.4297 | 0.6324 | 0.33% | 3.20 ms |
| **MLP (FireNet-AI)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.00%** | **1.09 ms** |

> **Nota:** RF y XGBoost fallaron al generalizar a escenarios Zero-Day (E4/E5) con FNR=72.55%. El MLP logró 306 TP y 300 TN sin errores.

### Desempeño Operativo en Vivo

| Escenario | Modo | Reglas | TTB | Bloqueado | Latencia p50 |
|:----------|:----:|:------:|:---:|:---------:|:------------:|
| E0 (Benigno) | Estático | 0 | — | N/A | 0.027 ms |
| E0 (Benigno) | **Adaptativo** | 0 | — | N/A (0% FP) | 0.044 ms |
| E1 (PortScan) | Estático | 0 | ∞ | ✗ Infiltrado | 0.030 ms |
| E1 (PortScan) | **Adaptativo** | 1 | **280 ms** | ✓ Bloqueado | 0.029 ms |
| E2 (BruteForce) | Estático | 0 | ∞ | ✗ Infiltrado | 0.028 ms |
| E2 (BruteForce) | **Adaptativo** | 2 | **14 ms** | ✓ Bloqueado | 0.030 ms |
| E3 (DDoS) | Estático | 0 | ∞ | ✗ Saturado | 0.026 ms |
| E3 (DDoS) | **Adaptativo** | 2 | **1,280 ms** | ✓ Bloqueado | 0.036 ms |

### Pruebas de Ablación

| Prueba | Hallazgo |
|:-------|:---------|
| **A1** (sin features temporales) | F1 cae de 0.9574 → 0.3592 (−59.8%) — `pps`, `bps`, `duration` son críticos |
| **A3** (sin persistencia temporal) | Induce oscilaciones y falsos positivos ante ráfagas benignas |
| **A4** (barrido umbral T) | T=0.85 óptimo: F1=1.0 y FPR=0.0% estable en [0.50, 0.98] |
| **A6** (paridad IPv4 vs IPv6) | 1,973 IPv4 vs 1,933 IPv6 — desempeño idéntico, sin sesgo por familia |

---

## 📚 Trazabilidad de Artefactos

| Artefacto | Ruta | Descripción |
|:----------|:-----|:------------|
| Modelo entrenado | `models/firenet_best_model.pkl` | MLP serializado con `joblib` |
| Metadatos del modelo | `models/model_metadata.json` | Features, métricas, timestamp |
| Dataset | `data/processed/dataset_v1.csv` | 3,906 flujos × 14 features |
| Resultados entrenamiento | `experiments/runs/RUN_TRAIN_EVAL_*.json` | Comparativa RF vs XGBoost vs MLP |
| Resultados operativos | `experiments/runs/exp_*.json` | Campañas baseline y adaptive |
| Ablación | `experiments/runs/ablation_summary.json` | A1, A3, A4, A6 |
| Figuras | `docs/figures/fig[1-4]_*.png` | Matriz confusión, comparativa, latencia, ablación |
| Log de auditoría | `logs/audit.jsonl` | Registro completo de decisiones del pipeline |
| Manuscrito científico | `docs/FireNet-AI_Manuscrito_Final.docx` | Artículo experimental completo |

---

## 👥 Autoría e Información Académica

**Institución:** Benemérita Universidad Autónoma de Puebla — Facultad de Ciencias de la Computación  
**Asignatura:** Intercomunicación y Seguridad en Redes  
**Responsable académico:** Dr. Mariano Larios Gómez  
**Fecha:** Noviembre 2026

---

## 📄 Licencia

Este proyecto fue desarrollado con fines académicos y de investigación.
