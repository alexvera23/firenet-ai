<p align="center">
  <strong> FireNet-AI</strong><br>
  <em>Firewall Adaptativo de Filtrado Dinámico IPv4/IPv6 con Machine Learning e Integración Kernel <code>nftables</code></em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white" alt="Docker Compose"/>
  <img src="https://img.shields.io/badge/Python-3.12%2B-blue?logo=python&logoColor=white" alt="Python 3.12+"/>
  <img src="https://img.shields.io/badge/Platform-Windows%20|%20macOS%20|%20Linux-lightgrey" alt="Multiplataforma"/>
  <img src="https://img.shields.io/badge/Kernel-nftables-green" alt="nftables"/>
  <img src="https://img.shields.io/badge/ML-MLP%20|%20RF%20|%20XGBoost-orange" alt="ML Models"/>
  <img src="https://img.shields.io/badge/Fase-5%20Completada-brightgreen" alt="Fase 5"/>
</p>

---

## Resumen

**FireNet-AI** es un sistema de firewall adaptativo en tiempo real que combina un clasificador neuronal (Perceptrón Multicapa — MLP) con el subsistema `nftables` del kernel Linux para detectar y bloquear automáticamente ataques de red en topologías dual-stack IPv4/IPv6, todo encapsulado en un entorno reproducible mediante **Docker**.

A diferencia de los firewalls estáticos tradicionales, FireNet-AI:

- **Detecta** amenazas emergentes mediante inferencia ML sobre flujos bidireccionales (14 características por flujo).
- **Reacciona** mediante reglas dinámicas `nftables` con TTL automático en el modo de contención real; el arranque Docker actual utiliza simulación.
- **Mitiga** el riesgo de falsos positivos mediante un Motor de Políticas de 6 estados con allowlist, persistencia temporal, cooldown y rate limiting.
- **Auditabilidad completa** con registro estructurado JSON de cada decisión en `logs/audit.jsonl`.

### Resultados Principales

Los valores corresponden a la campaña experimental documentada en el manuscrito; no constituyen una garantía de desempeño en tráfico no observado ni una medición de macOS.

| Métrica | Valor |
|:--------|:-----:|
| **F1-Score (MLP)** | 1.0000 |
| **Precisión / Recall** | 1.0000 / 1.0000 |
| **FPR** | 0.00% |
| **Latencia de inferencia** | 1.09 ms/flujo |
| **Tiempo de bloqueo E2 (BruteForce)** | 14 ms |
| **Tiempo de bloqueo E1 (PortScan)** | 280 ms |
| **Sobrecarga latencia de red** | +3.67 µs (p=0.3802, no significativo) |

> **Manuscrito científico completo**: [`docs/FireNet-AI_Manuscrito_Final.docx`](docs/FireNet-AI_Manuscrito_Final.docx)

---

## Arquitectura del Sistema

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
| **Separación de privilegios** | Separación lógica entre clasificación y ejecución; el laboratorio Docker actual opera en modo privilegiado |
| **Reglas temporales (TTL)** | El ejecutor contempla expiración automática y rollback de reglas temporales |
| **Allowlist inmutable** | IPs de gateway y servicios críticos nunca son bloqueadas |
| **Persistencia temporal** | Se requieren ≥ 2 detecciones consecutivas antes de aplicar regla (anti-flapping) |
| **Cooldown por IP** | 5 segundos entre acciones sobre la misma IP origen |
| **Rate limiting** | Máximo 10 reglas dinámicas por minuto |
| **Auditoría** | Cada decisión (OBSERVE/ALERT/APPLY/EXPIRE) registrada en `audit.jsonl` |

---

## Estructura del Repositorio

```
firenet-ai/
├── README.md                        # ← Este archivo
├── Dockerfile                       # Imagen base Python 3.12 + iproute2, nftables, fish
├── docker-compose.yml               # Orquestación privilegiada, red aislada y volúmenes
├── entrypoint.sh                    # Entrenamiento condicional, topología y pipeline
├── .dockerignore                    # Exclusiones del contexto de construcción
├── requirements.txt                 # Dependencias Python del proyecto
├── pytest.ini                       # Configuración de pytest
├── run_tests.sh                     # Script para ejecutar toda la suite de 78 tests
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
│   ├── firenet_best_model.pkl       # Modelo MLP generado durante el entrenamiento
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

## Requisitos e Instalación (Docker)

El stack de red (`iproute2`, `nftables`, `netns`, `fish`) y el entorno Python 3.12+ se ejecutan dentro de un contenedor Linux administrado por Docker. No es necesario instalar estas herramientas ni Python en el sistema anfitrión.

La configuración del laboratorio utiliza `privileged: true` para la creación de namespaces y `network_mode: none` para evitar conexiones con redes externas. Las reglas `nftables` se gestionan dentro del namespace `gateway`, no en el firewall nativo de macOS o Windows. El modo privilegiado no constituye una frontera de seguridad frente a código no confiable.

> **Estado de validación:** arranque automático, conectividad dual-stack, captura, inferencia, dashboard y 78 tests verificados en Docker Desktop para Windows. La ejecución en macOS (Apple Silicon e Intel) queda sujeta a la validación descrita a continuación.

### Requisitos Previos por Sistema Operativo

#### macOS (Apple Silicon e Intel)
1. **Docker Desktop para Mac** instalado y en ejecución: [descarga oficial](https://www.docker.com/products/docker-desktop/). Seleccionar la versión correspondiente a la arquitectura del equipo.
2. **Git** instalado (Xcode Command Line Tools mediante `xcode-select --install`, si es necesario).
3. Terminal de macOS (no requiere una máquina virtual configurada manualmente).

#### Windows
1. **Docker Desktop para Windows** instalado, abierto y en ejecución con WSL 2 habilitado.
2. **Git para Windows** instalado.

Comprobar las herramientas desde la terminal del sistema anfitrión:

```bash
git --version
docker --version
docker compose version
docker info
```

---

### Paso 1: Clonar la rama `main`

> **Importante:** la rama debe incluir `entrypoint.sh` y la configuración de arranque automático. Los scripts `.sh` y `.fish` deben conservar saltos de línea LF.

Los siguientes comandos son válidos en Terminal (macOS) y PowerShell (Windows):

```bash
git clone -c core.autocrlf=false -b main https://github.com/alexvera23/firenet-ai.git
cd firenet-ai
git branch
git ls-files Dockerfile docker-compose.yml entrypoint.sh
```

Si el repositorio ya fue clonado en esa rama, actualizarlo mediante `git pull --ff-only` antes de continuar. Si los archivos no aparecen, comprobar que se hayan publicado los cambios de arranque automático en la rama indicada.

---

### Paso 2: Construir y levantar el contenedor

```bash
docker compose up --build -d
docker compose logs -f firenet
```

Durante el arranque, `entrypoint.sh` realiza las siguientes operaciones:

1. Verifica la existencia de `models/firenet_best_model.pkl`; si no existe, ejecuta el entrenamiento comparativo (RF, XGBoost, MLP).
2. Crea los cuatro namespaces y sus enlaces virtuales, configura IPv4/IPv6 e inicializa `nftables`.
3. Espera la inicialización de las interfaces IPv6 y comprueba la conectividad.
4. Inicia el Pipeline IA en `veth-gw-c`, con `--dry-run` (simulación de decisiones de contención).

**Resultado esperado:** cuatro pruebas de conectividad `OK` y el mensaje `[PIPELINE START]` con `Dry-Run: True`. La primera construcción requiere descargar las dependencias; el entrenamiento se realiza únicamente si falta el modelo.

Presionar `Ctrl+C` para salir de la visualización de logs (el contenedor permanece activo).

```bash
docker compose ps
```

El servicio `firenet` debe permanecer en estado `Up`. No volver a ejecutar `setup_netns.fish setup` mientras el pipeline esté activo, ya que reconstruye las interfaces de captura.

---

### Paso 3: Comprobar herramientas de red y ejecutar los 78 tests

```bash
docker compose exec firenet python --version
docker compose exec firenet nft --version
docker compose exec firenet ip -V
docker compose exec firenet ip route
docker compose exec firenet ip netns list
docker compose exec firenet fish lab/topology/setup_netns.fish test
docker compose exec firenet python -m pytest tests/ -v
```

> **Resultado esperado:** sin ruta por defecto en el contenedor, cuatro namespaces (`client`, `attacker`, `gateway`, `target`), cuatro pings `OK` y `78 passed`. Las pruebas automatizadas no sustituyen la validación de captura y contención en vivo.

---

## Guía de Ejecución Paso a Paso (Reproducibilidad en Docker)

Todos los comandos se ejecutan desde la raíz del repositorio en el sistema anfitrión. No es necesario entrar a `fish`, activar el entorno virtual ni levantar manualmente la topología.

### Prueba en Vivo — Topología `netns` + Pipeline IA (3 Terminales)

**Topología creada dentro del contenedor:**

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

#### Terminal 1 — Pipeline IA

```bash
docker compose logs -f firenet
```

El pipeline ya se encuentra en ejecución. La interfaz `veth-gw-c` recibe el tráfico del cliente; no cubre por sí sola todos los flujos del laboratorio.

#### Terminal 2 — Dashboard de Monitoreo en vivo

```bash
docker compose exec firenet python -m src.monitoring.dashboard --interval 1.0 --netns gateway
```

#### Terminal 3 — Tráfico legítimo y verificación de auditoría

**Prueba 1 — Conectividad y captura IPv4 (ICMP):**

```bash
docker compose exec firenet ip netns exec client ping -c 10 10.0.2.10
```

**Prueba 2 — Conectividad y captura IPv6 (ICMP):**

```bash
docker compose exec firenet ip netns exec client ping -6 -c 10 fd00:2::10
```

**Prueba 3 — Auditoría y reglas del gateway:**

```bash
docker compose exec firenet tail -n 10 logs/audit.jsonl
docker compose exec firenet ip netns exec gateway nft list chain inet firenet dynamic_rules
```

| Prueba | Resultado esperado |
|:-------|:-------------------|
| ICMP IPv4 | 10 respuestas, 0% de pérdida |
| ICMP IPv6 | 10 respuestas, 0% de pérdida |
| Auditoría | Eventos con `model_version`, `score`, `policy_action` y `apply_status` |
| Política ante tráfico legítimo | `OBSERVE` cuando el score es inferior a T=0.85 |
| Reglas del kernel | Sin reglas dinámicas nuevas debido al modo `--dry-run` |

En la prueba IPv4 realizada en Windows se capturaron 20 paquetes (solicitudes y respuestas ICMP), con score 0.00 y acción `OBSERVE`. El archivo de auditoría conserva registros de corridas previas; verificar el timestamp y el `run_id` al interpretar los eventos. La prueba IPv6 de inferencia debe verificarse en el equipo de destino.

#### Escenarios Experimentales E0–E5

El arranque automatizado actual está orientado a la demostración de captura e inferencia en la interfaz del cliente. Los escenarios de la campaña original se conservan en `lab/traffic-scenarios/generator.py`, el dataset y los resultados experimentales de `experiments/runs/`.

| Escenario | Evaluación |
|:----------|:-----------|
| E0 (Benigno) | Clasificación de tráfico legítimo; la prueba ICMP anterior es una comprobación funcional, no una reproducción completa de E0 |
| E1 (PortScan) | Consultar resultados de detección y TTB de la campaña documentada |
| E2 (BruteForce) | Consultar resultados de detección y TTB de la campaña documentada |
| E3 (DDoS) | Consultar resultados de detección y TTB de la campaña documentada |
| E4/E5 (Zero-Day) | Evaluación del modelo sobre escenarios reservados del dataset |

> El modo `--dry-run` no aplica bloqueos reales. Los escenarios de ataque y la medición de TTB de la campaña original no se consideran reproducidos por esta demostración. La captura simultánea de interfaces y la contención dinámica real requieren validación adicional. Mantener los experimentos exclusivamente dentro del laboratorio aislado.

---

### Reproducción por Fases (Dataset, ML, Experimentos y Gráficas)

#### Fase 2 — Dataset y Entrenamiento ML

El dataset consolidado está incluido en el repositorio. Para evaluar el modelo con los datos disponibles:

```bash
docker compose exec firenet python -m src.ml.evaluate
```

Para regenerar el modelo, ejecutar el entrenamiento con el pipeline detenido o en una sesión separada de mantenimiento; el pipeline debe reiniciarse para cargar el nuevo artefacto. La regeneración del dataset desde capturas originales requiere disponer de los archivos `.pcap` correspondientes.

#### Fase 4 — Campaña Experimental, Ablación y Estadística

Los resultados de las campañas baseline y adaptive están disponibles en `experiments/runs/`. El análisis de los artefactos existentes puede realizarse sin generar tráfico adicional:

```bash
docker compose exec firenet python experiments/analysis/stats.py
```

La ejecución completa de `runner.py` y `ablation.py` requiere revisar su interacción con el pipeline automático y las dependencias de la campaña original; no ejecutarlos simultáneamente con la demostración en vivo.

#### Fase 5 — Generación de Gráficas y Manuscrito Científico

Las figuras y el manuscrito final están disponibles en `docs/`. Para regenerarlos, la imagen debe incluir las dependencias adicionales de `requirements.txt` (entre ellas `matplotlib` y `python-docx`), que no forman parte de la instalación mínima actual. Incorporarlas al Dockerfile antes de construir la imagen si se requiere esta fase.

---

### Diagnóstico de Ejecución

| Incidencia | Comprobación |
|:-----------|:-------------|
| Docker no responde | Abrir Docker Desktop y comprobar `docker info` |
| Contenedor detenido | `docker compose logs firenet` |
| Modelo no encontrado | Revisar el entrenamiento automático en los logs y la existencia de `models/firenet_best_model.pkl` |
| IPv6 sin conectividad | Repetir `docker compose exec firenet fish lab/topology/setup_netns.fish test` después de inicializar las interfaces |
| `Interface 'any' not found` | Utilizar la interfaz `veth-gw-c` configurada en el arranque |
| Dashboard sin eventos nuevos | Generar tráfico legítimo después de que aparezca `[PIPELINE START]` |
| Error de kernel o permisos en macOS | Comprobar el soporte de namespaces y nftables del entorno Linux de Docker; conservar el aislamiento y revisar los logs |

---

### Apagar el contenedor al finalizar

Desde **PowerShell (Windows)** o **Terminal (macOS)** en la raíz del proyecto:

```bash
docker compose down
```

---

## Resumen de Resultados Principales

Resultados de la campaña experimental original, conservados para trazabilidad. Los valores de latencia pueden variar según el hardware y el entorno de ejecución.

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

## Trazabilidad de Artefactos

| Artefacto | Ruta | Descripción |
|:----------|:-----|:------------|
| Infraestructura Docker | `Dockerfile`, `docker-compose.yml`, `entrypoint.sh` | Contenedor privilegiado con Python 3.12 + `nftables` + `netns` |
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

## Autoría e Información Académica

**Institución:** Benemérita Universidad Autónoma de Puebla — Facultad de Ciencias de la Computación  
**Asignatura:** Intercomunicación y Seguridad en Redes  
**Responsable académico:** Dr. Mariano Larios Gómez  
**Fecha:** Noviembre 2026

---

## Licencia

Este proyecto fue desarrollado con fines académicos y de investigación.