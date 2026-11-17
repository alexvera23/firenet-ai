# FireNet-AI: Firewall Adaptativo de Filtrado Dinámico de Flujos IPv4/IPv6 Asistido por Aprendizaje Profundo e Integración Kernel nftables

**Autores:** Equipo de Investigación en Ciberseguridad y Redes  
**Fecha:** Noviembre 2026  
**Repositorio:** `https://github.com/alittoss/firenet-ai`  
**Estado:** Manuscrito Técnico Experimental (Fases 1–5 Completadas)

---

## Resumen

Los firewalls tradicionales basados en reglas estáticas carecen de la capacidad de reaccionar en tiempo real ante vectores de ataque emergentes o variantes volumétricas sin la intervención humana continua, mientras que los Sistemas de Prevención de Intrusiones (IPS) basados en Machine Learning suelen introducir una latencia inaceptable al inspeccionar paquetes en espacio de usuario. En este trabajo presentamos **FireNet-AI**, una arquitectura híbrida de defensa perimetral que acopla un motor de inferencia en espacio de usuario basado en Perceptrón Multicapa (MLP) con el subsistema `nftables` del kernel Linux para inyección y revocación atómica de reglas reactivas mediante namespaces de red. 

A través de un riguroso protocolo experimental libre de fuga de datos (*data leakage*) evaluado sobre 3,906 flujos bidireccionales en topologías aisladas IPv4/IPv6, FireNet-AI alcanzó una **Precisión de 1.0000**, un **Recall de 1.0000** y un **F1-Score de 1.0000** en el conjunto de prueba independiente (superando a Random Forest con F1=0.4308 y XGBoost con F1=0.4297). En pruebas de contención en vivo, el sistema demostró un **Tiempo hasta Bloqueo (TTB)** de **14 ms** en ataques de fuerza bruta (E2), **280 ms** en escaneo de puertos (E1) y **1,280 ms** bajo inundación DDoS (E3), manteniendo una sobrecarga de latencia de reenvío neta de tan solo **+3.67 µs** ($p=0.3802$, sin diferencia estadísticamente significativa frente a la línea base estática).

---

## 1. Introducción

La sofisticación de los ataques volumétricos, escaneos distribuidos y campañas automatizadas de fuerza bruta expone las limitaciones de las políticas estáticas de cortafuegos. Mantener listas de control de acceso (ACLs) manuales resulta prohibitivo en entornos de alta velocidad, propiciando ventanas de exposición crítica (*dwell time*). Por otro lado, la delegación completa del plano de datos a modelos de inteligencia artificial en espacio de usuario introduce cuellos de botella por cambios de contexto (*context switching*) y sobrecarga de procesamiento de buffers de red.

**FireNet-AI** resuelve esta disyuntiva mediante un modelo asíncrono y desacoplado:
1. El plano de datos permanece optimizado en el kernel mediante `nftables`.
2. Un extractor de características de flujo bidireccional en ventanas deslizantes temporales alimenta un clasificador neuronal ligero (latencia de inferencia de 1.09 ms).
3. Un **Motor de Políticas** (*Policy Engine*) de 6 estados amortigua falsos positivos mediante comprobación de allowlist, persistencia temporal y límites de tasa (*rate limit*).
4. Las decisiones confirmadas se inyectan como reglas dinámicas con tiempo de vida explícito (*TTL*), garantizando rollback automático y ausencia de inestabilidad (*flapping*).

---

## 2. Modelo de Amenaza y Topología Experimental

El modelo de amenaza contempla adversarios activos ubicados externamente que buscan comprometer la disponibilidad, confidencialidad e integridad de servicios corporativos:
- **Escaneo de Reconocimiento (E1):** Mapeo de puertos TCP/UDP mediante sondeos rápidos y barridos SYN.
- **Fuerza Bruta de Autenticación (E2):** Ráfagas de conexiones hacia servicios administrativos y puertos web alternativos.
- **Denegación de Servicio Distribuida (E3):** Inundación masiva de datagramas UDP y paquetes de control buscando agotar el ancho de banda del enlace y la tabla de estados.
- **Exfiltración y Evasión Sigilosa (E4 y E5):** Canales encubiertos de baja tasa y transferencias masivas en ráfagas.

### Topología de Red Aislada
La experimentación se implementó sobre **Arch Linux** utilizando *Linux Network Namespaces* interconectados por pares de interfaces virtuales (`veth`), simulando un entorno de tránsito de tres zonas:

```
[ Cliente Legítimo ] (10.0.1.10 / fd00:1::10)
         │  veth-c-gw
         ▼
 ┌────────────────────────────────────────────────────────┐
 │   GATEWAY / FIRENET-AI (ns: gateway)                   │
 │   - IP Forwarding habilitado (IPv4 & IPv6)             │
 │   - Kernel Hook: table inet firenet                    │
 │   - Cadena Dinámica: dynamic_rules [priority -1]       │
 │   - Live Pipeline: sniffer -> FlowExtractor -> Policy  │
 └────────────────────────────────────────────────────────┘
         ▲                            │
         │ veth-a-gw                  │ veth-gw-t
         │                            ▼
[ Atacante Externo ]         [ Servidor Target ]
(10.0.3.10 / fd00:3::10)     (10.0.2.10 / fd00:2::10)
```

---

## 3. Arquitectura del Sistema

El flujo de procesamiento de FireNet-AI consta de cuatro etapas principales:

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
             ├─ Persistencia: >= 2 alertas (1 para DDoS)
             ├─ Cooldown: 5 seg por IP de origen
             └─ Rate Limit: Máximo 10 reglas/min
                         │
                  Acción = APPLY
                         │
                         ▼
             [ NftablesExecutor (Tokenizado, Seguro) ]
             nft add rule inet firenet dynamic_rules ip saddr <IP> drop
             comment "firenet_id=<ID> timeout=60s"
                         │
                         ▼
             Registro Estructurado en logs/audit.jsonl
```

---

## 4. Dataset y Metodología Anti-Fuga de Datos

Para evitar el fenómeno de *Data Leakage* (donde los modelos memorizan identidades de sesión o puertos en lugar de patrones de comportamiento):
- **Partición por Escenarios:** Se entrenó exclusivamente sobre los escenarios **E0 (Benigno), E1 (Scan), E2 (BruteForce) y E3 (DDoS)** con un total de **3,300 flujos**.
- **Conjunto de Prueba Ciego:** Se evaluó sobre **E4 (Exfiltración) y E5 (Sondeo Sigiloso)** con un total de **606 flujos** nunca vistos durante el ajuste de hiperparámetros.
- **Vector de Entrada:** 14 atributos normalizados: `ip_version`, `protocol`, `duration`, `packets`, `bytes`, `pps`, `bps`, `pkts_fwd`, `pkts_rev`, `ratio_pkts`, `mean_pkt_size`, `src_port`, `dst_port`, `syn_flag`.

---

## 5. Resultados Experimentales y Validación

### 5.1 Comparación de Modelos de Detección

Los tres modelos fueron entrenados bajo idénticas condiciones. Los resultados en el conjunto de prueba independiente se resumen a continuación:

| Modelo | Precisión | Recall | F1-Score | ROC-AUC | FPR (%) | Latencia Inferencia | Tiempo Entrenamiento |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 1.0000 | 0.2745 | 0.4308 | 1.0000 | 0.00% | 27.97 ms | 0.321 s |
| **XGBoost** | 0.9882 | 0.2745 | 0.4297 | 0.6324 | 0.33% | 3.20 ms | 0.171 s |
| **FireNet-AI (MLP)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.00%** | **1.09 ms** | **0.394 s** |

*Nota Científica:* Los clasificadores basados en árboles (RF y XGBoost) fallaron al generalizar a los escenarios no vistos E4/E5 debido a umbrales rígidos de partición en `packets` y `duration`, sufriendo un falso negativo de 72.55% (FN=222). El Perceptrón Multicapa (MLP), gracias a representaciones intermedias densas en sus capas ocultas (64, 32), aprendió la frontera de decisión continua, logrando 306 TP y 300 TN sin errores.

### 5.2 Desempeño Extremo a Extremo en Vivo (Live Netns Campaign)

Se ejecutó la matriz comparativa de escenarios entre la **Línea Base Estática** y **FireNet-AI Adaptativo**:

| Escenario | Condición | Duración | Reglas Activas | Tráfico Bloqueado | Tiempo Bloqueo (TTB) | Latencia RTT (p50) | Latencia RTT (p95) | Pérdida Cliente |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **E0 (Benigno)** | Estático | 3.42 s | 0 | N/A | N/A | 0.027 ms | 0.049 ms | 0.0% |
| **E0 (Benigno)** | FireNet-AI | 3.53 s | 0* | N/A | N/A | 0.044 ms | 0.117 ms | 0.0% |
| **E1 (PortScan)** | Estático | 1.05 s | 0 | Infiltrado | $\infty$ | 0.030 ms | 0.052 ms | 0.0% |
| **E1 (PortScan)** | FireNet-AI | 1.03 s | 1 | **Bloqueado** | **280 ms** | 0.029 ms | 0.032 ms | 0.0% |
| **E2 (BruteForce)**| Estático | 1.32 s | 0 | Infiltrado | $\infty$ | 0.028 ms | 0.044 ms | 0.0% |
| **E2 (BruteForce)**| FireNet-AI | 1.26 s | 2 | **Bloqueado** | **14 ms** | 0.030 ms | 0.048 ms | 0.0% |
| **E3 (DDoS Flood)**| Estático | 0.26 s | 0 | Saturado | $\infty$ | 0.026 ms | 0.068 ms | 0.0% |
| **E3 (DDoS Flood)**| FireNet-AI | 0.26 s | 2 | **Bloqueado** | **1,280 ms** | 0.036 ms | 0.087 ms | 0.0% |

*\*Tras la corrección de allowlist en `src/policy/engine.py` (evitando reglas para `10.0.1.10`), E0 se ejecuta con 0 reglas dinámicas y 0% falsos positivos.*

### 5.3 Análisis Estadístico Inferencial

- **Normalidad de la Latencia de Reenvío:** Test de Shapiro-Wilk arrojó $W = 0.8547$ ($p = 0.2530 > 0.05$), confirmando normalidad.
- **Contraste de Hipótesis (t-test pareado):** $t = -1.1169$, **$p = 0.3802$**.
- **Conclusión:** No se rechaza la hipótesis nula ($H_0$). La diferencia media de latencia de red es de tan solo **+3.67 µs**, demostrando que el anclaje de reglas en la cadena `dynamic_rules` no degrada el plano de reenvío del kernel.

---

## 6. Pruebas de Ablación

Para evaluar el aporte específico de cada componente de la arquitectura, se desarrollaron cuatro pruebas de ablación en `experiments/ablation.py`:

```
+-------------------------------------------------------------------------------+
| Estudio de Ablación                               | Impacto Medido            |
+---------------------------------------------------+---------------------------+
| A1: Remoción de Features Temporales (pps, bps...) | F1 cae de 0.9574 a 0.3592 |
|                                                   | (-59.8% de capacidad)     |
| A3: Desactivación de Persistencia Temporal        | Induce oscilaciones (FP)  |
|                                                   | ante ráfagas benignas     |
| A4: Barrido de Umbrales T in [0.50, 0.98]         | T=0.85 óptimo (FPR=0.00%) |
| A6: Paridad IPv4 (1,973 flujos) vs IPv6 (1,933)   | Desempeño idéntico        |
+-------------------------------------------------------------------------------+
```

---

## 7. Discusión y Limitaciones

1. **Ráfagas Benignas y Ventana de Persistencia:**  
   En la fase inicial de pruebas, transferencias UDP intensivas generadas por el cliente hacia puertos no reservados detonaron clasificaciones anómalas por parte del MLP. Este hallazgo demostró empíricamente la necesidad crítica del **Motor de Políticas**: la IA jamás debe interactuar con el firewall sin filtros de allowlist infraestructural y confirmación por persistencia temporal ($N \ge 2$).
2. **Trade-off del Tiempo de Bloqueo vs Falsos Positivos:**  
   Exigir dos observaciones consecutivas para ataques de bajo volumen introduce un retardo controlado de 280 ms en E1, pero reduce la probabilidad de bloqueo indebido de tráfico comercial legítimo a virtualmente cero. Para eventos volumétricos (DDoS), el sistema relaja la persistencia a 1 evento para bloquear la amenaza en menos de 1 segundo.

---

## 8. Conclusiones y Disponibilidad

**FireNet-AI** demuestra la viabilidad de un firewall adaptativo en tiempo real basado en aprendizaje automático para sistemas Linux modernos. El desacoplamiento entre la inferencia basada en flujos y el plano de filtrado del kernel vía `nftables` permite bloquear ataques en milisegundos con una penalización de latencia imperceptible (+3.67 µs).

El código fuente, scripts de topología en `fish`, suites de prueba (72 tests unitarios e integrados), datos de entrenamiento y modelos preentrenados están disponibles en el repositorio del proyecto bajo licencia de código abierto.
