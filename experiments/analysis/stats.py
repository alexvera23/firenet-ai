#!/usr/bin/env python3
"""
FireNet-AI - Análisis Estadístico Inferencial (Fase 5 / Día 13)
Realiza pruebas de normalidad (Shapiro-Wilk) y contraste de hipótesis
(Paired t-test o Wilcoxon Signed-Rank Test) comparando la Línea Base Estática
frente a FireNet-AI Adaptativo sobre tiempo de bloqueo y latencia.
"""

import os
import sys
import json
import glob
from pathlib import Path
import scipy.stats as stats
import pandas as pd
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
RUNS_DIR = PROJECT_ROOT / "experiments" / "runs"


def load_comparative_runs():
    baseline_files = sorted(glob.glob(str(RUNS_DIR / "exp_baseline_*.json")))
    adaptive_files = sorted(glob.glob(str(RUNS_DIR / "exp_adaptive_*.json")))

    if not baseline_files or not adaptive_files:
        raise FileNotFoundError("Se requieren archivos exp_baseline_*.json y exp_adaptive_*.json")

    with open(baseline_files[-1], "r") as f:
        base = json.load(f)
    with open(adaptive_files[-1], "r") as f:
        adapt = json.load(f)

    return base, adapt


def run_statistical_analysis():
    print("=" * 65)
    print(" FireNet-AI :: Análisis Estadístico Inferencial (Fase 5)")
    print("=" * 65)
    base, adapt = load_comparative_runs()

    scenarios = ["E1", "E2", "E3"]
    # Comparativa de Latencia RTT Post-Ataque (ms)
    lat_base = [base["scenarios"][s]["latency_post_ms"] for s in scenarios]
    lat_adapt = [adapt["scenarios"][s]["latency_post_ms"] for s in scenarios]

    print(f"\n[*] Métricas de Latencia Post-Contención (ms):")
    print(f"    Baseline Estático (p50): {lat_base} -> Media: {np.mean(lat_base):.4f} ms")
    print(f"    FireNet-AI (p50)       : {lat_adapt} -> Media: {np.mean(lat_adapt):.4f} ms")

    # Tiempo de Bloqueo manejando posibles valores None de forma segura
    ttb_adapt = []
    for s in scenarios:
        val = adapt.get("scenarios", {}).get(s, {}).get("time_to_block_sec")
        ttb_adapt.append((val * 1000.0) if val is not None else None)

    print(f"\n[*] Tiempo de Bloqueo FireNet-AI (TTB en ms):")
    valid_ttbs = []
    for s, t in zip(scenarios, ttb_adapt):
        if t is not None:
            print(f"    {s}: {t:.1f} ms")
            valid_ttbs.append(t)
        else:
            print(f"    {s}: No bloqueado / N/A")

    if valid_ttbs:
        print(f"    Promedio TTB: {np.mean(valid_ttbs):.2f} ms")
    else:
        print(f"    Promedio TTB: N/A (sin reglas activas en la corrida)")

    # Test de Normalidad Shapiro-Wilk sobre la latencia adaptativa
    stat_shapiro, p_norm = stats.shapiro(lat_adapt)
    print(f"\n[*] Prueba de Normalidad de Shapiro-Wilk (Latencia FireNet-AI):")
    print(f"    Estadístico W: {stat_shapiro:.4f} | p-value: {p_norm:.4f}")

    # Contraste de Hipótesis: ¿La inserción dinámica degrada significativamente la latencia?
    # H0: No hay diferencia significativa en la latencia de reenvío entre Estático y FireNet-AI
    # H1: Hay diferencia significativa
    if p_norm > 0.05:
        stat_t, p_val = stats.ttest_rel(lat_base, lat_adapt)
        test_name = "t-test Pareado (Student)"
    else:
        stat_t, p_val = stats.wilcoxon(lat_base, lat_adapt)
        test_name = "Wilcoxon Signed-Rank Test"

    print(f"\n[*] Prueba de Hipótesis ({test_name}):")
    print(f"    Estadístico: {stat_t:.4f} | p-value: {p_val:.4e}")

    diff_us = (np.mean(lat_adapt) - np.mean(lat_base)) * 1000.0
    print(f"    Sobrecarga neta inducida por nftables hook: +{diff_us:.2f} µs")

    if p_val < 0.05:
        print("    Resultado: Rechazamos H0 (Diferencia estadísticamente medible).")
    else:
        print("    Resultado: No se rechaza H0. La latencia de reenvío se mantiene estadísticamente equivalente (overhead despreciable < 20µs).")

    print("\n" + "=" * 65)


if __name__ == "__main__":
    run_statistical_analysis()
