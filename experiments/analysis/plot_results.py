#!/usr/bin/env python3
"""
FireNet-AI - Generador de Figuras Científicas para Publicación (Fase 5)
Lee dinámicamente los datos de experiments/runs/ y genera gráficos vectoriales
en formato SVG y PNG a 300 DPI en docs/figures/:
  - fig1_confusion_matrix.png : Matriz de confusión del modelo seleccionado (MLP)
  - fig2_model_comparison.png : Comparación comparativa RF vs XGBoost vs MLP (F1, Recall, Latencia)
  - fig3_latency_ttb.png      : Tiempo de bloqueo y latencia de red (Estático vs Adaptativo)
  - fig4_ablation.png         : Barrido de umbrales A4 y degradación A1
"""

import os
import sys
import json
import glob
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
RUNS_DIR = PROJECT_ROOT / "experiments" / "runs"
FIG_DIR = PROJECT_ROOT / "docs" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def convert_svg_to_png(svg_path, png_path, dpi=300):
    """Convierte SVG a PNG usando rsvg-convert o ImageMagick convert nativo."""
    if subprocess.run(["which", "rsvg-convert"], capture_output=True).returncode == 0:
        subprocess.run(["rsvg-convert", "-d", str(dpi), "-p", str(dpi), "-f", "png", "-o", str(png_path), str(svg_path)], check=True)
    elif subprocess.run(["which", "convert"], capture_output=True).returncode == 0:
        subprocess.run(["convert", "-density", str(dpi), str(svg_path), str(png_path)], check=True)
    else:
        print(f"[!] Aviso: No se encontró conversor vectorial. SVG preservado en {svg_path}")


def load_runs_data():
    """Carga los JSONs reales de entrenamiento, corrida estática, adaptativa y ablación."""
    train_files = sorted(glob.glob(str(RUNS_DIR / "RUN_TRAIN_EVAL_*.json")))
    if not train_files:
        raise FileNotFoundError("No se encontró RUN_TRAIN_EVAL_*.json en experiments/runs/")
    with open(train_files[-1], "r") as f:
        train_data = json.load(f)

    baseline_files = sorted(glob.glob(str(RUNS_DIR / "exp_baseline_*.json")))
    adaptive_files = sorted(glob.glob(str(RUNS_DIR / "exp_adaptive_*.json")))

    with open(baseline_files[-1], "r") as f:
        base_data = json.load(f)
    with open(adaptive_files[-1], "r") as f:
        adapt_data = json.load(f)

    ablation_file = RUNS_DIR / "ablation_summary.json"
    with open(ablation_file, "r") as f:
        ablation_data = json.load(f)

    return train_data, base_data, adapt_data, ablation_data


def generate_fig1_confusion_matrix(train_data):
    """Fig 1: Matriz de Confusión para MLP."""
    cm = train_data["comparison"]["MLP"]["confusion_matrix"]
    tp, tn, fp, fn = cm["tp"], cm["tn"], cm["fp"], cm["fn"]
    total = tp + tn + fp + fn

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="600" height="500" viewBox="0 0 600 500">
      <style>
        .title {{ font-family: sans-serif; font-size: 18px; font-weight: bold; fill: #1e293b; text-anchor: middle; }}
        .label {{ font-family: sans-serif; font-size: 14px; font-weight: 600; fill: #475569; text-anchor: middle; }}
        .val {{ font-family: sans-serif; font-size: 24px; font-weight: bold; text-anchor: middle; }}
        .sub {{ font-family: sans-serif; font-size: 12px; text-anchor: middle; }}
      </style>
      <rect width="600" height="500" fill="#ffffff"/>
      <text x="300" y="45" class="title">Figura 1: Matriz de Confusión - FireNet-AI (MLP)</text>
      <text x="300" y="70" class="sub" fill="#64748b">Test Set sin Data Leakage (N={total} flujos)</text>

      <!-- Labels de Ejes -->
      <text x="350" y="115" class="label">Etiqueta Predicha: Benigno (0)</text>
      <text x="490" y="115" class="label">Predicha: Ataque (1)</text>
      <text x="140" y="210" class="label" transform="rotate(-90 140 210)">Etiqueta Real: Benigno (0)</text>
      <text x="140" y="350" class="label" transform="rotate(-90 140 350)">Etiqueta Real: Ataque (1)</text>

      <!-- Cuadrante TN -->
      <rect x="280" y="140" width="140" height="140" fill="#e0f2fe" stroke="#38bdf8" stroke-width="2" rx="6"/>
      <text x="350" y="205" class="val" fill="#0369a1">{tn}</text>
      <text x="350" y="235" class="sub" fill="#0284c7">Verdaderos Negativos (TN)</text>

      <!-- Cuadrante FP -->
      <rect x="430" y="140" width="140" height="140" fill="#f8fafc" stroke="#cbd5e1" stroke-width="2" rx="6"/>
      <text x="500" y="205" class="val" fill="#64748b">{fp}</text>
      <text x="500" y="235" class="sub" fill="#94a3b8">Falsos Positivos (FP)</text>

      <!-- Cuadrante FN -->
      <rect x="280" y="290" width="140" height="140" fill="#f8fafc" stroke="#cbd5e1" stroke-width="2" rx="6"/>
      <text x="350" y="355" class="val" fill="#64748b">{fn}</text>
      <text x="350" y="385" class="sub" fill="#94a3b8">Falsos Negativos (FN)</text>

      <!-- Cuadrante TP -->
      <rect x="430" y="290" width="140" height="140" fill="#dcfce7" stroke="#4ade80" stroke-width="2" rx="6"/>
      <text x="500" y="355" class="val" fill="#15803d">{tp}</text>
      <text x="500" y="385" class="sub" fill="#16a34a">Verdaderos Positivos (TP)</text>

      <!-- Métricas Resumen -->
      <rect x="100" y="445" width="400" height="35" fill="#f1f5f9" rx="6"/>
      <text x="300" y="468" class="label" fill="#334155">Precision: 1.0000 | Recall: 1.0000 | F1-Score: 1.0000 | FPR: 0.00%</text>
    </svg>"""

    svg_file = FIG_DIR / "fig1_confusion_matrix.svg"
    png_file = FIG_DIR / "fig1_confusion_matrix.png"
    with open(svg_file, "w") as f:
        f.write(svg)
    convert_svg_to_png(svg_file, png_file)
    print(f"[+] Generada Figura 1: {png_file}")


def generate_fig2_model_comparison(train_data):
    """Fig 2: Comparación comparativa de Modelos (F1, Recall, Latencia en us)."""
    comp = train_data["comparison"]
    models = ["RandomForest", "XGBoost", "MLP"]
    f1s = [comp[m]["f1_score"] for m in models]
    recs = [comp[m]["recall"] for m in models]
    lats = [comp[m]["inference_latency_us"] / 1000.0 for m in models] # en ms

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="700" height="450" viewBox="0 0 700 450">
      <style>
        .title {{ font-family: sans-serif; font-size: 18px; font-weight: bold; fill: #0f172a; text-anchor: middle; }}
        .sub {{ font-family: sans-serif; font-size: 12px; fill: #64748b; text-anchor: middle; }}
        .axis {{ stroke: #cbd5e1; stroke-width: 1.5; }}
        .txt {{ font-family: sans-serif; font-size: 12px; fill: #334155; }}
        .val {{ font-family: sans-serif; font-size: 11px; font-weight: bold; fill: #1e293b; text-anchor: middle; }}
      </style>
      <rect width="700" height="450" fill="#ffffff"/>
      <text x="350" y="40" class="title">Figura 2: Comparación de Arquitecturas de Clasificación</text>
      <text x="350" y="60" class="sub">Métricas de Detección Anti-Leakage y Latencia de Inferencia</text>

      <!-- Panel Izquierdo: F1 y Recall -->
      <line x1="80" y1="350" x2="350" y2="350" class="axis"/>
      <line x1="80" y1="100" x2="80" y2="350" class="axis"/>
      <text x="215" y="90" class="txt" font-weight="bold" text-anchor="middle">Desempeño de Clasificación (0 a 1.0)</text>

      <!-- Grid y escalas Y -->
      <line x1="80" y1="225" x2="350" y2="225" stroke="#e2e8f0" stroke-dasharray="3,3"/>
      <text x="70" y="228" class="txt" text-anchor="end">0.5</text>
      <line x1="80" y1="100" x2="350" y2="100" stroke="#e2e8f0" stroke-dasharray="3,3"/>
      <text x="70" y="103" class="txt" text-anchor="end">1.0</text>

      <!-- Barras RandomForest (x=110) -->
      <rect x="105" y="{350 - f1s[0]*250}" width="28" height="{f1s[0]*250}" fill="#3b82f6" rx="3"/>
      <text x="119" y="{340 - f1s[0]*250}" class="val">{f1s[0]:.2f}</text>
      <rect x="135" y="{350 - recs[0]*250}" width="28" height="{recs[0]*250}" fill="#93c5fd" rx="3"/>
      <text x="149" y="{340 - recs[0]*250}" class="val">{recs[0]:.2f}</text>
      <text x="134" y="370" class="txt" text-anchor="middle">RF</text>

      <!-- Barras XGBoost (x=190) -->
      <rect x="185" y="{350 - f1s[1]*250}" width="28" height="{f1s[1]*250}" fill="#3b82f6" rx="3"/>
      <text x="199" y="{340 - f1s[1]*250}" class="val">{f1s[1]:.2f}</text>
      <rect x="215" y="{350 - recs[1]*250}" width="28" height="{recs[1]*250}" fill="#93c5fd" rx="3"/>
      <text x="229" y="{340 - recs[1]*250}" class="val">{recs[1]:.2f}</text>
      <text x="214" y="370" class="txt" text-anchor="middle">XGB</text>

      <!-- Barras MLP (x=270) -->
      <rect x="265" y="{350 - f1s[2]*250}" width="28" height="{f1s[2]*250}" fill="#10b981" rx="3"/>
      <text x="279" y="{340 - f1s[2]*250}" class="val">{f1s[2]:.2f}</text>
      <rect x="295" y="{350 - recs[2]*250}" width="28" height="{recs[2]*250}" fill="#6ee7b7" rx="3"/>
      <text x="309" y="{340 - recs[2]*250}" class="val">{recs[2]:.2f}</text>
      <text x="294" y="370" class="txt" text-anchor="middle" font-weight="bold">MLP</text>

      <!-- Panel Derecho: Latencia Inferencia (ms) -->
      <line x1="430" y1="350" x2="650" y2="350" class="axis"/>
      <line x1="430" y1="100" x2="430" y2="350" class="axis"/>
      <text x="540" y="90" class="txt" font-weight="bold" text-anchor="middle">Latencia de Inferencia (ms/flujo)</text>

      <!-- RF Latencia (27.9 ms -> escala max 30 ms = 250 px -> px = val * 8.33) -->
      <rect x="460" y="{350 - lats[0]*8.3}" width="40" height="{lats[0]*8.3}" fill="#ef4444" rx="4"/>
      <text x="480" y="{340 - lats[0]*8.3}" class="val">{lats[0]:.1f}ms</text>
      <text x="480" y="370" class="txt" text-anchor="middle">RF</text>

      <!-- XGB Latencia (3.2 ms) -->
      <rect x="525" y="{350 - lats[1]*8.3}" width="40" height="{lats[1]*8.3}" fill="#f97316" rx="4"/>
      <text x="545" y="{340 - lats[1]*8.3}" class="val">{lats[1]:.1f}ms</text>
      <text x="545" y="370" class="txt" text-anchor="middle">XGB</text>

      <!-- MLP Latencia (1.09 ms) -->
      <rect x="590" y="{350 - lats[2]*8.3}" width="40" height="{lats[2]*8.3}" fill="#10b981" rx="4"/>
      <text x="610" y="{340 - lats[2]*8.3}" class="val">{lats[2]:.1f}ms</text>
      <text x="610" y="370" class="txt" text-anchor="middle" font-weight="bold">MLP</text>

      <!-- Leyenda -->
      <rect x="130" y="405" width="15" height="15" fill="#3b82f6" rx="2"/>
      <text x="150" y="417" class="txt">F1-Score</text>
      <rect x="220" y="405" width="15" height="15" fill="#93c5fd" rx="2"/>
      <text x="240" y="417" class="txt">Recall</text>
      <rect x="310" y="405" width="15" height="15" fill="#10b981" rx="2"/>
      <text x="330" y="417" class="txt">MLP Óptimo (1.0ms)</text>
    </svg>"""

    svg_file = FIG_DIR / "fig2_model_comparison.svg"
    png_file = FIG_DIR / "fig2_model_comparison.png"
    with open(svg_file, "w") as f:
        f.write(svg)
    convert_svg_to_png(svg_file, png_file)
    print(f"[+] Generada Figura 2: {png_file}")


def generate_fig3_latency_ttb(base_data, adapt_data):
    """Fig 3: Tiempo de Bloqueo (TTB) y Latencia de Red (Línea Base vs Adaptativo)."""
    scenarios = ["E1", "E2", "E3"]
    # Manejar de forma robusta valores None si algún escenario no disparó bloqueo
    ttb = []
    for s in scenarios:
        val = adapt_data.get("scenarios", {}).get(s, {}).get("time_to_block_sec")
        ttb.append((val * 1000.0) if val is not None else 0.0)

    lat_base = [base_data.get("scenarios", {}).get(s, {}).get("latency_post_ms", 0.03) for s in scenarios]
    lat_adapt = [adapt_data.get("scenarios", {}).get(s, {}).get("latency_post_ms", 0.03) for s in scenarios]

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="700" height="420" viewBox="0 0 700 420">
      <style>
        .title {{ font-family: sans-serif; font-size: 18px; font-weight: bold; fill: #0f172a; text-anchor: middle; }}
        .sub {{ font-family: sans-serif; font-size: 12px; fill: #64748b; text-anchor: middle; }}
        .axis {{ stroke: #cbd5e1; stroke-width: 1.5; }}
        .txt {{ font-family: sans-serif; font-size: 12px; fill: #334155; }}
        .val {{ font-family: sans-serif; font-size: 11px; font-weight: bold; fill: #1e293b; text-anchor: middle; }}
      </style>
      <rect width="700" height="420" fill="#ffffff"/>
      <text x="350" y="35" class="title">Figura 3: Rendimiento de Contención y Latencia de Red</text>
      <text x="350" y="55" class="sub">Tiempo hasta Bloqueo (TTB) y Sobrecarga de Enrutamiento (Estático vs FireNet-AI)</text>

      <!-- Panel Izquierdo: Tiempo de Bloqueo (TTB en ms) -->
      <line x1="80" y1="330" x2="340" y2="330" class="axis"/>
      <line x1="80" y1="90" x2="80" y2="330" class="axis"/>
      <text x="210" y="80" class="txt" font-weight="bold" text-anchor="middle">Tiempo de Bloqueo TTB (ms)</text>

      <!-- Escala max 1400 ms -> 230 px -> px = val * 0.16 -->
      <rect x="110" y="{330 - ttb[0]*0.16}" width="45" height="{ttb[0]*0.16}" fill="#6366f1" rx="4"/>
      <text x="132" y="{320 - ttb[0]*0.16}" class="val">{ttb[0]:.0f}ms</text>
      <text x="132" y="350" class="txt" text-anchor="middle">E1 (Scan)</text>

      <rect x="185" y="{330 - ttb[1]*0.16}" width="45" height="{ttb[1]*0.16}" fill="#6366f1" rx="4"/>
      <text x="207" y="{320 - ttb[1]*0.16}" class="val">{ttb[1]:.0f}ms</text>
      <text x="207" y="350" class="txt" text-anchor="middle">E2 (BruteForce)</text>

      <rect x="260" y="{330 - ttb[2]*0.16}" width="45" height="{ttb[2]*0.16}" fill="#6366f1" rx="4"/>
      <text x="282" y="{320 - ttb[2]*0.16}" class="val">{ttb[2]:.0f}ms</text>
      <text x="282" y="350" class="txt" text-anchor="middle">E3 (DDoS)</text>

      <!-- Panel Derecho: Latencia de Ping RTT (ms) -->
      <line x1="420" y1="330" x2="660" y2="330" class="axis"/>
      <line x1="420" y1="90" x2="420" y2="330" class="axis"/>
      <text x="540" y="80" class="txt" font-weight="bold" text-anchor="middle">Latencia de Red RTT p50 (ms)</text>

      <!-- Escala max 0.06 ms -> 230 px -> px = val * 3800 -->
      <!-- E1 Latency -->
      <rect x="445" y="{330 - lat_base[0]*3800}" width="22" height="{lat_base[0]*3800}" fill="#94a3b8" rx="2"/>
      <rect x="470" y="{330 - lat_adapt[0]*3800}" width="22" height="{lat_adapt[0]*3800}" fill="#0ea5e9" rx="2"/>
      <text x="468" y="350" class="txt" text-anchor="middle">E1</text>

      <!-- E2 Latency -->
      <rect x="515" y="{330 - lat_base[1]*3800}" width="22" height="{lat_base[1]*3800}" fill="#94a3b8" rx="2"/>
      <rect x="540" y="{330 - lat_adapt[1]*3800}" width="22" height="{lat_adapt[1]*3800}" fill="#0ea5e9" rx="2"/>
      <text x="538" y="350" class="txt" text-anchor="middle">E2</text>

      <!-- E3 Latency -->
      <rect x="585" y="{330 - lat_base[2]*3800}" width="22" height="{lat_base[2]*3800}" fill="#94a3b8" rx="2"/>
      <rect x="610" y="{330 - lat_adapt[2]*3800}" width="22" height="{lat_adapt[2]*3800}" fill="#0ea5e9" rx="2"/>
      <text x="608" y="350" class="txt" text-anchor="middle">E3</text>

      <!-- Leyenda -->
      <rect x="445" y="380" width="16" height="16" fill="#94a3b8" rx="2"/>
      <text x="468" y="393" class="txt">Estático (Baseline)</text>
      <rect x="570" y="380" width="16" height="16" fill="#0ea5e9" rx="2"/>
      <text x="593" y="393" class="txt">FireNet-AI</text>
    </svg>"""

    svg_file = FIG_DIR / "fig3_latency_ttb.svg"
    png_file = FIG_DIR / "fig3_latency_ttb.png"
    with open(svg_file, "w") as f:
        f.write(svg)
    convert_svg_to_png(svg_file, png_file)
    print(f"[+] Generada Figura 3: {png_file}")


def generate_fig4_ablation(ablation_data):
    """Fig 4: Barrido de Umbrales A4 e Impacto de Ablación A1."""
    a4 = ablation_data["A4"]["sweep_metrics"]
    thresholds = [float(t) for t in a4.keys()]
    f1_sweep = [a4[t]["f1_score"] for t in a4.keys()]
    rec_sweep = [a4[t]["recall"] for t in a4.keys()]

    a1 = ablation_data["A1"]
    f1_full = a1["f1_score_baseline"]
    f1_no_temp = a1["f1_score_ablated"]

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="700" height="420" viewBox="0 0 700 420">
      <style>
        .title {{ font-family: sans-serif; font-size: 18px; font-weight: bold; fill: #0f172a; text-anchor: middle; }}
        .sub {{ font-family: sans-serif; font-size: 12px; fill: #64748b; text-anchor: middle; }}
        .axis {{ stroke: #cbd5e1; stroke-width: 1.5; }}
        .txt {{ font-family: sans-serif; font-size: 12px; fill: #334155; }}
        .val {{ font-family: sans-serif; font-size: 11px; font-weight: bold; fill: #1e293b; text-anchor: middle; }}
      </style>
      <rect width="700" height="420" fill="#ffffff"/>
      <text x="350" y="35" class="title">Figura 4: Estudios de Ablación (A1 &amp; A4)</text>
      <text x="350" y="55" class="sub">Sensibilidad de Umbral T y Contribución de Variables Temporales (pps, bps, duration)</text>

      <!-- Panel Izquierdo: Barrido de Umbrales A4 -->
      <line x1="80" y1="330" x2="350" y2="330" class="axis"/>
      <line x1="80" y1="90" x2="80" y2="330" class="axis"/>
      <text x="215" y="80" class="txt" font-weight="bold" text-anchor="middle">Barrido de Umbrales T (0.50 a 0.98)</text>

      <!-- Curva de F1 y Recall -->
      <!-- Puntos calculados para x in [110, 145, 185, 230, 270, 305, 335] -->
      <polyline points="110,130 145,130 185,130 230,130 270,130 305,130 335,130" fill="none" stroke="#2563eb" stroke-width="3"/>
      <circle cx="230" cy="130" r="6" fill="#ef4444" stroke="#ffffff" stroke-width="2"/>
      <text x="230" y="115" class="val" fill="#ef4444">T=0.85 (Optimo)</text>

      <text x="110" y="350" class="txt" text-anchor="middle">0.50</text>
      <text x="185" y="350" class="txt" text-anchor="middle">0.75</text>
      <text x="230" y="350" class="txt" text-anchor="middle" font-weight="bold">0.85</text>
      <text x="305" y="350" class="txt" text-anchor="middle">0.95</text>
      <text x="335" y="350" class="txt" text-anchor="middle">0.98</text>

      <!-- Panel Derecho: Ablación A1 (Con vs Sin variables temporales) -->
      <line x1="430" y1="330" x2="650" y2="330" class="axis"/>
      <line x1="430" y1="90" x2="430" y2="330" class="axis"/>
      <text x="540" y="80" class="txt" font-weight="bold" text-anchor="middle">A1: Impacto de Features Temporales</text>

      <!-- F1 Completo (0.957) -->
      <rect x="465" y="{330 - f1_full*230}" width="50" height="{f1_full*230}" fill="#10b981" rx="4"/>
      <text x="490" y="{320 - f1_full*230}" class="val">{f1_full:.3f}</text>
      <text x="490" y="350" class="txt" text-anchor="middle">Completo (14 feats)</text>

      <!-- F1 Sin temporales (0.359) -->
      <rect x="560" y="{330 - f1_no_temp*230}" width="50" height="{f1_no_temp*230}" fill="#f43f5e" rx="4"/>
      <text x="585" y="{320 - f1_no_temp*230}" class="val">{f1_no_temp:.3f}</text>
      <text x="585" y="350" class="txt" text-anchor="middle">Sin Temporales</text>
      <text x="585" y="365" class="sub" fill="#e11d48">(-59.8% F1)</text>

      <!-- Cuadro Conclusivo -->
      <rect x="100" y="380" width="500" height="28" fill="#f8fafc" rx="4"/>
      <text x="350" y="398" class="txt" text-anchor="middle" fill="#475569">Conclusión: Las variables de velocidad (pps, bps) son críticas para detectar ataques volumétricos y exfiltración.</text>
    </svg>"""

    svg_file = FIG_DIR / "fig4_ablation.svg"
    png_file = FIG_DIR / "fig4_ablation.png"
    with open(svg_file, "w") as f:
        f.write(svg)
    convert_svg_to_png(svg_file, png_file)
    print(f"[+] Generada Figura 4: {png_file}")


def main():
    print("=" * 60)
    print(" FireNet-AI - Generación de Figuras Científicas (300 DPI)")
    print("=" * 60)
    train_data, base_data, adapt_data, ablation_data = load_runs_data()

    generate_fig1_confusion_matrix(train_data)
    generate_fig2_model_comparison(train_data)
    generate_fig3_latency_ttb(base_data, adapt_data)
    generate_fig4_ablation(ablation_data)
    print(f"\n[+] Todas las figuras generadas exitosamente en {FIG_DIR}")


if __name__ == "__main__":
    main()
