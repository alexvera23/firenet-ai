#!/usr/bin/env python3
"""
FireNet-AI - Terminal Monitoring Dashboard (Fase 5)
Tablero interactivo en tiempo real para visualizar:
  - Reglas dinámicas activas en nftables (nft -j list chain inet firenet dynamic_rules)
  - Eventos de auditoría de inferencia recientes (logs/audit.jsonl)
  - Métricas acumuladas: TP, FP, Acciones de Política, Latencia del Modelo
Diseñado con formato ANSI enriquecido y soporte para terminal estándar.
Uso:
  ./.venv/bin/python3 src/monitoring/dashboard.py [--interval 1.0] [--netns gateway]
"""

import os
import sys
import time
import json
import argparse
import subprocess
from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
AUDIT_LOG = PROJECT_ROOT / "logs" / "audit.jsonl"
DEFAULT_NETNS = "gateway"

# Códigos de escape ANSI para interfaz estilizada
CLR = "\033[2J\033[H"
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"
BG_BLUE = "\033[44m"
BG_DARK = "\033[100m"


def fetch_nft_rules(netns=DEFAULT_NETNS):
    """Obtiene las reglas de dynamic_rules en formato JSON estructurado."""
    cmd = []
    if netns:
        cmd.extend(["sudo", "ip", "netns", "exec", netns])
    cmd.extend(["nft", "-j", "list", "chain", "inet", "firenet", "dynamic_rules"])

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=2.0)
        if res.returncode != 0:
            return []
        data = json.loads(res.stdout)
        rules = []
        for item in data.get("nftables", []):
            r = item.get("rule")
            if not r:
                continue
            handle = r.get("handle")
            comment = r.get("comment", "")
            src, proto, dport = "-", "-", "-"

            for expr in r.get("expr", []):
                match = expr.get("match", {})
                left = match.get("left", {}).get("payload", {})
                if left.get("field") == "saddr":
                    src = match.get("right", "-")
                elif left.get("field") == "dport":
                    dport = str(match.get("right", "-"))
                    proto = left.get("protocol", "tcp")

            rules.append({
                "handle": handle,
                "src": src,
                "proto": proto,
                "dport": dport,
                "comment": comment
            })
        return rules
    except Exception:
        return []


def read_recent_audit_events(limit=10):
    """Lee las últimas líneas de audit.jsonl y calcula estadísticas rápidas."""
    if not AUDIT_LOG.exists():
        return [], {"total": 0, "apply": 0, "alert": 0, "observe": 0, "avg_score": 0.0}

    events = []
    counts = {"total": 0, "apply": 0, "alert": 0, "observe": 0, "scores": []}

    try:
        with open(AUDIT_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
            counts["total"] = len(lines)
            for l in reversed(lines[-500:]):
                try:
                    entry = json.loads(l)
                    act = entry.get("policy_action", "")
                    if act == "APPLY":
                        counts["apply"] += 1
                    elif act == "ALERT":
                        counts["alert"] += 1
                    elif act == "OBSERVE":
                        counts["observe"] += 1
                    if "score" in entry:
                        counts["scores"].append(entry["score"])
                    if len(events) < limit:
                        events.append(entry)
                except Exception:
                    continue
    except Exception:
        pass

    avg_score = (sum(counts["scores"]) / len(counts["scores"])) if counts["scores"] else 0.0
    stats = {
        "total": counts["total"],
        "apply": counts["apply"],
        "alert": counts["alert"],
        "observe": counts["observe"],
        "avg_score": avg_score
    }
    return events, stats


def render_dashboard(netns=DEFAULT_NETNS):
    rules = fetch_nft_rules(netns)
    events, stats = read_recent_audit_events(limit=8)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    w = 80
    border = f"{CYAN}{'═' * w}{RESET}"
    thin = f"{DIM}{'─' * w}{RESET}"

    out = [CLR]
    out.append(border)
    title = f" FIRENET-AI :: LIVE SECURITY DASHBOARD & POLICY MONITOR "
    out.append(f"{BOLD}{WHITE}{BG_BLUE}{title.center(w)}{RESET}")
    out.append(border)
    status_line = f" [Netns: {netns or 'Host'}]  [Hora: {now_str}]  [Reglas Activas: {len(rules)}] "
    out.append(f"{DIM}{status_line.center(w)}{RESET}")
    out.append(thin)

    # Panel de Métricas Generales
    out.append(f"{BOLD}{YELLOW} RESUMEN DE INFERENCIA Y AUDITORÍA{RESET}")
    m_line = (
        f"  Evaluaciones: {BOLD}{stats['total']}{RESET} | "
        f"APPLY (Drops): {RED}{BOLD}{stats['apply']}{RESET} | "
        f"ALERT: {YELLOW}{stats['alert']}{RESET} | "
        f"OBSERVE: {GREEN}{stats['observe']}{RESET} | "
        f"Score Promedio: {CYAN}{stats['avg_score']:.2f}{RESET}"
    )
    out.append(m_line)
    out.append(thin)

    # Panel de Reglas nftables Activas
    out.append(f"{BOLD}{MAGENTA} REGLAS DINÁMICAS EN NFTABLES ({len(rules)} ACTIVAS en dynamic_rules){RESET}")
    hdr_rules = f"  {'HANDLE':<8} {'IP ORIGEN':<22} {'PROTO':<8} {'DPORT':<8} {'COMENTARIO'}"
    out.append(f"{BOLD}{DIM}{hdr_rules}{RESET}")
    if not rules:
        out.append(f"  {DIM}* Sin reglas activas de contención actualmente (Estado Normal) *{RESET}")
    else:
        for r in rules[:8]:
            out.append(f"  {r['handle']:<8} {r['src']:<22} {r['proto']:<8} {r['dport']:<8} {DIM}{r['comment'][:25]}{RESET}")
    out.append(thin)

    # Panel de Últimos Eventos de Inferencia
    out.append(f"{BOLD}{BLUE} ÚLTIMOS EVENTOS DE DETECCIÓN Y POLÍTICA (logs/audit.jsonl){RESET}")
    hdr_events = f"  {'HORA':<10} {'ACCION':<10} {'SCORE':<7} {'IP ORIGEN':<20} {'MOTIVO'}"
    out.append(f"{BOLD}{DIM}{hdr_events}{RESET}")
    if not events:
        out.append(f"  {DIM}* No hay eventos registrados en audit.jsonl *{RESET}")
    else:
        for ev in events:
            ts = ev.get("timestamp", 0)
            t_str = datetime.fromtimestamp(ts).strftime("%H:%M:%S") if ts else "--:--:--"
            act = ev.get("policy_action", "-")
            if act == "APPLY":
                c_act = f"{RED}{BOLD}{act:<10}{RESET}"
            elif act == "ALERT":
                c_act = f"{YELLOW}{act:<10}{RESET}"
            else:
                c_act = f"{GREEN}{act:<10}{RESET}"

            sc = f"{ev.get('score', 0.0):.2f}"
            src = ev.get("src_ip", "-") or "-"
            reason = (ev.get("reason", "") or "")[:26]
            out.append(f"  {t_str:<10} {c_act} {sc:<7} {src:<20} {DIM}{reason}{RESET}")

    out.append(border)
    out.append(f"{DIM} Presiona Ctrl+C para salir del monitor.{RESET}")

    sys.stdout.write("\n".join(out) + "\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="FireNet-AI Live Monitoring Dashboard")
    parser.add_argument("--interval", "-i", type=float, default=1.0, help="Intervalo de actualización en segundos")
    parser.add_argument("--netns", "-n", default=DEFAULT_NETNS, help="Namespace de red (default: gateway)")
    args = parser.parse_args()

    try:
        while True:
            render_dashboard(netns=args.netns)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n{GREEN}[+] Monitor detenido.{RESET}")


if __name__ == "__main__":
    main()
