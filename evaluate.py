"""Évaluation automatique de la v1.1.

    python evaluate.py                 les 10 exemples de test
    python evaluate.py --robustesse    les cas de régression (erreurs connues de la v1)
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

from detector import analyze_text_and_url

ROOT = Path(__file__).parent
GUARDRAIL_LABELS = ("INVALIDE", "INCERTAIN")
REPEATS = 200  # répétitions par exemple, pour un temps de réponse stable


def median_latency(url: str, text: str) -> float:
    return statistics.median(analyze_text_and_url(url, text).latency_ms for _ in range(REPEATS))


def compute_metrics(rows: list[dict]) -> dict:
    """Mesures sur les vrais cas ; les cas de garde-fou sont comptés à part."""
    cases = [r for r in rows if r["expected"] not in GUARDRAIL_LABELS]
    guards = [r for r in rows if r["expected"] in GUARDRAIL_LABELS]
    phishing = [r for r in cases if r["expected"] == "PHISHING"]
    legit = [r for r in cases if r["expected"] == "LEGITIME"]
    alerts = [r for r in cases if r["predicted"] == "PHISHING"]
    true_alerts = [r for r in alerts if r["expected"] == "PHISHING"]
    return {
        "correct": sum(r["correct"] for r in rows),
        "total": len(rows),
        "phishing_detectes": f"{len(true_alerts)}/{len(phishing)}",
        "fausses_alertes": f"{len(alerts) - len(true_alerts)}/{len(legit)}",
        "phishing_juges_legitimes": sum(r["predicted"] == "LEGITIME" for r in phishing),
        "cas_juges_incertains": sum(r["predicted"] == "INCERTAIN" for r in cases),
        "precision": round(len(true_alerts) / len(alerts), 3) if alerts else None,
        "rappel": round(len(true_alerts) / len(phishing), 3) if phishing else None,
        "garde_fous_corrects": f"{sum(r['correct'] for r in guards)}/{len(guards)}",
    }


def run(samples: list[dict], use_url: bool = True, use_text: bool = True) -> list[dict]:
    rows = []
    for s in samples:
        url, text = s["url"] if use_url else "", s["text"] if use_text else ""
        res = analyze_text_and_url(url, text)
        rows.append(
            {
                "id": s["id"],
                "category": s["category"],
                "expected": s["label"],
                "predicted": res.verdict,
                "correct": res.verdict == s["label"],
                "notes": s["notes"],
                "output": res.to_dict(),
            }
        )
    return rows


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # accents dans la console Windows
    parser = argparse.ArgumentParser()
    parser.add_argument("--robustesse", action="store_true")
    name = "robustesse" if parser.parse_args().robustesse else "test_set_10"
    samples = json.loads((ROOT / "data" / f"{name}.json").read_text(encoding="utf-8"))

    rows = run(samples)
    for row, s in zip(rows, samples):
        row["output"]["latency_ms"] = round(median_latency(s["url"], s["text"]), 3)

    print(f"{'ID':<3} {'Attendu':<10} {'Prédit':<10} {'OK?':<4} {'Score':<5} {'Temps(ms)':<10} Catégorie")
    print("-" * 82)
    for r in rows:
        print(
            f"{r['id']:<3} {r['expected']:<10} {r['predicted']:<10} {'OUI' if r['correct'] else 'NON':<4} "
            f"{r['output']['score']:<5} {r['output']['latency_ms']:<10.3f} {r['category']}"
        )

    summary = {
        "version": "v1.1_texte_url",
        "jeu": name,
        "metrics": compute_metrics(rows),
        "latence_mediane_ms": round(statistics.median(r["output"]["latency_ms"] for r in rows), 3),
        "ablation": {
            "url_seule": compute_metrics(run(samples, use_text=False)),
            "texte_seul": compute_metrics(run(samples, use_url=False)),
        },
        "details": rows,
    }
    out = ROOT / "results" / f"v1_1_{name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print("-" * 82)
    for title, m in (("URL + texte", summary["metrics"]), *summary["ablation"].items()):
        print(
            f"{title:<12} {m['correct']}/{m['total']} corrects | phishing détectés {m['phishing_detectes']} | "
            f"fausses alertes {m['fausses_alertes']} | garde-fous {m['garde_fous_corrects']}"
        )
    print(f"Temps médian : {summary['latence_mediane_ms']:.3f} ms | Résultats : {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
