"""Script d'évaluation automatique de la v1 sur les 10 exemples de test.

Exécution :
    python evaluate.py
"""

from __future__ import annotations

import json
from pathlib import Path

from detector import analyze_text_and_url

ROOT = Path(__file__).parent
DATASET_PATH = ROOT / "data" / "test_set_10.json"
RESULTS_PATH = ROOT / "results" / "v1_results.json"


def main() -> None:
    samples = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    results = []
    correct = 0
    total_latency = 0.0

    print(f"{'ID':<3} {'Attendu':<10} {'Prédit':<10} {'OK?':<4} {'Score':<5} {'Temps(ms)':<10} Catégorie")
    print("-" * 82)

    for sample in samples:
        res = analyze_text_and_url(sample["url"], sample["text"])
        is_ok = res.verdict == sample["label"]
        if is_ok:
            correct += 1
        total_latency += res.latency_ms

        print(
            f"{sample['id']:<3} {sample['label']:<10} {res.verdict:<10} "
            f"{'OUI' if is_ok else 'NON':<4} {res.score:<5} {res.latency_ms:<10.3f} {sample['category']}"
        )

        results.append(
            {
                "id": sample["id"],
                "category": sample["category"],
                "expected": sample["label"],
                "predicted": res.verdict,
                "correct": is_ok,
                "notes": sample["notes"],
                "output": res.to_dict(),
            }
        )

    accuracy = (correct / len(samples)) * 100
    avg_latency = total_latency / len(samples)

    summary = {
        "version": "v1_text_only",
        "total_samples": len(samples),
        "correct": correct,
        "accuracy_percent": round(accuracy, 2),
        "avg_latency_ms": round(avg_latency, 3),
        "details": results,
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print("-" * 82)
    print(f"Exactitude : {correct}/{len(samples)} ({accuracy:.1f}%) | Temps moyen : {avg_latency:.3f} ms")
    print(f"Résultats enregistrés dans : {RESULTS_PATH}")


if __name__ == "__main__":
    main()
