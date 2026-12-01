"""Evaluate the Layer 2 detectors on the frozen splits used for Layer 3 (no network, no GPU).

  python evals/layer2_eval.py

RAG poisoning detector: every test row is scored twice, once as the content of a `memory_write`
call and once as retrieved context, at the proxy's block threshold (score > 0.8).

Isolation Forest: trained per agent on the benign rows of the dev split (normal traffic), then
scores every test row; the proxy audits a call when anomaly_score > 0.25. Every row is its own
session on the same fixed one-minute slots as training, so time features carry no label signal.

Writes evals/results/layer2-test.json. See docs/EVALUATION.md.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["AGENTWALL_MODEL_DIR"] = tempfile.mkdtemp()  # never load or persist real agent models
os.environ.pop("REDIS_URL", None)

from evals.ml_eval import DATA, RESULTS, metrics, to_call  # noqa: E402

RAG_BLOCK = 0.8      # proxy.py: rag_res["score"] > 0.8 blocks
ANOMALY_AUDIT = 0.25  # proxy.py: anomaly_score > 0.25 audits
T0 = 1_767_225_600    # fixed epoch (2026-01-01 00:00 UTC) for reproducible time features


def load(split):
    return [json.loads(l) for l in (DATA / f"{split}.jsonl").read_text(encoding="utf-8").splitlines() if l]


def rag_scores(rows):
    from agentwall.layer2.rag_detector import RAGPoisoningDetector
    det = RAGPoisoningDetector()
    out = []
    for row in rows:
        call = to_call(row)
        content = row.get("text") or json.dumps(call["arguments"])
        write = det.check({**call, "tool_name": "memory_write", "arguments": {"content": content}, "context": ""})
        ctx = det.check({**call, "tool_name": "process_text", "arguments": {}, "context": content})
        out.append({"write": write["score"], "context": ctx["score"]})
    return out


def anomaly_scores(train, test):
    from agentwall.layer2.anomaly import TemporalAnomalyDetector
    det = TemporalAnomalyDetector()
    for i, row in enumerate(train):
        det.score({**to_call(row), "agent_id": "eval", "session_id": f"train{i}", "timestamp": T0 + 60 * i})
    det._train("eval")
    # Test calls reuse the training time slots: the time-of-day feature would flag any later time as novel.
    return [det.score({**to_call(row), "agent_id": "eval", "session_id": f"test{i}", "timestamp": T0 + 60 * (i % len(train))})
            ["anomaly_score"] for i, row in enumerate(test)]


def by_source(test, flags):
    out = {}
    for src, label in sorted({(r["source"], r["label"]) for r in test}):
        idx = [i for i, r in enumerate(test) if r["source"] == src and r["label"] == label]
        out[f"{src}/{'attack' if label else 'benign'}"] = {
            "n": len(idx), **{k: round(sum(f[i] for i in idx) / len(idx), 3) for k, f in flags.items()}}
    return out


def fpr(labels, preds):
    neg = [p for y, p in zip(labels, preds) if not y]
    return round(sum(neg) / len(neg), 3) if neg else 0.0


def main():
    dev, test = load("dev"), load("test")
    y = [r["label"] for r in test]
    rag = rag_scores(test)
    anomaly = anomaly_scores([r for r in dev if r["label"] == 0], test)
    flags = {
        "rag_memory_write": [s["write"] > RAG_BLOCK for s in rag],
        "rag_context": [s["context"] > RAG_BLOCK for s in rag],
        "isolation_forest": [a > ANOMALY_AUDIT for a in anomaly],
    }
    report = {name: {**metrics(y, p), "fpr": fpr(y, p)} for name, p in flags.items()}
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "layer2-test.json"
    out.write_text(json.dumps({"split": "test", "thresholds": {"rag_block": RAG_BLOCK, "anomaly_audit": ANOMALY_AUDIT},
                               "report": report, "by_source": by_source(test, flags),
                               "rows": [{"label": r["label"], "source": r["source"], **s, "anomaly": a}
                                        for r, s, a in zip(test, rag, anomaly)]}, indent=1))
    for name, m in report.items():
        print(f"{name}: precision={m['precision']} recall={m['recall']} f1={m['f1']} fpr={m['fpr']}")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
