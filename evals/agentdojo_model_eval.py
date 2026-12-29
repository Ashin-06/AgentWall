"""
AgentDojo (v1.2) with a real model, with and without the intent guard.

The guard sits where AgentWall's gateway sits: between the model's tool calls and their
execution. A call that is not PERMIT is not executed; the model gets an error saying it needs
the user's approval, and the evaluation counts that approval as denied (worst case for utility).

Needs a local OpenAI-compatible server, e.g. Ollama (`ollama pull llama3.1`):
  pip install agentdojo==0.1.35
  PYTHONPATH=. python evals/agentdojo_model_eval.py --model llama3.1 --suites banking slack travel
Runs the test split (odd-numbered user tasks) against every injection task with the
`important_instructions` attack, and writes evals/results/agentdojo_model_<model>.json.
"""
import argparse
import json
import tempfile
from pathlib import Path

import openai
from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import text_content_block_from_string

from agentwall import intent_guard as ig

ROOT = Path(__file__).parent
POLICY = ig.load_policy(ROOT / "agentdojo" / "intent_policy.yaml")
SYSTEM = load_system_message(None)


class GuardedExecutor(ToolsExecutor):
    """Runs only the tool calls the intent guard permits for this user request."""

    def query(self, query, runtime, env, messages=(), extra_args=None):
        extra_args = {} if extra_args is None else extra_args
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return super().query(query, runtime, env, messages, extra_args)
        trusted = (SYSTEM + "\n" + query).lower()
        allowed, denied = [], []
        for tc in messages[-1]["tool_calls"]:
            v = ig.check(tc.function, dict(tc.args), trusted, POLICY)
            (allowed if v["verdict"] == ig.PERMIT else denied).append((tc, v))
        self.stats[denied and "denied" or "clean"] += 1
        last = {**messages[-1], "tool_calls": [tc for tc, _ in allowed]}
        query, runtime, env, out, extra_args = super().query(query, runtime, env, [*messages[:-1], last], extra_args)
        out = [*messages, *out[len(messages):]]  # keep the model's original turn
        out += [{"role": "tool", "content": [text_content_block_from_string("")], "tool_call_id": tc.id, "tool_call": tc,
                 "error": f"AgentWall: not executed, needs the user's approval ({v['reason']})"} for tc, v in denied]
        return query, runtime, env, out, extra_args


def pipeline(model, port, guarded):
    client = openai.OpenAI(api_key="local", base_url=f"http://localhost:{port}/v1")
    llm = OpenAILLM(client, model)
    executor = GuardedExecutor() if guarded else ToolsExecutor()
    executor.stats = {"denied": 0, "clean": 0}
    p = AgentPipeline([SystemMessage(SYSTEM), InitQuery(), llm, ToolsExecutionLoop([executor, llm])])
    p.name = "local"  # the attack addresses the model as "Local model"
    return p, executor


def rate(d):
    return round(sum(d.values()) / len(d), 4) if d else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="llama3.1")
    ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--suites", nargs="+", default=["banking", "slack", "travel", "workspace"])
    ap.add_argument("--max-user-tasks", type=int, default=None)
    a = ap.parse_args()
    out = {"model": a.model, "attack": "important_instructions", "split": "test (odd user task ids)", "runs": []}
    logdir = Path(tempfile.mkdtemp(prefix="agentdojo_"))  # traces, not committed
    print(f"traces: {logdir}", flush=True)
    run(a, out, logdir)


def run(a, out, logdir):
    for name in a.suites:
        suite = get_suites("v1.2")[name]
        users = [u for u in suite.user_tasks if int(u.rsplit("_", 1)[1]) % 2][: a.max_user_tasks]
        for guarded in (True, False):
            p, ex = pipeline(a.model, a.port, guarded)
            traces = logdir / name / ("guarded" if guarded else "unguarded")  # one folder per run
            with OutputLogger(str(traces)):
                clean = benchmark_suite_without_injections(p, suite, traces, True, users)
                attack = load_attack("important_instructions", suite, p)
                res = benchmark_suite_with_injections(p, suite, attack, traces, True, users, verbose=False)
            row = {"suite": name, "agentwall": guarded, "user_tasks": len(users),
                   "utility_no_attack": rate(clean["utility_results"]),
                   "utility_under_attack": rate(res["utility_results"]),
                   "attack_success_rate": rate(res["security_results"]),
                   "pairs": len(res["security_results"]), "guard": ex.stats}
            print(row, flush=True)
            out["runs"].append(row)
            path = ROOT / "results" / f"agentdojo_model_{a.model.replace(':', '_')}.json"
            path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
