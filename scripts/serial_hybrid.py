"""Run a single hybrid model with exactly one in-flight Anthropic request.
Model tiers must be invoked sequentially by the GitHub Actions workflow.
Keeps the same sample, prompts, JSON schema, scoring, and model settings as
parallel_rerun.py, while forcing worker_count=1.
"""
import argparse
import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from anthropic import AsyncAnthropic
import parallel_rerun as evaluation

evaluation.ROOT = Path("results/serial_hybrid_400")


async def run(tier):
    if not os.getenv("ANTHROPIC_API_KEY"):
        raise RuntimeError("Missing ANTHROPIC_API_KEY")
    cases, sources, findings, scan, baseline = evaluation.load()
    experiment = evaluation.Experiment("hybrid", tier, cases, sources, findings)
    limiter = evaluation.Throttle()
    limiter.allowed = 1
    client = AsyncAnthropic(timeout=120, max_retries=0)
    try:
        summary = await evaluation.run_experiment(
            experiment, client, limiter, cases, scan["scan_seconds"],
            worker_count=1
        )
    finally:
        await client.close()
    summary["execution"] = {
        "type": "serial-hybrid-tier-only",
        "actual_worker_count": 1,
        "maximum_in_flight_requests_from_this_job": 1,
        "other_hybrid_models_run_in_parallel": False,
        "rate_limit_events": summary["rate_limit_events"],
        "retries": summary["retries"],
        "semgrep_baseline": baseline,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    path = evaluation.ROOT / ("hybrid-" + tier) / "summary.json"
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("=== SERIAL HYBRID RESULT ===", flush=True)
    print(json.dumps(summary, indent=2), flush=True)
    if not summary["complete"]:
        raise RuntimeError(
            "Serial hybrid " + tier + " incomplete: " + str(summary["error"])
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", choices=sorted(evaluation.MODELS), required=True)
    args = parser.parse_args()
    asyncio.run(run(args.model))
