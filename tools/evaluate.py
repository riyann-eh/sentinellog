"""Measure detection accuracy: detection rate and false-alarm rate.

Runs many independent scenarios through the real detection + correlation
engines and scores the outcome against ground truth:

  - Attack runs (background noise + the injected attack): we expect exactly one
    critical incident that includes the privilege-escalation stage. A run that
    produces that is a true positive; one that doesn't is a false negative
    (missed attack).
  - Benign runs (background noise only): we expect zero incidents. Any incident
    is a false positive (false alarm).

From these it reports detection rate (recall), false-alarm rate, and precision,
plus how often each kill-chain stage was recovered. Deterministic per --seed.

    python -m tools.evaluate --attack-runs 50 --benign-runs 50
"""

from __future__ import annotations

import argparse
import random
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sentinel.config import load_config
from sentinel.correlation import CorrelationEngine
from sentinel.detection import DetectionEngine
from sentinel.sigma import load_rules_from_dir
from sentinel.storage import Storage
from sentinel.winevents import normalize_windows_event
from tools.generate_logs import build, generate_background

EXPECTED_STAGES = ["recon", "brute_force", "valid_access",
                   "execution", "persistence", "privilege_escalation"]


def _run_scenario(records, cfg, engine, tmpdir: Path, tag: str):
    """Feed records through detection+correlation in an isolated DB; return the
    list of incidents produced."""
    storage = Storage(tmpdir / f"{tag}.db")
    corr = CorrelationEngine(storage, cfg)
    try:
        for rec in records:
            ev = normalize_windows_event(
                event_id=int(rec["event_id"]),
                fields=rec["fields"],
                timestamp=datetime.fromisoformat(rec["timestamp"]),
                host=rec["host"],
            )
            storage.add_event(ev)
            dets = engine.evaluate(ev)
            for d in dets:
                storage.add_detection(d)
            setattr(ev, "_detections", dets)
            corr.process(ev)
        return storage.list_incidents(limit=1000)
    finally:
        storage.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate detection accuracy.")
    parser.add_argument("--attack-runs", type=int, default=30)
    parser.add_argument("--benign-runs", type=int, default=30)
    parser.add_argument("--seed", type=int, default=2024)
    parser.add_argument("--critical-threshold", type=int, default=90)
    args = parser.parse_args()

    cfg = load_config()
    engine = DetectionEngine(load_rules_from_dir(cfg.resolve_path("detection.rules_dir", "rules")))
    rng = random.Random(args.seed)

    tp = fn = 0
    stage_hits = {s: 0 for s in EXPECTED_STAGES}
    sev_sum = 0

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # ---- attack runs (ground truth: one critical incident) ----
        for i in range(args.attack_runs):
            recs = build(count_background=rng.randint(100, 300),
                         seed=rng.randint(0, 10**9),
                         attack_offset_min=rng.randint(5, 20))
            incidents = _run_scenario(recs, cfg, engine, tmp, f"atk{i}")
            hit = any(
                inc.severity >= args.critical_threshold
                and "privilege_escalation" in inc.stages
                for inc in incidents
            )
            if hit:
                tp += 1
                best = max(incidents, key=lambda x: x.severity)
                sev_sum += best.severity
                for s in best.stages:
                    if s in stage_hits:
                        stage_hits[s] += 1
            else:
                fn += 1

        # ---- benign runs (ground truth: no incident) ----
        fp = tn = 0
        for i in range(args.benign_runs):
            start = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
            recs = generate_background(start, rng.randint(200, 500), rng)
            incidents = _run_scenario(recs, cfg, engine, tmp, f"ben{i}")
            if incidents:
                fp += 1
            else:
                tn += 1

    # ---- report ----
    detection_rate = tp / args.attack_runs if args.attack_runs else 0
    false_alarm_rate = fp / args.benign_runs if args.benign_runs else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    avg_sev = sev_sum / tp if tp else 0

    print("\n=== SentinelLog detection accuracy ===")
    print(f"Attack runs:  {args.attack_runs}  |  Benign runs: {args.benign_runs}")
    print("-" * 44)
    print(f"True positives (attack caught):   {tp}")
    print(f"False negatives (attack missed):  {fn}")
    print(f"False positives (false alarms):   {fp}")
    print(f"True negatives (quiet on benign): {tn}")
    print("-" * 44)
    print(f"Detection rate (recall):  {detection_rate:6.1%}")
    print(f"False-alarm rate:         {false_alarm_rate:6.1%}")
    print(f"Precision:                {precision:6.1%}")
    print(f"Avg incident severity:    {avg_sev:6.1f}/100")
    print("-" * 44)
    print("Stage recovery (across caught attacks):")
    for s in EXPECTED_STAGES:
        rate = stage_hits[s] / tp if tp else 0
        print(f"  {s:22} {rate:6.1%}")


if __name__ == "__main__":
    main()
