"""Phase 8 test: the accuracy harness catches attacks and stays quiet on benign."""

from __future__ import annotations

import random
from datetime import datetime, timezone
from pathlib import Path

from sentinel.config import load_config
from sentinel.detection import DetectionEngine
from sentinel.sigma import load_rules_from_dir
from tools.evaluate import _run_scenario
from tools.generate_logs import build, generate_background


def test_harness_catches_attack_and_ignores_benign(tmp_path):
    cfg = load_config()
    engine = DetectionEngine(load_rules_from_dir("rules"))

    # attack scenario -> one critical incident with privilege escalation
    recs = build(count_background=120, seed=42, attack_offset_min=8)
    incidents = _run_scenario(recs, cfg, engine, Path(tmp_path), "atk")
    assert any(i.severity >= 90 and "privilege_escalation" in i.stages for i in incidents)

    # benign scenario -> no incident
    rng = random.Random(1)
    benign = generate_background(datetime(2026, 1, 1, tzinfo=timezone.utc), 300, rng)
    incidents2 = _run_scenario(benign, cfg, engine, Path(tmp_path), "ben")
    assert incidents2 == []
