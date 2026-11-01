"""Detection processor: runs Sigma rules over each event.

Loads rules once at construction, then for every event records a Detection for
each rule that fires. Detections are persisted and also returned so a
correlation processor downstream can consume them within the same pipeline
pass (via event metadata).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .models import Detection, Event
from .sigma import SigmaRule, load_rules_from_dir
from .storage import Storage

if TYPE_CHECKING:
    from .config import Config


class DetectionEngine:
    """Rule container + matching, independent of the pipeline/storage."""

    def __init__(self, rules: list[SigmaRule]):
        self.rules = rules

    @classmethod
    def from_config(cls, cfg: "Config") -> "DetectionEngine":
        rules_dir = cfg.resolve_path("detection.rules_dir", "rules")
        disabled = set(cfg.get("detection.disabled_rules", []) or [])
        rules = load_rules_from_dir(rules_dir, disabled=disabled)
        enabled = [r for r in rules if r.enabled]
        print(f"detection: loaded {len(rules)} rules ({len(enabled)} enabled) from {rules_dir}")
        return cls(rules)

    def evaluate(self, event: Event) -> list[Detection]:
        detections: list[Detection] = []
        for rule in self.rules:
            try:
                if rule.matches(event):
                    detections.append(
                        Detection(
                            rule_id=rule.rule_id,
                            rule_title=rule.title,
                            severity=rule.severity,
                            event_id=event.event_id,
                            host=event.host,
                            timestamp=event.timestamp,
                            mitre=list(rule.mitre),
                            description=rule.description,
                        )
                    )
            except Exception as exc:  # a broken rule must not kill ingestion
                print(f"detection: rule {rule.rule_id} errored on event: {exc}")
        return detections


class DetectionProcessor:
    """Pipeline processor wrapping a DetectionEngine."""

    def __init__(self, cfg: "Config"):
        self.engine = DetectionEngine.from_config(cfg)

    def __call__(self, event: Event, storage: Storage) -> None:
        detections = self.engine.evaluate(event)
        for det in detections:
            storage.add_detection(det)
        # Stash on the event so a later processor (correlation) can reuse them
        # without re-querying storage.
        setattr(event, "_detections", detections)
