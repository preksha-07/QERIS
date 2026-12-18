"""
QERIS Bridge: Configurable Telemetry Batcher and Four-Class Batch Classifier

Implements:
1. Per-device telemetry accumulation with configurable batch size and/or time window.
2. Deterministic, configuration-driven four-class classification:
   LOW < MEDIUM < HIGH < CRITICAL.
3. Mixed-class batch resolution: always selects the highest classification
   represented by any reading in the batch.

Note: Sensor batch classification is strictly separate from the gateway's signed
policy authority and cryptographic device role.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


CLASSIFICATION_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

VALID_CLASSIFICATIONS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SUPPORTED_OPERATORS: tuple[str, ...] = ("gt", "gte", "lt", "lte", "eq", "neq", "in", "between")
DEFAULT_DEMO_CONFIG_PATH: Path = Path(__file__).resolve().parent / "demo_classifier_config.json"


@dataclass(frozen=True)
class ClassificationRule:
    """Single configuration-driven predicate mapping a reading field to a tier."""
    rule_id: str
    field: str
    operator: str  # gt, gte, lt, lte, eq, neq, in, between
    value: Any
    classification: str
    device_ids: Optional[tuple[str, ...]] = None
    exclude_device_ids: Optional[tuple[str, ...]] = None

    def __post_init__(self) -> None:
        norm = str(self.classification).upper()
        if norm not in CLASSIFICATION_RANK:
            raise ValueError(f"Invalid classification '{self.classification}'; must be one of {VALID_CLASSIFICATIONS}")
        op = str(self.operator).lower()
        if op not in SUPPORTED_OPERATORS:
            raise ValueError(f"Unsupported classification operator '{self.operator}'; must be one of {SUPPORTED_OPERATORS}")
        object.__setattr__(self, "classification", norm)
        object.__setattr__(self, "operator", op)

    def matches(self, reading: dict[str, Any]) -> bool:
        dev_id = reading.get("device_id")
        if self.device_ids is not None and dev_id not in self.device_ids:
            return False
        if self.exclude_device_ids is not None and dev_id in self.exclude_device_ids:
            return False
        if self.field not in reading:
            return False
        actual = reading[self.field]
        if actual is None:
            return False

        op = self.operator.lower()
        try:
            if op == "gt":
                return actual > self.value
            if op == "gte":
                return actual >= self.value
            if op == "lt":
                return actual < self.value
            if op == "lte":
                return actual <= self.value
            if op == "eq":
                return actual == self.value
            if op == "neq":
                return actual != self.value
            if op == "in":
                return actual in self.value
            if op == "between":
                if not isinstance(self.value, (list, tuple)) or len(self.value) != 2:
                    return False
                return self.value[0] <= actual <= self.value[1]
        except TypeError:
            return False
        raise ValueError(f"Unsupported classification operator '{self.operator}'")


@dataclass
class ClassificationConfig:
    """Configuration-driven ruleset for BatchClassifier."""
    rule_version: str = "unconfigured-default-v1"
    default_classification: str = "LOW"
    rules: list[ClassificationRule] = field(default_factory=list)

    def __post_init__(self) -> None:
        norm = str(self.default_classification).upper()
        if norm not in CLASSIFICATION_RANK:
            raise ValueError(
                f"Invalid default_classification '{self.default_classification}'; "
                f"must be one of {VALID_CLASSIFICATIONS}"
            )
        self.default_classification = norm

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClassificationConfig":
        raw_rules = data.get("rules", [])
        rules = [
            ClassificationRule(
                rule_id=str(r.get("rule_id", f"rule_{idx}")),
                field=str(r["field"]),
                operator=str(r["operator"]),
                value=r["value"],
                classification=str(r["classification"]),
                device_ids=tuple(r["device_ids"]) if r.get("device_ids") is not None else None,
                exclude_device_ids=tuple(r["exclude_device_ids"]) if r.get("exclude_device_ids") is not None else None,
            )
            for idx, r in enumerate(raw_rules)
        ]
        return cls(
            rule_version=str(data.get("rule_version", "custom-v1")),
            default_classification=str(data.get("default_classification", "LOW")),
            rules=rules,
        )

    @classmethod
    def from_json_file(cls, path: str | Path) -> "ClassificationConfig":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(json.load(f))


def load_classification_config(path: Optional[str | Path] = None) -> ClassificationConfig:
    """Loads trusted ClassificationConfig from explicit path or default demo config."""
    target = Path(path) if path else DEFAULT_DEMO_CONFIG_PATH
    if not target.is_file():
        raise FileNotFoundError(f"Classification config file not found: {target}")
    return ClassificationConfig.from_json_file(target)


def load_batching_defaults(path: Optional[str | Path] = None) -> tuple[int, Optional[float]]:
    """Loads (batch_size, flush_window_seconds) from JSON config if present."""
    target = Path(path) if path else DEFAULT_DEMO_CONFIG_PATH
    if not target.is_file():
        return 1, None
    with open(target, "r", encoding="utf-8") as f:
        data = json.load(f)
    batching = data.get("batching", {})
    b_size = int(batching.get("batch_size", 1))
    win = batching.get("flush_window_seconds")
    return b_size, (float(win) if win is not None else None)


class BatchClassifier:
    """
    Deterministic, configuration-driven four-class batch classifier.
    Assigns exactly one of LOW, MEDIUM, HIGH, CRITICAL.
    """

    def __init__(self, config: Optional[ClassificationConfig] = None) -> None:
        self.config = config or ClassificationConfig()

    def classify_reading(self, reading: dict[str, Any]) -> str:
        best_class = self.config.default_classification
        best_rank = CLASSIFICATION_RANK[best_class]

        # If reading already carries an explicit classification field from config-less tests,
        # only evaluate configured rules unless a rule targets that field.
        for rule in self.config.rules:
            if rule.matches(reading):
                r_rank = CLASSIFICATION_RANK[rule.classification]
                if r_rank > best_rank:
                    best_class = rule.classification
                    best_rank = r_rank

        return best_class

    def classify_batch(self, readings: list[dict[str, Any]]) -> tuple[str, list[str]]:
        if not isinstance(readings, list) or not readings:
            raise ValueError("Cannot classify an empty or non-list batch")
        for r in readings:
            if not isinstance(r, dict):
                raise ValueError("Each reading in a batch must be a JSON object")
        per_reading = [self.classify_reading(r) for r in readings]
        highest = max(per_reading, key=lambda c: CLASSIFICATION_RANK[c])
        return highest, per_reading


@dataclass
class TelemetryBatch:
    """Immutable snapshot of accumulated readings for a single device."""
    batch_id: str
    device_id: str
    readings: list[dict[str, Any]]
    reading_count: int
    sequence_start: Optional[int]
    sequence_end: Optional[int]
    created_at: float
    flushed_at: float

    def to_payload_dict(
        self,
        *,
        batch_classification: Optional[str] = None,
        rule_version: Optional[str] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "batch_id": self.batch_id,
            "device_id": self.device_id,
            "reading_count": self.reading_count,
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "created_at": self.created_at,
            "flushed_at": self.flushed_at,
            "readings": list(self.readings),
        }
        if batch_classification is not None:
            payload["batch_classification"] = batch_classification
        if rule_version is not None:
            payload["classification_rule_version"] = rule_version
        return payload


class TelemetryBatcher:
    """
    Thread-safe per-device telemetry accumulator supporting configurable
    batch_size and/or flush_window_seconds.
    Readings from different devices are strictly isolated.
    """

    def __init__(
        self,
        batch_size: int = 1,
        flush_window_seconds: Optional[float] = None,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if flush_window_seconds is not None and flush_window_seconds <= 0:
            raise ValueError("flush_window_seconds must be > 0 when specified")
        self.batch_size = int(batch_size)
        self.flush_window_seconds = flush_window_seconds
        self._lock = threading.Lock()
        self._buffers: dict[str, list[dict[str, Any]]] = {}
        self._first_seen_at: dict[str, float] = {}

    def add_reading(
        self,
        reading: dict[str, Any],
        now: Optional[float] = None,
    ) -> Optional[TelemetryBatch]:
        device_id = reading.get("device_id")
        if not device_id or not isinstance(device_id, str):
            raise ValueError("Reading must contain a non-empty string 'device_id'")
        ts = time.time() if now is None else float(now)

        with self._lock:
            buf = self._buffers.setdefault(device_id, [])
            if not buf:
                self._first_seen_at[device_id] = ts
            buf.append(dict(reading))

            should_flush = len(buf) >= self.batch_size
            if (
                not should_flush
                and self.flush_window_seconds is not None
                and (ts - self._first_seen_at[device_id]) >= self.flush_window_seconds
            ):
                should_flush = True

            if should_flush:
                return self._pop_batch_locked(device_id, ts)
            return None

    def flush_device(self, device_id: str, now: Optional[float] = None) -> Optional[TelemetryBatch]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            if not self._buffers.get(device_id):
                return None
            return self._pop_batch_locked(device_id, ts)

    def restore_readings(self, device_id: str, readings: list[dict[str, Any]]) -> None:
        """Re-queue earlier buffered readings when a flushed batch fails before acceptance."""
        if not readings:
            return
        with self._lock:
            existing = self._buffers.get(device_id, [])
            if not existing and device_id not in self._first_seen_at:
                self._first_seen_at[device_id] = time.time()
            self._buffers[device_id] = [dict(r) for r in readings] + existing

    def flush_due(self, now: Optional[float] = None) -> list[TelemetryBatch]:
        if self.flush_window_seconds is None:
            return []
        ts = time.time() if now is None else float(now)
        flushed: list[TelemetryBatch] = []
        with self._lock:
            due_devices = [
                dev_id
                for dev_id, buf in self._buffers.items()
                if buf and (ts - self._first_seen_at.get(dev_id, ts)) >= self.flush_window_seconds
            ]
            for dev_id in due_devices:
                batch = self._pop_batch_locked(dev_id, ts)
                if batch is not None:
                    flushed.append(batch)
        return flushed

    def _pop_batch_locked(self, device_id: str, flushed_at: float) -> TelemetryBatch:
        readings = self._buffers.pop(device_id, [])
        created_at = self._first_seen_at.pop(device_id, flushed_at)
        sequences = [r["sequence"] for r in readings if isinstance(r.get("sequence"), int)]
        return TelemetryBatch(
            batch_id=f"batch-{uuid.uuid4().hex[:16]}",
            device_id=device_id,
            readings=readings,
            reading_count=len(readings),
            sequence_start=min(sequences) if sequences else None,
            sequence_end=max(sequences) if sequences else None,
            created_at=created_at,
            flushed_at=flushed_at,
        )
