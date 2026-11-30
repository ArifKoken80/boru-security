"""BÖRÜ Trace: sequence detection and alert-to-incident correlation."""

from boru.correlation.engine import CorrelationEngine, CorrelationResult, GroupingParams
from boru.correlation.sequences import SEQUENCE_RULES, DenyThenSuccess, FailuresThenSuccess

__all__ = [
    "SEQUENCE_RULES",
    "CorrelationEngine",
    "CorrelationResult",
    "DenyThenSuccess",
    "FailuresThenSuccess",
    "GroupingParams",
]
