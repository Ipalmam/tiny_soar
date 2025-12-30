from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any


@dataclass
class Asset:
    device_id: Optional[str] = None
    hostname: Optional[str] = None
    ip: Optional[str] = None


@dataclass
class Risk:
    verdict: str = "unknown"  # malicious, suspicious, clean, unknown
    score: int = 0
    sources: List[str] = field(default_factory=list)


@dataclass
class Indicator:
    type: str
    value: str
    risk: Risk = field(default_factory=Risk)
    allowlisted: bool = False


@dataclass
class TriageResult:
    severity: int = 0
    bucket: str = "Unknown"
    tags: List[str] = field(default_factory=list)
    suppressed: bool = False


@dataclass
class Action:
    type: str
    target: str
    result: str
    ts: str


@dataclass
class TimelineEvent:
    stage: str
    ts: str
    details: str


@dataclass
class Incident:
    incident_id: str
    source_alert: Dict[str, Any]  # <--- Dict genérico cambiado a Dict[str, Any]
    asset: Asset
    indicators: List[Indicator] = field(default_factory=list)
    triage: Optional[TriageResult] = None
    mitre: Dict[str, List[str]] = field(default_factory=dict)
    actions: List[Action] = field(default_factory=list)
    timeline: List[TimelineEvent] = field(default_factory=list)
    
    def to_dict(self):
        # Ya no importamos aquí, usamos el de arriba
        return asdict(self)