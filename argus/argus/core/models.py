from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from typing import Optional

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"

class ScanStatus(str, Enum):
    PENDING   = "pending"
    RUNNING   = "running"
    DONE      = "done"
    FAILED    = "failed"

@dataclass
class Finding:
    title:       str
    severity:    Severity
    description: str
    evidence:    str = ""
    cve:         Optional[str] = None
    remediation: str = ""
    module:      str = ""
    timestamp:   datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "title":       self.title,
            "severity":    self.severity.value,
            "description": self.description,
            "evidence":    self.evidence,
            "cve":         self.cve,
            "remediation": self.remediation,
            "module":      self.module,
            "timestamp":   self.timestamp.isoformat(),
        }

@dataclass
class ScanResult:
    target:      str
    status:      ScanStatus = ScanStatus.PENDING
    findings:    list[Finding] = field(default_factory=list)
    metadata:    dict = field(default_factory=dict)
    started_at:  datetime = field(default_factory=datetime.utcnow)
    finished_at: Optional[datetime] = None

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def summary(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "target":   self.target,
            "total":    len(self.findings),
            "by_severity": counts,
            "status":   self.status.value,
        }

@dataclass
class ArgusConfig:
    target:         str = ""
    threads:        int = 10
    timeout:        int = 10
    ai_provider:    str = "anthropic"
    ai_model:       str = "claude-3-5-sonnet-20241022"
    ai_api_key:     str = ""
    output_dir:     str = "./argus_output"
    verbose:        bool = False
    modules:        list[str] = field(default_factory=lambda: ["recon", "web", "network"])
