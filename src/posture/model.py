from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum


class Status(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    domain: str
    severity: str
    resource_type: str
    check: Callable[[dict], bool | None]
    remediation: str


@dataclass(frozen=True)
class Finding:
    control: str
    title: str
    domain: str
    severity: str
    resource: str
    status: Status
    remediation: str
