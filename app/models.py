
from pydantic import BaseModel
from datetime import datetime
from enum import Enum

class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

class MisconfigurationFinding(BaseModel):
    resource_type: str 
    resource_name: str
    resource_description: str
    mitigation: str
    severity: Severity

class ScanReport(BaseModel):
    scan_id: str
    timestamp: datetime
    total_findings: int
    scan_target: str
    findings: list[MisconfigurationFinding]
    
