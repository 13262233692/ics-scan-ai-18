from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from enum import Enum

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class VulnerabilityType(str, Enum):
    ARRAY_OUT_OF_BOUNDS = "array_out_of_bounds"
    INFINITE_LOOP = "infinite_loop"
    UNINITIALIZED_VARIABLE = "uninitialized_variable"
    DIVISION_BY_ZERO = "division_by_zero"
    NULL_POINTER_DEREFERENCE = "null_pointer_dereference"
    RESOURCE_LEAK = "resource_leak"

class ASTNodeRef(BaseModel):
    node_type: str
    node_id: str
    start_line: int
    end_line: int
    start_col: Optional[int] = None
    end_col: Optional[int] = None
    code_snippet: str = ""
    parent_type: Optional[str] = None
    parent_id: Optional[str] = None
    children_types: List[str] = []

class VulnerabilityDescription(BaseModel):
    summary: str
    technical_detail: str
    impact: str
    iec_reference: Optional[str] = None
    cwe_id: Optional[str] = None

class FixSuggestion(BaseModel):
    description: str
    code_before: str = ""
    code_after: str = ""
    automation_level: str = "manual"

class Issue(BaseModel):
    line: int
    column: Optional[int] = None
    end_line: Optional[int] = None
    end_column: Optional[int] = None
    type: VulnerabilityType
    severity: Severity
    message: str
    description: Optional[VulnerabilityDescription] = None
    ast_node: Optional[ASTNodeRef] = None
    suggestion: Optional[str] = None
    fix_suggestion: Optional[FixSuggestion] = None
    confidence: float = Field(ge=0.0, le=1.0)
    source: str

class AnalysisRequest(BaseModel):
    code: str
    filename: Optional[str] = "program.st"
    enable_ml: bool = True
    enable_rules: bool = True

class AnalysisResponse(BaseModel):
    success: bool
    issues: List[Issue] = []
    total_issues: int = 0
    execution_time_ms: float = 0.0
    summary: dict = {}
    ast_summary: Optional[Dict[str, Any]] = None
