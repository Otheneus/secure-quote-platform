"""What every triage provider must return for one finding group."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Risk = Literal["critical", "high", "medium", "low", "none"]
FixKind = Literal["dependency_bump", "base_image", "rebuild", "code_patch", "iac_patch", "suppress", "none"]


class Fix(BaseModel):
    kind: FixKind
    summary: str = Field(description="One sentence: what the change does.")
    package: str | None = Field(None, description="dependency_bump: package name")
    version: str | None = Field(
        None, description="dependency_bump: target version; base_image: new image ref"
    )
    diff: str | None = Field(None, description="code_patch / iac_patch: unified diff against the repo root")


class Assessment(BaseModel):
    explanation: str = Field(
        description="Plain-language explanation of the issue for a developer, 2-4 sentences."
    )
    reachable: Literal["yes", "no", "unknown"]
    risk: Risk = Field(
        description="Real risk for THIS service in its deployment context, not the scanner label."
    )
    actionable: bool = Field(description="True if a change should be made now.")
    reasoning: str = Field(description="Why this risk rating: cite the context facts used.")
    fix: Fix
    confidence: float = Field(ge=0, le=1)
