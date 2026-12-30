"""REST API endpoints for SentinelFuzz platform."""

import os
import platform
import sys
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field

from sentinelfuzz.models import CampaignState, Candidate, Finding
from sentinelfuzz.web.service import service

router = APIRouter(prefix="/api", tags=["API"])


class LaunchCampaignRequest(BaseModel):
    # Bounds mirror the dashboard inputs and keep a single request from pinning the host.
    target_path: str = Field(..., min_length=1, max_length=4096, description="Local directory path containing software targets")
    target_ids: Optional[List[str]] = Field(None, max_length=256, description="Optional list of specific target IDs to fuzz")
    seed: int = Field(42, ge=0, le=2**32 - 1, description="PRNG seed for deterministic mutations")
    budget_sec: float = Field(60.0, gt=0, le=3600, description="Campaign time budget in seconds")
    max_cases: int = Field(1000, ge=1, le=100_000, description="Maximum test cases to execute")


class ReplayFindingRequest(BaseModel):
    attempts: int = Field(3, ge=1, le=10, description="Number of replay executions to verify stability")


@router.get("/targets", response_model=List[Candidate])
def get_targets(path: str = Query(..., description="Path to scan for fuzzable targets")) -> List[Candidate]:
    """Scan directory and return discovered candidates without execution."""
    try:
        return service.scan(path)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Scanning failed: {e}")


@router.post("/campaigns", response_model=CampaignState)
def create_campaign(req: LaunchCampaignRequest) -> CampaignState:
    """Launch a new dynamic fuzzing campaign in background."""
    try:
        return service.start_campaign(
            target_path_str=req.target_path,
            target_ids=req.target_ids,
            seed=req.seed,
            budget_sec=req.budget_sec,
            max_cases=req.max_cases,
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start campaign: {e}")


@router.get("/campaigns", response_model=List[CampaignState])
def list_campaigns() -> List[CampaignState]:
    """List all active and past campaigns."""
    return service.list_campaigns()


@router.get("/campaigns/{campaign_id}", response_model=CampaignState)
def get_campaign(campaign_id: str) -> CampaignState:
    """Get status and metrics for a specific campaign."""
    camp = service.get_campaign(campaign_id)
    if not camp:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")
    return camp


@router.post("/campaigns/{campaign_id}/stop", response_model=CampaignState)
def stop_campaign(campaign_id: str) -> CampaignState:
    """Gracefully request campaign termination."""
    camp = service.stop_campaign(campaign_id)
    if not camp:
        if service.get_campaign(campaign_id):
            raise HTTPException(status_code=409, detail=f"Campaign '{campaign_id}' is not running in this server process")
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")
    return camp


@router.get("/campaigns/{campaign_id}/findings", response_model=List[Finding])
def get_campaign_findings(campaign_id: str) -> List[Finding]:
    """Get triaged unique findings for a campaign."""
    return service.get_findings(campaign_id)


@router.get("/campaigns/{campaign_id}/reports/{report_format}")
def download_campaign_report(campaign_id: str, report_format: str) -> Response:
    """Download full campaign report in json or markdown format."""
    camp = service.get_campaign(campaign_id)
    if not camp:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")

    res = service.export_campaign_report(campaign_id, report_format)
    if not res:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported report format: '{report_format}'. Supported formats: json, markdown",
        )

    content, media_type, filename = res
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

@router.get("/findings/{finding_id}", response_model=Finding)
def get_finding(finding_id: str) -> Finding:
    """Retrieve detailed forensic finding by ID."""
    finding = service.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    return finding


@router.get("/findings/{finding_id}/artifacts/{artifact_type}")
def download_artifact(finding_id: str, artifact_type: str) -> Response:
    """Download crash artifact (original, minimized, report_json, report_md)."""
    res = service.get_artifact(finding_id, artifact_type)
    if not res:
        raise HTTPException(status_code=404, detail=f"Artifact '{artifact_type}' for finding '{finding_id}' not found")

    content, media_type, filename = res
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/findings/{finding_id}/replay")
def replay_finding(finding_id: str, req: ReplayFindingRequest = ReplayFindingRequest()) -> Dict[str, Any]:
    """Replay finding and return reproduction results."""
    if not service.get_finding(finding_id):
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    try:
        return service.replay_finding_by_id(finding_id, attempts=req.attempts)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Replay execution failed: {e}")


@router.get("/system/info")
def get_system_info() -> Dict[str, Any]:
    """Return platform runtime diagnostics and isolation status."""
    has_win32_job = False
    if sys.platform == "win32":
        try:
            from sentinelfuzz.win32_job import create_kill_on_close_job  # noqa: F401
            has_win32_job = True
        except Exception:
            pass

    return {
        "platform": sys.platform,
        "os": platform.platform(),
        "python_version": sys.version,
        "win32_job_supported": has_win32_job,
        "cwd": os.getcwd(),
    }
