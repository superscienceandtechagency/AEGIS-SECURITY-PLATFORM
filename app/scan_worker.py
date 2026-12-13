import json
import logging
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.intelligence import calculate_risk, normalize_severity
from app.models import Finding, ScanJob

logger = logging.getLogger(__name__)


class ScanExecutor(Protocol):
    timeout_seconds: int

    def execute(
        self,
        *,
        target: str,
        approved: bool,
        template_ids: tuple[str, ...] = (),
        job_id: str | None = None,
    ) -> dict: ...

    def cancel(self, job_id: str) -> bool: ...

    def clear_cancel(self, job_id: str) -> None: ...


class ScanWorker:
    def __init__(
        self,
        session_factory: Callable[[], Session],
        adapter: ScanExecutor,
        *,
        poll_interval: float = 1.0,
    ) -> None:
        self._session_factory = session_factory
        self._adapter = adapter
        self._poll_interval = poll_interval
        self._worker_id = str(uuid.uuid4())
        self._stop_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_jobs: set[str] = set()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="aegis-scan-worker",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._active_lock:
            active_jobs = tuple(self._active_jobs)
        if active_jobs:
            with self._session_factory() as db:
                db.execute(
                    update(ScanJob)
                    .where(
                        ScanJob.id.in_(active_jobs),
                        ScanJob.worker_id == self._worker_id,
                        ScanJob.status == "running",
                    )
                    .values(status="queued", worker_id=None, lease_expires_at=None)
                )
                db.commit()
            with self._active_lock:
                for job_id in active_jobs:
                    if job_id in self._active_jobs:
                        self._adapter.cancel(job_id)
        if self._thread is not None:
            self._thread.join(timeout=max(5, getattr(self._adapter, "timeout_seconds", 300) + 3))

    def cancel(self, job_id: str, organization_id: str) -> bool:
        with self._session_factory() as db:
            result = db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.organization_id == organization_id,
                    ScanJob.status.in_(("queued", "running")),
                )
                .values(
                    status="cancelled",
                    error_reason="cancelled",
                    worker_id=None,
                    lease_expires_at=None,
                    completed_at=datetime.now(UTC),
                )
            )
            db.commit()
            cancelled = result.rowcount == 1
        if cancelled:
            with self._active_lock:
                is_active = job_id in self._active_jobs
                if is_active:
                    self._adapter.cancel(job_id)
        return cancelled

    def process_one(self) -> bool:
        claimed = self._claim_next()
        if claimed is None:
            return False
        job_id, target, approved = claimed
        with self._active_lock:
            self._active_jobs.add(job_id)
        try:
            if self._stop_event.is_set():
                self._requeue_owned_job(job_id)
                return True
            if self._job_was_cancelled(job_id):
                result = {"status": "cancelled", "reason": "cancelled", "findings": []}
            else:
                result = self._execute(target=target, approved=approved, job_id=job_id)
            self._persist_result(job_id, result)
        finally:
            with self._active_lock:
                self._active_jobs.discard(job_id)
                self._adapter.clear_cancel(job_id)
        return True

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                processed = self.process_one()
            except Exception:
                logger.exception("Scan worker failed while processing a job")
                processed = False
            if not processed:
                self._stop_event.wait(self._poll_interval)

    def _claim_next(self) -> tuple[str, str, bool] | None:
        now = datetime.now(UTC)
        lease_seconds = max(120, getattr(self._adapter, "timeout_seconds", 300) + 60)
        with self._session_factory() as db:
            db.execute(
                update(ScanJob)
                .where(
                    ScanJob.status == "running",
                    or_(
                        ScanJob.lease_expires_at.is_(None),
                        ScanJob.lease_expires_at <= now,
                    ),
                )
                .values(status="queued", worker_id=None, lease_expires_at=None)
            )
            db.commit()
            candidate_id = db.scalar(
                select(ScanJob.id)
                .where(ScanJob.status == "queued", ScanJob.approved.is_(True))
                .order_by(ScanJob.created_at, ScanJob.id)
                .limit(1)
            )
            if candidate_id is None:
                return None
            claimed_id = db.execute(
                update(ScanJob)
                .where(ScanJob.id == candidate_id, ScanJob.status == "queued")
                .values(
                    status="running",
                    worker_id=self._worker_id,
                    lease_expires_at=now + timedelta(seconds=lease_seconds),
                )
                .returning(ScanJob.id)
            ).scalar_one_or_none()
            db.commit()
            if claimed_id is None:
                return None
            row = db.get(ScanJob, claimed_id)
            if row is None:
                return None
            return row.id, row.target, row.approved

    def _requeue_owned_job(self, job_id: str) -> None:
        with self._session_factory() as db:
            db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.worker_id == self._worker_id,
                    ScanJob.status == "running",
                )
                .values(status="queued", worker_id=None, lease_expires_at=None)
            )
            db.commit()

    def _job_was_cancelled(self, job_id: str) -> bool:
        with self._session_factory() as db:
            row = db.get(ScanJob, job_id)
            return row is None or row.status != "running" or row.worker_id != self._worker_id

    def _execute(self, *, target: str, approved: bool, job_id: str) -> dict:
        try:
            result = self._adapter.execute(
                target=target,
                approved=approved,
                job_id=job_id,
            )
        except Exception:
            logger.exception("Nuclei execution raised an error for scan %s", job_id)
            return {"status": "failed", "reason": "scanner_error", "findings": []}
        if not isinstance(result, dict):
            return {"status": "failed", "reason": "invalid_scanner_result", "findings": []}
        findings = result.get("findings")
        if result.get("status") not in {"completed", "failed", "cancelled"} or not isinstance(findings, list):
            return {"status": "failed", "reason": "invalid_scanner_result", "findings": []}
        return result

    def _persist_result(self, job_id: str, result: dict) -> None:
        findings = result["findings"] if result["status"] == "completed" else []
        with self._session_factory() as db:
            row = db.scalar(
                select(ScanJob).where(
                    ScanJob.id == job_id,
                    ScanJob.status == "running",
                    ScanJob.worker_id == self._worker_id,
                )
            )
            if row is None:
                return
            row.status = result["status"]
            row.error_reason = result.get("reason") if row.status != "completed" else None
            row.results_json = json.dumps(findings, separators=(",", ":"))
            row.completed_at = datetime.now(UTC)
            row.worker_id = None
            row.lease_expires_at = None
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                severity = normalize_severity(str(finding.get("severity") or "unknown"))
                db.add(
                    Finding(
                        organization_id=row.organization_id,
                        scan_job_id=row.id,
                        title=str(finding.get("title") or "Nuclei finding")[:300],
                        severity=severity,
                        source="nuclei",
                        source_identifier=str(finding.get("source_identifier") or "unknown")[:300],
                        risk_score=calculate_risk(severity=severity),
                    )
                )
            db.commit()
