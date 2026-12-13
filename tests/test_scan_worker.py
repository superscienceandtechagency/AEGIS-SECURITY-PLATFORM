import json
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.integrations import NucleiAdapter
from app.models import Finding, Organization, ScanJob
from app.scan_worker import ScanWorker


def build_store(tmp_path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'scan-worker.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    with factory() as db:
        db.add(Organization(id="org-a", name="Organization A"))
        db.commit()
    return engine, factory


def add_job(factory, *, status="queued", lease_expires_at=None):
    with factory() as db:
        job = ScanJob(
            organization_id="org-a",
            target="http://127.0.0.1",
            approved=True,
            status=status,
            lease_expires_at=lease_expires_at,
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        return job.id


def fake_scanner(tmp_path, body: str) -> str:
    path = tmp_path / "fake-nuclei"
    path.write_text(f"#!{sys.executable}\n{body}\n")
    path.chmod(0o700)
    return str(path)


def test_worker_executes_and_persists_results_and_normalized_findings(tmp_path):
    _, factory = build_store(tmp_path)
    job_id = add_job(factory)
    output = json.dumps({
        "info": {"name": "Local test finding", "severity": "high"},
        "template-id": "test-template",
        "host": "http://127.0.0.1",
    })
    adapter = NucleiAdapter(
        binary=fake_scanner(tmp_path, f"print({output!r})"),
        allowed_hosts={"127.0.0.1"},
    )

    assert ScanWorker(factory, adapter).process_one() is True

    with factory() as db:
        job = db.get(ScanJob, job_id)
        finding = db.scalar(select(Finding).where(Finding.scan_job_id == job_id))
        assert job.status == "completed"
        assert job.error_reason is None
        assert json.loads(job.results_json) == [{
            "title": "Local test finding",
            "severity": "high",
            "source": "nuclei",
            "source_identifier": "test-template",
            "asset_identifier": "http://127.0.0.1",
        }]
        assert finding is not None
        assert finding.organization_id == "org-a"
        assert finding.title == "Local test finding"
        assert finding.severity == "high"
        assert finding.source_identifier == "test-template"


def test_worker_persists_missing_scanner_as_failed(tmp_path):
    _, factory = build_store(tmp_path)
    job_id = add_job(factory)
    adapter = NucleiAdapter(
        binary=str(tmp_path / "missing-nuclei"),
        allowed_hosts={"127.0.0.1"},
    )

    assert ScanWorker(factory, adapter).process_one() is True

    with factory() as db:
        job = db.get(ScanJob, job_id)
        assert job.status == "failed"
        assert job.error_reason == "binary_missing"
        assert json.loads(job.results_json) == []


def test_worker_persists_timeout_without_fabricating_findings(tmp_path):
    _, factory = build_store(tmp_path)
    job_id = add_job(factory)
    adapter = NucleiAdapter(
        binary=fake_scanner(tmp_path, "import time\ntime.sleep(30)"),
        allowed_hosts={"127.0.0.1"},
        timeout_seconds=1,
    )

    assert ScanWorker(factory, adapter).process_one() is True

    with factory() as db:
        job = db.get(ScanJob, job_id)
        assert job.status == "failed"
        assert job.error_reason == "timeout"
        assert json.loads(job.results_json) == []


def test_worker_cancellation_terminates_running_scanner(tmp_path):
    _, factory = build_store(tmp_path)
    job_id = add_job(factory)
    marker = tmp_path / "scanner-started"
    adapter = NucleiAdapter(
        binary=fake_scanner(
            tmp_path,
            f"import pathlib\nimport time\npathlib.Path({str(marker)!r}).touch()\ntime.sleep(30)",
        ),
        allowed_hosts={"127.0.0.1"},
        timeout_seconds=20,
    )
    worker = ScanWorker(factory, adapter)
    thread = threading.Thread(target=worker.process_one)
    thread.start()
    deadline = time.monotonic() + 5
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.01)

    assert marker.exists()
    assert worker.cancel(job_id, "org-a") is True
    thread.join(timeout=3)
    assert not thread.is_alive()

    with factory() as db:
        job = db.get(ScanJob, job_id)
        assert job.status == "cancelled"
        assert json.loads(job.results_json) == []


def test_worker_recovers_durable_queue_and_expired_running_jobs(tmp_path):
    _, factory = build_store(tmp_path)
    queued_id = add_job(factory)
    expired_id = add_job(
        factory,
        status="running",
        lease_expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    adapter = NucleiAdapter(
        binary=fake_scanner(tmp_path, "print('')"),
        allowed_hosts={"127.0.0.1"},
    )
    worker_after_restart = ScanWorker(factory, adapter)

    assert worker_after_restart.process_one() is True
    assert worker_after_restart.process_one() is True

    with factory() as db:
        assert db.get(ScanJob, queued_id).status == "completed"
        assert db.get(ScanJob, expired_id).status == "completed"


def test_concurrent_workers_claim_a_job_only_once(tmp_path):
    _, factory = build_store(tmp_path)
    job_id = add_job(factory)
    execution_started = threading.Event()
    finish_execution = threading.Event()

    class BlockingAdapter:
        calls = 0

        def execute(self, *, target, approved, job_id, template_ids=()):
            self.calls += 1
            execution_started.set()
            assert finish_execution.wait(timeout=5)
            return {"status": "completed", "reason": "ok", "findings": []}

        def cancel(self, _job_id):
            return False

        def clear_cancel(self, _job_id):
            return None

    adapter = BlockingAdapter()
    first_worker = ScanWorker(factory, adapter)
    second_worker = ScanWorker(factory, adapter)
    first = threading.Thread(target=first_worker.process_one)
    first.start()
    assert execution_started.wait(timeout=5)

    assert second_worker.process_one() is False
    finish_execution.set()
    first.join(timeout=5)
    assert not first.is_alive()
    assert adapter.calls == 1
    with factory() as db:
        assert db.get(ScanJob, job_id).status == "completed"
