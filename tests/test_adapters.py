import os
import sys
import tempfile
import textwrap
import threading
import time

import httpx
import pytest

from app.integrations import NucleiAdapter, WazuhAdapter, normalize_wazuh_alert


def test_wazuh_health_accepts_success_response() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"data": {"title": "Wazuh API"}},
            request=request,
        )
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=transport),
    )
    assert adapter.health()["reachable"] is True


def test_wazuh_health_reports_invalid_credentials() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(401, json={"detail": "Invalid credentials"}, request=request)
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="wrong",
        client=httpx.Client(transport=transport),
    )
    assert adapter.health()["reachable"] is False
    assert adapter.health()["reason"] == "unauthorized"


def test_wazuh_alert_is_normalized_with_source() -> None:
    finding = normalize_wazuh_alert(
        {
            "rule": {"level": 12, "id": "1002", "description": "Malware detected"},
            "agent": {"name": "endpoint-1", "id": "001"},
            "_source": {"timestamp": "2026-12-11T02:00:00Z"},
        }
    )
    assert finding["severity"] == "high"
    assert finding["source"] == "wazuh"
    assert finding["source_identifier"] == "1002"


def test_nuclei_rejects_out_of_scope_target() -> None:
    adapter = NucleiAdapter(
        binary="/usr/bin/nuclei",
        allowed_hosts={"lab.example"},
    )
    assert adapter.validate_scope("https://internet.example") is False


def test_nuclei_accepts_explicit_authorized_host() -> None:
    adapter = NucleiAdapter(
        binary="/usr/bin/nuclei",
        allowed_hosts={"lab.example"},
    )
    assert adapter.validate_scope("https://lab.example/path") is True


def test_nuclei_normalizes_json_result() -> None:
    adapter = NucleiAdapter(binary="/usr/bin/nuclei", allowed_hosts={"lab.example"})
    finding = adapter.normalize_result(
        {
            "template-id": "test-template",
            "info": {"name": "Test Exposure", "severity": "high"},
            "host": "https://lab.example",
        }
    )
    assert finding["severity"] == "high"
    assert finding["source"] == "nuclei"
    assert finding["source_identifier"] == "test-template"


def test_wazuh_retrieval_normalizes_agent_and_alert_payloads() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "data": {
                    "affected_items": [
                        {"id": "001", "name": "lab-agent"}
                    ]
                }
            },
            request=request,
        )
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=transport),
    )
    assert adapter.get_agents()[0]["name"] == "lab-agent"
    assert adapter.get_alerts()[0]["name"] == "lab-agent"


def test_nuclei_rejects_unapproved_and_invalid_template_scans() -> None:
    adapter = NucleiAdapter(binary="/bin/true", allowed_hosts={"lab.example"})
    rejected = adapter.execute(
        target="https://lab.example",
        approved=False,
    )
    assert rejected["reason"] == "scan_not_approved"

    invalid = adapter.execute(
        target="https://lab.example",
        approved=True,
        template_ids=("invalid/template",),
    )
    assert invalid["reason"] == "invalid_template_id"


def test_nuclei_completed_execution_normalizes_empty_output() -> None:
    with tempfile.NamedTemporaryFile(
        prefix="aegis-nuclei-",
        suffix=".py",
        delete=False,
        mode="w",
    ) as script:
        script.write(
            textwrap.dedent(f"""\
                #!{sys.executable}
                print('{{"info":{{"name":"Local test finding","severity":"high"}},"template-id":"test-template","host":"http://127.0.0.1"}}')
            """)
        )
        script_path = script.name
    os.chmod(script_path, 0o700)
    adapter = NucleiAdapter(binary=script_path, allowed_hosts={"127.0.0.1"})
    completed = adapter.execute(
        target="http://127.0.0.1",
        approved=True,
        job_id="scan-test",
    )
    os.unlink(script_path)
    assert completed["status"] == "completed"
    assert completed["findings"] == [{
        "title": "Local test finding",
        "severity": "high",
        "source": "nuclei",
        "source_identifier": "test-template",
        "asset_identifier": "http://127.0.0.1",
    }]


def test_wazuh_authentication_returns_token_and_sets_authorization() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"data": {"token": "test-wazuh-token"}},
            request=request,
        )
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=transport),
    )
    result = adapter.authenticate()
    assert result == {"authenticated": True, "reason": "ok"}
    assert adapter.client.headers["Authorization"] == "Bearer test-wazuh-token"


def test_wazuh_authentication_rejects_bad_credentials() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(401, json={"data": {}}, request=request)
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="wrong",
        client=httpx.Client(transport=transport),
        retries=0,
    )
    assert adapter.authenticate()["reason"] == "unauthorized"


def test_wazuh_health_retries_transient_service_errors() -> None:
    attempts = 0

    def handler(request):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, json={"detail": "retry"}, request=request)
        return httpx.Response(200, json={"data": {}}, request=request)

    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        retries=1,
    )
    assert adapter.health()["reachable"] is True
    assert attempts == 2


def test_nuclei_missing_binary_is_reported() -> None:
    adapter = NucleiAdapter(
        binary="/definitely/missing/nuclei",
        allowed_hosts={"127.0.0.1"},
    )
    result = adapter.execute(target="http://127.0.0.1", approved=True)
    assert result["status"] == "failed"
    assert result["reason"] == "binary_missing"


def test_nuclei_template_id_rejects_shell_metacharacters() -> None:
    adapter = NucleiAdapter(binary="/bin/true", allowed_hosts={"lab.example"})
    result = adapter.execute(
        target="https://lab.example",
        approved=True,
        template_ids=("safe-template;touch /tmp/not-allowed",),
    )
    assert result["reason"] == "invalid_template_id"


def test_nuclei_timeout_terminates_isolated_process(tmp_path) -> None:
    pid_path = tmp_path / "timeout-pid"
    with tempfile.NamedTemporaryFile(
        prefix="aegis-nuclei-",
        suffix=".py",
        delete=False,
        mode="w",
    ) as script:
        script.write(textwrap.dedent(f"""\
            #!{sys.executable}
            import os
            import pathlib
            import time
            pathlib.Path({str(pid_path)!r}).write_text(str(os.getpid()))
            time.sleep(30)
        """))
        script_path = script.name
    os.chmod(script_path, 0o700)
    adapter = NucleiAdapter(
        binary="python3",
        allowed_hosts={"127.0.0.1"},
        timeout_seconds=1,
    )
    adapter.binary = script_path
    result = adapter.execute(target="http://127.0.0.1", approved=True, job_id="timeout-job")
    child_pid = int(pid_path.read_text())
    os.unlink(script_path)
    assert result == {"status": "failed", "reason": "timeout", "findings": []}
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_nuclei_cancel_terminates_running_process_group() -> None:
    with tempfile.NamedTemporaryFile(
        prefix="aegis-nuclei-",
        suffix=".py",
        delete=False,
        mode="w",
    ) as script:
        started_path = f"{script.name}.started"
        script.write(
            textwrap.dedent(f"""\
                #!{sys.executable}
                import pathlib
                import time
                pathlib.Path({started_path!r}).write_text("started")
                time.sleep(30)
            """)
        )
        script_path = script.name
    os.chmod(script_path, 0o700)
    adapter = NucleiAdapter(
        binary=script_path,
        allowed_hosts={"127.0.0.1"},
        timeout_seconds=20,
    )
    result: dict | None = None

    def execute() -> None:
        nonlocal result
        result = adapter.execute(
            target="http://127.0.0.1",
            approved=True,
            job_id="cancel-job",
        )

    thread = threading.Thread(target=execute)
    thread.start()
    deadline = time.monotonic() + 5
    while not os.path.exists(started_path) and time.monotonic() < deadline:
        time.sleep(0.01)

    assert os.path.exists(started_path)
    assert adapter.cancel("cancel-job") is True
    thread.join(timeout=3)
    os.unlink(script_path)
    os.unlink(started_path)
    assert not thread.is_alive()
    assert result == {"status": "cancelled", "reason": "cancelled", "findings": []}


def test_wazuh_health_reports_timeout() -> None:
    def handler(request):
        raise httpx.TimeoutException("timeout", request=request)

    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        retries=0,
    )
    assert adapter.health() == {"reachable": False, "reason": "timeout"}


def test_wazuh_health_reports_request_unavailable() -> None:
    def handler(request):
        raise httpx.ConnectError("unavailable", request=request)

    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        retries=0,
    )
    assert adapter.health() == {"reachable": False, "reason": "unavailable"}


def test_wazuh_health_reports_http_error() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(403, json={"detail": "forbidden"}, request=request)
    )
    adapter = WazuhAdapter(
        base_url="https://wazuh.local",
        username="reader",
        password="secret",
        client=httpx.Client(transport=transport),
        retries=0,
    )
    assert adapter.health() == {"reachable": False, "reason": "http_403"}


def test_nuclei_binary_detection_and_version_are_safe() -> None:
    assert isinstance(NucleiAdapter.detect_binary(), (str, type(None)))
    adapter = NucleiAdapter(
        binary="/definitely/missing/nuclei",
        allowed_hosts={"lab.example"},
    )
    assert adapter.version() is None


def test_nuclei_output_limit_rejects_large_output() -> None:
    with tempfile.NamedTemporaryFile(
        prefix="aegis-nuclei-output-",
        suffix=".py",
        delete=False,
        mode="w",
    ) as script:
        script.write(textwrap.dedent("""\
            #!/usr/bin/env python3
            print("x" * 200)
        """))
        script_path = script.name
    os.chmod(script_path, 0o700)
    adapter = NucleiAdapter(
        binary=script_path,
        allowed_hosts={"lab.example"},
        timeout_seconds=5,
        max_output_bytes=100,
    )
    result = adapter.execute(target="https://lab.example", approved=True)
    os.unlink(script_path)
    assert result["reason"] == "output_limit"
