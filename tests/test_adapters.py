import httpx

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
    adapter = NucleiAdapter(binary="/bin/true", allowed_hosts={"lab.example"})
    completed = adapter.execute(
        target="https://lab.example",
        approved=True,
    )
    assert completed["status"] == "completed"
    assert completed["findings"] == []
