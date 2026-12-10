import json
import subprocess
from urllib.parse import urlparse

import httpx

from app.intelligence import normalize_severity


def normalize_wazuh_alert(payload: dict) -> dict:
    rule = payload.get("rule", {})
    agent = payload.get("agent", {})
    level = int(rule.get("level", 0) or 0)
    if level >= 14:
        severity = "critical"
    elif level >= 11:
        severity = "high"
    elif level >= 7:
        severity = "medium"
    elif level >= 3:
        severity = "low"
    else:
        severity = "informational"
    return {
        "title": str(rule.get("description") or "Wazuh security alert"),
        "severity": severity,
        "source": "wazuh",
        "source_identifier": str(rule.get("id") or "unknown"),
        "asset_identifier": str(agent.get("id") or agent.get("name") or "unknown"),
    }


class WazuhAdapter:
    def __init__(
        self,
        *,
        base_url: str,
        username: str,
        password: str,
        verify_tls: bool = True,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls
        self.username = username
        self.password = password
        self.client = client or httpx.Client(
            auth=(username, password),
            verify=verify_tls,
            timeout=10.0,
        )

    def health(self) -> dict:
        try:
            response = self.client.get(f"{self.base_url}/")
        except httpx.TimeoutException:
            return {"reachable": False, "reason": "timeout"}
        except httpx.RequestError:
            return {"reachable": False, "reason": "unavailable"}
        if response.status_code == 401:
            return {"reachable": False, "reason": "unauthorized"}
        if response.status_code >= 400:
            return {"reachable": False, "reason": f"http_{response.status_code}"}
        return {"reachable": True, "reason": "ok", "version": "unknown"}

    def get_agents(self) -> list[dict]:
        response = self.client.get(f"{self.base_url}/agents")
        response.raise_for_status()
        payload = response.json()
        return payload.get("data", {}).get("affected_items", [])

    def get_alerts(self, limit: int = 100) -> list[dict]:
        response = self.client.get(
            f"{self.base_url}/data/alerts",
            params={"limit": min(limit, 1000)},
        )
        response.raise_for_status()
        payload = response.json()
        return payload.get("data", {}).get("affected_items", [])


class NucleiAdapter:
    def __init__(
        self,
        *,
        binary: str,
        allowed_hosts: set[str],
        timeout_seconds: int = 300,
    ) -> None:
        self.binary = binary
        self.allowed_hosts = {host.lower().strip(".") for host in allowed_hosts}
        self.timeout_seconds = timeout_seconds

    def validate_scope(self, target: str) -> bool:
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        host = parsed.hostname.lower().strip(".")
        return host in self.allowed_hosts

    def execute(
        self,
        *,
        target: str,
        approved: bool,
        template_ids: tuple[str, ...] = (),
    ) -> dict:
        if not approved:
            return {"status": "rejected", "reason": "scan_not_approved", "findings": []}
        if not self.validate_scope(target):
            return {"status": "rejected", "reason": "target_out_of_scope", "findings": []}

        command = [self.binary, "-u", target, "-jsonl", "-silent", "-timeout", "10"]
        for template_id in template_ids:
            if "/" in template_id or template_id in {"", ".", ".."}:
                return {"status": "rejected", "reason": "invalid_template_id", "findings": []}
            command.extend(["-tags", template_id])

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"status": "failed", "reason": "timeout", "findings": []}
        if completed.returncode != 0:
            return {
                "status": "failed",
                "reason": "scanner_error",
                "findings": [],
                "error": completed.stderr[:2000],
            }

        findings = []
        for line in completed.stdout.splitlines():
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            findings.append(self.normalize_result(payload))
        return {"status": "completed", "reason": "ok", "findings": findings}

    def normalize_result(self, payload: dict) -> dict:
        info = payload.get("info", {})
        severity = normalize_severity(str(info.get("severity") or "unknown"))
        return {
            "title": str(info.get("name") or "Nuclei finding"),
            "severity": severity,
            "source": "nuclei",
            "source_identifier": str(payload.get("template-id") or "unknown"),
            "asset_identifier": str(payload.get("host") or "unknown"),
        }
