import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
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
        retries: int = 2,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls
        self.username = username
        self.password = password
        self.retries = max(0, min(retries, 5))
        self.client = client or httpx.Client(
            auth=(username, password),
            verify=verify_tls,
            timeout=10.0,
        )

    def _request(self, method: str, path: str, **kwargs):
        last_error = None
        for attempt in range(self.retries + 1):
            try:
                response = self.client.request(method, f"{self.base_url}{path}", **kwargs)
                if response.status_code in {429, 500, 502, 503, 504} and attempt < self.retries:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                return response
            except (httpx.TimeoutException, httpx.RequestError) as exc:
                last_error = exc
                if attempt < self.retries:
                    time.sleep(0.01 * (attempt + 1))
        if isinstance(last_error, httpx.TimeoutException):
            raise httpx.TimeoutException("Wazuh request timed out")
        if last_error is not None:
            raise httpx.RequestError("Wazuh request unavailable")
        raise httpx.RequestError("Wazuh request failed")

    def authenticate(self) -> dict:
        try:
            response = self._request(
                "POST",
                "/security/user/authenticate",
                auth=(self.username, self.password),
            )
        except (httpx.TimeoutException, httpx.RequestError):
            return {"authenticated": False, "reason": "unavailable"}
        if response.status_code == 401:
            return {"authenticated": False, "reason": "unauthorized"}
        if response.status_code >= 400:
            return {"authenticated": False, "reason": f"http_{response.status_code}"}
        payload = response.json()
        token = payload.get("data", {}).get("token")
        if not token:
            return {"authenticated": False, "reason": "invalid_response"}
        self.client.headers["Authorization"] = f"Bearer {token}"
        return {"authenticated": True, "reason": "ok"}

    def health(self) -> dict:
        try:
            response = self._request("GET", "/")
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
        max_output_bytes: int = 10_485_760,
    ) -> None:
        self.binary = binary
        self.allowed_hosts = {host.lower().strip(".") for host in allowed_hosts}
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self._processes: dict[str, subprocess.Popen] = {}
        self._cancel_requested: set[str] = set()
        self._process_lock = threading.Lock()

    @staticmethod
    def detect_binary() -> str | None:
        return shutil.which("nuclei")

    def version(self) -> str | None:
        if shutil.which(self.binary) is None:
            return None
        try:
            completed = subprocess.run(
                [self.binary, "-version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return completed.stdout.strip() or completed.stderr.strip() or None

    def validate_scope(self, target: str) -> bool:
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is not None and not 1 <= port <= 65535:
            return False
        host = parsed.hostname.lower().strip(".")
        return host in self.allowed_hosts

    @staticmethod
    def _terminate_process(process: subprocess.Popen) -> None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            process.wait()

    def cancel(self, job_id: str) -> bool:
        with self._process_lock:
            self._cancel_requested.add(job_id)
            process = self._processes.get(job_id)
        if process is not None:
            self._terminate_process(process)
        return True

    def clear_cancel(self, job_id: str) -> None:
        with self._process_lock:
            self._cancel_requested.discard(job_id)

    def _finish_process(self, job_id: str | None) -> bool:
        if job_id is None:
            return False
        with self._process_lock:
            self._processes.pop(job_id, None)
            cancelled = job_id in self._cancel_requested
            self._cancel_requested.discard(job_id)
            return cancelled

    def execute(
        self,
        *,
        target: str,
        approved: bool,
        template_ids: tuple[str, ...] = (),
        job_id: str | None = None,
    ) -> dict:
        if not approved:
            return {"status": "rejected", "reason": "scan_not_approved", "findings": []}
        if shutil.which(self.binary) is None and not (
            os.path.isfile(self.binary) and os.access(self.binary, os.X_OK)
        ):
            return {"status": "failed", "reason": "binary_missing", "findings": []}
        if not self.validate_scope(target):
            return {"status": "rejected", "reason": "target_out_of_scope", "findings": []}

        command = [self.binary, "-u", target, "-jsonl", "-silent", "-timeout", "10"]
        for template_id in template_ids:
            if not re.fullmatch(r"[A-Za-z0-9._-]+", template_id):
                return {"status": "rejected", "reason": "invalid_template_id", "findings": []}
            command.extend(["-tags", template_id])

        try:
            with self._process_lock:
                if job_id is not None and job_id in self._cancel_requested:
                    self._cancel_requested.discard(job_id)
                    return {"status": "cancelled", "reason": "cancelled", "findings": []}
                if job_id is not None and job_id in self._processes:
                    return {"status": "failed", "reason": "duplicate_execution", "findings": []}
                process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
                if job_id is not None:
                    self._processes[job_id] = process
            try:
                stdout, stderr = process.communicate(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                self._terminate_process(process)
                process.communicate()
                if self._finish_process(job_id):
                    return {"status": "cancelled", "reason": "cancelled", "findings": []}
                return {"status": "failed", "reason": "timeout", "findings": []}
        except (OSError, ValueError):
            self._finish_process(job_id)
            return {"status": "failed", "reason": "scanner_error", "findings": []}
        cancelled = self._finish_process(job_id)
        if cancelled:
            return {"status": "cancelled", "reason": "cancelled", "findings": []}
        if len(stdout.encode("utf-8", "replace")) > self.max_output_bytes:
            return {"status": "failed", "reason": "output_limit", "findings": []}
        if process.returncode != 0:
            return {
                "status": "failed",
                "reason": "scanner_error",
                "findings": [],
                "error": stderr[:2000],
            }
        findings = []
        for line in stdout.splitlines():
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            findings.append(self.normalize_result(payload))
        return {"status": "completed", "reason": "ok", "findings": findings}

    def normalize_result(self, payload: dict) -> dict:
        info = payload.get("info", {})
        if not isinstance(info, dict):
            info = {}
        severity = normalize_severity(str(info.get("severity") or "unknown"))
        return {
            "title": str(info.get("name") or "Nuclei finding"),
            "severity": severity,
            "source": "nuclei",
            "source_identifier": str(payload.get("template-id") or "unknown"),
            "asset_identifier": str(payload.get("host") or "unknown"),
        }
