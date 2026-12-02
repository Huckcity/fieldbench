"""Typed zero-dependency REST client for Fieldbench Team Trace Hub (`fb-hub`)."""

from __future__ import annotations

import base64
import json
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .client import FieldbenchError
from .models import AssertionSuiteReport

UrlOpener = Callable[..., Any]


class FieldbenchHubClient:
    """HTTP/JSON client for a running `fieldbench serve` (`fb-hub`) instance.

    Uses only Python's standard library (`urllib.request`).
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        token: str | None = None,
        timeout_s: float = 30.0,
        opener: UrlOpener | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_s = timeout_s
        self._opener = opener or urlopen

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "fieldbench-python-sdk/0.2.1",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.timeout_s) as resp:
                raw = resp.read().decode("utf-8")
                if not raw.strip():
                    return {}
                return json.loads(raw)
        except HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            detail = err_body or exc.reason
            raise FieldbenchError(
                f"Hub {method} {path} failed with HTTP {exc.code}: {detail}",
                status_code=exc.code,
                stderr=err_body,
            ) from exc
        except URLError as exc:
            raise FieldbenchError(
                f"Hub connection failed for {method} {url}: {exc.reason}",
            ) from exc
        except json.JSONDecodeError as exc:
            raise FieldbenchError(
                f"Hub returned invalid JSON for {method} {path}: {exc}",
            ) from exc

    def health(self) -> dict[str, Any]:
        """Check Hub liveness and version via `GET /api/v1/health`."""
        return dict(self._request_json("GET", "/api/v1/health"))

    def login(self, email: str, password: str) -> dict[str, Any]:
        """Authenticate against `POST /api/v1/auth/login` and store the returned bearer token."""
        res = dict(
            self._request_json(
                "POST",
                "/api/v1/auth/login",
                body={"email": email, "password": password},
            )
        )
        token = res.get("token") or res.get("access_token")
        if isinstance(token, str) and token:
            self.token = token
        return res

    def create_project(self, name: str, *, description: str = "") -> dict[str, Any]:
        """Create a team project via `POST /api/v1/projects`."""
        return dict(
            self._request_json(
                "POST",
                "/api/v1/projects",
                body={"name": name, "description": description},
            )
        )

    def upload_schema(
        self,
        project_id: str,
        filename: str,
        content: str | bytes,
    ) -> dict[str, Any]:
        """Upload a bus database (DBC/KCD/SYM/ARXML/LDF/ODX) to a Hub project."""
        text = content.decode("utf-8") if isinstance(content, (bytes, bytearray)) else str(content)
        pid = quote(project_id, safe="")
        return dict(
            self._request_json(
                "POST",
                f"/api/v1/projects/{pid}/schemas",
                body={"filename": filename, "content": text},
            )
        )

    def upload_trace(
        self,
        project_id: str,
        filename: str,
        content: bytes,
        *,
        schema_id: str | None = None,
    ) -> dict[str, Any]:
        """Upload a binary or ASCII trace log (ASC/BLF/MF4/TRC/Candump/PCAPNG) to a Hub project."""
        pid = quote(project_id, safe="")
        payload: dict[str, Any] = {
            "filename": filename,
            "content_base64": base64.b64encode(bytes(content)).decode("ascii"),
        }
        if schema_id is not None:
            payload["schema_id"] = schema_id
        return dict(self._request_json("POST", f"/api/v1/projects/{pid}/traces", body=payload))

    def run_assert(
        self,
        project_id: str,
        trace_id: str,
        suite_fbt: str,
        *,
        schema_id: str | None = None,
        dt_ms: float | None = None,
    ) -> AssertionSuiteReport:
        """Execute an `.fbt` STL assertion suite on a Hub-hosted trace."""
        pid = quote(project_id, safe="")
        payload: dict[str, Any] = {
            "trace_id": trace_id,
            "suite_fbt": suite_fbt,
        }
        if schema_id is not None:
            payload["schema_id"] = schema_id
        if dt_ms is not None:
            payload["dt_ms"] = dt_ms
        res = self._request_json("POST", f"/api/v1/projects/{pid}/assert", body=payload)
        report_data = res.get("report", res) if isinstance(res, Mapping) else res
        return AssertionSuiteReport.from_dict(report_data)

    def get_share(self, share_token: str) -> dict[str, Any]:
        """Resolve a read-only shared trace or assertion compliance permalink."""
        tok = quote(share_token, safe="")
        return dict(self._request_json("GET", f"/api/v1/shares/{tok}"))
