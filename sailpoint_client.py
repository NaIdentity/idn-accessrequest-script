import json
from typing import Any

import requests

EMAIL_LIKE_ATTRIBUTES = {"email", "mail"}
ACCESS_ENDPOINTS = {
    "ROLE": ("/v3/roles", None),
    "ACCESS_PROFILE": ("/v3/access-profiles", None),
    "ENTITLEMENT": ("/v2026/entitlements", {"X-SailPoint-Experimental": "true"}),
}


class SailPointClient:
    def __init__(self, config: dict[str, Any], verbose: bool = False, http_logger: Any = None) -> None:
        self.base_url = config["base_url"]
        self.headers = {
            "Authorization": f"Bearer {config['token']}",
            "Content-Type": "application/json",
        }
        self.timeout = config["timeout"]
        self.verify_ssl = False
        self.connection_logged = False
        self.verbose = verbose
        self.http_logger = http_logger

    def _log_connection_success(self) -> None:
        if self.verbose and not self.connection_logged:
            print("Successfully established connection to SailPoint.")
            self.connection_logged = True

    def _sanitize_headers(self, headers: dict[str, str]) -> dict[str, str]:
        sanitized = dict(headers)
        if "Authorization" in sanitized:
            sanitized["Authorization"] = "Bearer ***REDACTED***"
        return sanitized

    def _log_http_exchange(
        self,
        method: str,
        url: str,
        request_headers: dict[str, str],
        request_payload: Any,
        response: requests.Response,
    ) -> None:
        if not self.http_logger:
            return

        log_lines = [
            f"{method} {url}",
            f"Request headers: {json.dumps(self._sanitize_headers(request_headers), default=str)}",
        ]

        if request_payload is not None:
            log_lines.append(f"Request body: {json.dumps(request_payload, default=str)}")

        log_lines.append(f"Response status: {response.status_code}")
        log_lines.append(f"Response headers: {json.dumps(dict(response.headers), default=str)}")

        try:
            response_body = response.json()
        except ValueError:
            response_body = response.text

        log_lines.append(f"Response body: {json.dumps(response_body, default=str)}")
        self.http_logger.debug("\n".join(log_lines))

    def _request(
        self,
        method: str,
        endpoint: str,
        params: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> requests.Response:
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)

        response = requests.request(
            method,
            f"{self.base_url}{endpoint}",
            headers=headers,
            params=params,
            json=payload,
            timeout=self.timeout,
            verify=self.verify_ssl,
        )
        self._log_http_exchange(method, response.url, headers, payload, response)
        response.raise_for_status()
        self._log_connection_success()
        return response

    def _get(
        self,
        endpoint: str,
        params: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        response = self._request("GET", endpoint, params=params, extra_headers=extra_headers)
        return response.json()

    def _post(self, endpoint: str, payload: dict[str, Any]) -> Any:
        response = self._request("POST", endpoint, payload=payload)
        return response.json()

    def _extract_items(self, response_json: Any) -> list[Any]:
        if isinstance(response_json, list):
            return response_json

        if not isinstance(response_json, dict):
            return []

        hits = response_json.get("hits", [])
        if isinstance(hits, dict):
            nested_hits = hits.get("hits", [])
            return nested_hits if isinstance(nested_hits, list) else []
        if isinstance(hits, list):
            return hits

        items = response_json.get("items", [])
        if isinstance(items, list):
            return items

        return []

    def _search_identity_hits(self, value: str, attribute: str) -> list[Any]:
        payload = {
            "indices": ["identities"],
            "query": {
                "query": f'{attribute}:"{value}"',
            },
        }
        response = self._request("POST", "/v3/search", payload=payload)
        return self._extract_items(response.json())

    def search_identity(self, value: str, attribute: str) -> str:
        candidates = [value]
        if attribute in EMAIL_LIKE_ATTRIBUTES:
            lowered = value.lower()
            if lowered not in candidates:
                candidates.append(lowered)

        data: list[Any] = []
        for candidate in candidates:
            data = self._search_identity_hits(candidate, attribute)
            if data:
                break

        if len(data) == 0:
            raise Exception(f"No identity found for {value}")
        if len(data) > 1:
            raise Exception(f"Multiple identities found for {value}")

        item = data[0]
        source = item.get("_source", item) if isinstance(item, dict) else {}
        identity_id = source.get("id")
        if not identity_id:
            raise Exception(f"Identity found for {value} but id was missing in response")
        return str(identity_id)

    def search_access(self, access_type: str, name: str) -> str:
        endpoint, extra_headers = ACCESS_ENDPOINTS[access_type]
        params = {"filters": f'name eq "{name}"'}

        response = self._get(endpoint, params=params, extra_headers=extra_headers)
        items = self._extract_items(response)

        if len(items) == 0:
            raise Exception(f"No {access_type} found for {name}")
        if len(items) > 1:
            raise Exception(f"Multiple {access_type} found for {name}")

        return str(items[0]["id"])

    def submit_request(self, payload: dict[str, Any]) -> Any:
        return self._post("/v3/access-requests", payload)
