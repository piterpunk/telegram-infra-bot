import asyncio
import logging

import httpx

log = logging.getLogger("zabbix")


class ZabbixError(RuntimeError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


class ZabbixAPI:
    """Minimal async client for the Zabbix 8.0 JSON-RPC API."""

    def __init__(self, url: str, user: str, password: str, timeout: float = 15.0):
        self._url = url.rstrip("/") + "/api_jsonrpc.php"
        self._user = user
        self._password = password
        self._token: str | None = None
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            timeout=timeout, headers={"Content-Type": "application/json-rpc"}
        )

    async def close(self) -> None:
        if self._token is not None:
            try:
                await self._post(
                    {"jsonrpc": "2.0", "method": "user.logout", "params": [], "id": 1},
                    headers={"Authorization": f"Bearer {self._token}"},
                )
            except (httpx.HTTPError, ZabbixError):
                pass
            self._token = None
        await self._client.aclose()

    async def _post(self, payload: dict, headers: dict | None = None) -> object:
        resp = await self._client.post(self._url, json=payload, headers=headers)
        resp.raise_for_status()
        try:
            data = resp.json()
        except ValueError as exc:
            raise ZabbixError(f"Invalid JSON from Zabbix: {exc}") from None
        if "error" in data:
            err = data["error"]
            raise ZabbixError(
                f"{err.get('message')} (code {err.get('code')})", err.get("code")
            )
        return data.get("result")

    async def call(self, method: str, params: dict | list | None = None) -> object:
        async with self._lock:
            try:
                if self._token is None:
                    self._token = await self._post(
                        {
                            "jsonrpc": "2.0",
                            "method": "user.login",
                            "params": {
                                "username": self._user,
                                "password": self._password,
                            },
                            "id": 1,
                        }
                    )
                payload = {
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": params if params is not None else {},
                    "id": 1,
                }
                return await self._post(
                    payload, headers={"Authorization": f"Bearer {self._token}"}
                )
            except httpx.HTTPError as exc:
                self._token = None
                raise ZabbixError(f"Cannot reach Zabbix: {exc}") from None
            except ZabbixError:
                self._token = None
                raise
