"""
Minimal async SaltProject (salt-api / rest_cherrypy) client using httpx.
"""

import asyncio
import logging
import time
from typing import Any

import httpx

log = logging.getLogger("salt_api")

# Functions safe to retry automatically if a ReadTimeout occurs mid-call
IDEMPOTENT_FUNCTIONS = {
    "test.ping",
    "saltutil.running",
    "service.status",
    "service.get_enabled",
    "service.get_disabled",
    "service.get_all",
    "jobs.lookup_jid",
    "jobs.active",
    "jobs.list_job",
}


class SaltError(Exception):
    """Raised when salt-api returns an HTTP, auth, or execution error."""


class SaltAPI:
    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        eauth: str = "pam",
        verify_ssl: bool = True,
        timeout: float = 60.0,
        connect_timeout: float = 5.0,
        max_retries: int = 2,
    ):
        self.base_url = url.rstrip("/")
        self.user = user
        self.password = password
        self.eauth = eauth
        self.max_retries = max(0, max_retries)
        self._token: str | None = None
        self._token_expire: float = 0.0
        self._auth_lock = asyncio.Lock()

        http_timeout = httpx.Timeout(
            connect=connect_timeout,
            read=timeout,
            write=10.0,
            pool=5.0,
        )
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            verify=verify_ssl,
            timeout=http_timeout,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def _login(self) -> str:
        """Authenticate against /login and cache the X-Auth-Token."""
        try:
            resp = await self._client.post(
                "/login",
                json={
                    "username": self.user,
                    "password": self.password,
                    "eauth": self.eauth,
                },
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise SaltError(
                f"Cannot reach salt-api at {self.base_url}: {type(exc).__name__}"
            ) from None

        if resp.status_code == 401:
            raise SaltError(
                "Salt authentication failed (check SALT_USER / SALT_PASSWORD / SALT_EAUTH)."
            )
        if resp.is_error:
            raise SaltError(f"Salt login HTTP {resp.status_code}: {resp.text[:200]}")

        data = resp.json()
        perms = (data.get("return") or [{}])[0]
        token = perms.get("token")
        if not token:
            raise SaltError("Salt login succeeded but returned no token.")

        self._token = token
        # Refresh 60s before server-side expiration (default eauth token lifetime is 12h)
        expire = float(perms.get("expire") or (time.time() + 3600))
        self._token_expire = expire - 60.0
        return token

    async def _get_token(self, force_refresh: bool = False) -> str:
        async with self._auth_lock:
            if not force_refresh and self._token and time.time() < self._token_expire:
                return self._token
            return await self._login()

    async def run(
        self,
        fun: str,
        tgt: str = "*",
        arg: list[Any] | None = None,
        kwarg: dict[str, Any] | None = None,
        tgt_type: str = "glob",
        client: str = "local",
        retry: bool | None = None,
    ) -> Any:
        """Execute a lowstate payload against salt-api / with automatic retry on transient timeouts."""
        payload: dict[str, Any] = {
            "client": client,
            "fun": fun,
        }
        if client != "runner":
            payload["tgt"] = tgt
            payload["tgt_type"] = tgt_type
        if arg:
            payload["arg"] = arg
        if kwarg:
            payload["kwarg"] = kwarg

        # Only retry ReadTimeout automatically on idempotent queries unless explicitly forced
        allow_read_retry = (fun in IDEMPOTENT_FUNCTIONS) if retry is None else retry
        attempts = self.max_retries + 1
        force_reauth = False

        for attempt in range(1, attempts + 1):
            token = await self._get_token(force_refresh=force_reauth)
            force_reauth = False

            try:
                resp = await self._client.post(
                    "/",
                    json=[payload],
                    headers={
                        "Accept": "application/json",
                        "X-Auth-Token": token,
                    },
                )
            except httpx.ConnectTimeout:
                if attempt < attempts:
                    backoff = 0.5 * (2 ** (attempt - 1))
                    log.warning(
                        "salt-api connect timeout for %s (attempt %d/%d), retrying in %.1fs",
                        fun,
                        attempt,
                        attempts,
                        backoff,
                    )
                    await asyncio.sleep(backoff)
                    continue
                raise SaltError(
                    f"salt-api connect timeout after {attempts} attempts"
                ) from None
            except (httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                if allow_read_retry and attempt < attempts:
                    backoff = 1.0 * (2 ** (attempt - 1))
                    log.warning(
                        "Transient %s on %s (attempt %d/%d), retrying in %.1fs",
                        type(exc).__name__,
                        fun,
                        attempt,
                        attempts,
                        backoff,
                    )
                    await asyncio.sleep(backoff)
                    continue
                raise SaltError(
                    f"salt-api timed out waiting for {fun} ({type(exc).__name__})"
                ) from None
            except httpx.HTTPError as exc:
                raise SaltError(
                    f"Cannot reach salt-api: {type(exc).__name__}: {exc}"
                ) from None

            if resp.status_code == 401 and attempt < attempts:
                log.info("Salt token rejected (401), re-authenticating...")
                force_reauth = True
                continue

            if resp.status_code == 401:
                raise SaltError(
                    "Salt unauthorized (401) — check external_auth ACLs for this function."
                )
            if resp.is_error:
                raise SaltError(f"salt-api HTTP {resp.status_code}: {resp.text[:200]}")

            body = resp.json()
            ret_list = body.get("return")
            if not ret_list:
                return {}
            return ret_list[0]

        raise SaltError(f"salt-api failed executing {fun} after {attempts} attempts")

    async def local(
        self,
        tgt: str,
        fun: str,
        arg: list[Any] | None = None,
        kwarg: dict[str, Any] | None = None,
        tgt_type: str = "glob",
        retry: bool | None = None,
    ) -> dict[str, Any]:
        res = await self.run(
            fun=fun,
            tgt=tgt,
            arg=arg,
            kwarg=kwarg,
            tgt_type=tgt_type,
            client="local",
            retry=retry,
        )
        return res if isinstance(res, dict) else {}

    async def local_async(
        self,
        tgt: str,
        fun: str,
        arg: list[Any] | None = None,
        kwarg: dict[str, Any] | None = None,
        tgt_type: str = "glob",
    ) -> dict[str, Any]:
        res = await self.run(
            fun=fun,
            tgt=tgt,
            arg=arg,
            kwarg=kwarg,
            tgt_type=tgt_type,
            client="local_async",
            retry=False,
        )
        if not isinstance(res, dict) or "jid" not in res:
            raise SaltError(f"Unexpected local_async response: {res!r}")
        return {
            "jid": str(res["jid"]),
            "minions": [str(m) for m in (res.get("minions") or [])],
        }

    async def runner(
        self,
        fun: str,
        arg: list[Any] | None = None,
        kwarg: dict[str, Any] | None = None,
        retry: bool | None = None,
    ) -> Any:
        return await self.run(
            fun=fun, arg=arg, kwarg=kwarg, client="runner", retry=retry
        )
