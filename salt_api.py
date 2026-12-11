import asyncio
import logging
import time

import httpx

log = logging.getLogger("salt_api")


class SaltError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class SaltAPI:
    """Minimal async client for the SaltProject salt-api (rest_cherrypy) interface."""

    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        eauth: str = "pam",
        verify_ssl: bool = True,
        timeout: float = 60.0,
    ):
        self._url = url.rstrip("/")
        self._user = user
        self._password = password
        self._eauth = eauth
        self._token: str | None = None
        self._token_expire: float = 0.0
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            timeout=timeout,
            verify=verify_ssl,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    async def close(self) -> None:
        if self._token is not None:
            try:
                await self._client.post(
                    f"{self._url}/logout",
                    headers={"X-Auth-Token": self._token},
                )
            except httpx.HTTPError:
                pass
            self._token = None
            self._token_expire = 0.0
        await self._client.aclose()

    async def _login(self) -> None:
        try:
            resp = await self._client.post(
                f"{self._url}/login",
                json={
                    "username": self._user,
                    "password": self._password,
                    "eauth": self._eauth,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            entry = (data.get("return") or [{}])[0]
            token = entry.get("token")
            if not token:
                raise SaltError("salt-api /login succeeded but returned no token.")
            self._token = token
            # Refresh 60s early to avoid mid-request expiry
            self._token_expire = float(entry.get("expire") or 0) - 60.0
        except httpx.HTTPStatusError as exc:
            raise SaltError(
                f"Salt login failed ({exc.response.status_code}): {exc.response.text}",
                exc.response.status_code,
            ) from None
        except httpx.HTTPError as exc:
            raise SaltError(f"Cannot reach salt-api: {exc!r}") from None
        except ValueError as exc:
            raise SaltError(f"Invalid JSON from salt-api login: {exc}") from None

    async def _ensure_token(self) -> str:
        async with self._lock:
            if self._token is None or (
                self._token_expire > 0 and time.time() >= self._token_expire
            ):
                await self._login()
            assert self._token is not None
            return self._token

    async def run(
        self,
        fun: str,
        tgt: str | list[str] = "*",
        arg: list | None = None,
        kwarg: dict | None = None,
        tgt_type: str = "glob",
        client: str = "local",
    ) -> object:
        """Execute a Salt lowstate command and return the unpacked 'return' payload."""
        lowstate: dict = {
            "client": client,
            "fun": fun,
        }
        if client.startswith("local"):
            lowstate["tgt"] = tgt
            lowstate["tgt_type"] = tgt_type
        if client == "local":
            lowstate["timeout"] = int(self._client.timeout.read or 60)
        if arg:
            lowstate["arg"] = arg
        if kwarg:
            lowstate["kwarg"] = kwarg

        for attempt in range(2):
            token = await self._ensure_token()
            try:
                resp = await self._client.post(
                    f"{self._url}/",
                    json=[lowstate],
                    headers={"X-Auth-Token": token},
                )
                if resp.status_code == 401 and attempt == 0:
                    async with self._lock:
                        if self._token == token:
                            self._token = None
                    continue
                resp.raise_for_status()
                data = resp.json()
                returns = data.get("return") or []
                return returns[0] if returns else {}
            except httpx.HTTPStatusError as exc:
                raise SaltError(
                    f"Salt API HTTP {exc.response.status_code}: {exc.response.text}",
                    exc.response.status_code,
                ) from None
            except httpx.HTTPError as exc:
                raise SaltError(f"Cannot reach salt-api: {exc!r}") from None
            except ValueError as exc:
                raise SaltError(f"Invalid JSON from salt-api: {exc}") from None

        raise SaltError("Salt API authentication retry exhausted.")

    async def local(
        self,
        tgt: str | list[str],
        fun: str,
        arg: list | None = None,
        kwarg: dict | None = None,
        tgt_type: str = "glob",
    ) -> dict:
        """Convenience wrapper for synchronous LocalClient execution modules."""
        res = await self.run(
            fun=fun, tgt=tgt, arg=arg, kwarg=kwarg, tgt_type=tgt_type, client="local"
        )
        return res if isinstance(res, dict) else {"raw": res}

    async def local_async(
        self,
        tgt: str | list[str],
        fun: str,
        arg: list | None = None,
        kwarg: dict | None = None,
        tgt_type: str = "glob",
    ) -> dict:
        """Submit an asynchronous LocalClient job and return {'jid': ..., 'minions': [...]}."""
        res = await self.run(
            fun=fun,
            tgt=tgt,
            arg=arg,
            kwarg=kwarg,
            tgt_type=tgt_type,
            client="local_async",
        )
        if not isinstance(res, dict) or "jid" not in res:
            raise SaltError(f"Unexpected local_async response: {res}")
        return {
            "jid": str(res["jid"]),
            "minions": list(res.get("minions") or []),
        }

    async def runner(self, fun: str, kwarg: dict | None = None) -> object:
        """Convenience wrapper for Salt runner modules (e.g., jobs.lookup_jid)."""
        return await self.run(fun=fun, kwarg=kwarg, client="runner")