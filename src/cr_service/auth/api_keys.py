"""Verification of WorkOS API keys."""

import asyncio
import dataclasses
import datetime
import hashlib
import logging
import time
import typing
from collections.abc import Callable, Mapping

import httpx

from cr_service.auth.errors import AuthenticationError, AuthUnavailableError
from cr_service.auth.principal import Principal
from cr_service.auth.workos_api import WORKOS_API_BASE_URL, JSONObject, WorkOSClient, check_api_key

logger = logging.getLogger(__name__)

API_KEY_PREFIX = "sk_"


def _str(data: Mapping[str, typing.Any], name: str) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"WorkOS returned an API key without {name}")
    return value


def _optional_str(data: Mapping[str, typing.Any], name: str) -> str | None:
    value = data.get(name)
    return value if isinstance(value, str) and value.strip() else None


def _expired(expires_at: object) -> bool:
    if expires_at is None:
        return False
    if not isinstance(expires_at, str):
        raise TypeError("WorkOS returned a malformed expires_at")
    expiry = datetime.datetime.fromisoformat(expires_at)
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=datetime.UTC)
    return expiry <= datetime.datetime.now(datetime.UTC)


def _str_set(value: object, name: str) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"WorkOS returned malformed {name}")
    return frozenset(item.strip() for item in value if item.strip())


def _is_outage(exc: Exception) -> bool:
    """Whether WorkOS could not answer, rather than answering with a refusal."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.is_server_error or exc.response.status_code == httpx.codes.TOO_MANY_REQUESTS
    return isinstance(exc, httpx.TransportError)


@dataclasses.dataclass(slots=True)
class _CachedKey:
    principal: Principal
    checked_at: float
    """When WorkOS last accepted the key."""
    attempted_at: float
    """When a check last started or succeeded, which spaces out retries while WorkOS is down."""


class ApiKeyVerifier:
    """Resolves WorkOS API keys through the WorkOS API, caching each accepted key.

    A cached key is checked again in the background once ``ttl`` seconds have passed,
    so only a key's first request, or one after ``max_age`` seconds, waits for WorkOS.

    A user's key acts as that user in the organisation it was created in.
    An organisation's key is a machine principal of that organisation, identified by the key id.
    Either carries the key's permissions and the organisation's feature flags, but no role.
    Refused keys are not cached, so a revoked key stops working once a recheck finishes.

    Parameters
    ----------
    workos_api_key
        Management API key the validations are made with.
    require_email
        Refuse a user's key when the user has no email.
    feature_flags
        Look up the organisation's feature flags, which costs another WorkOS request.
        Without them the principal has none.
    ttl
        Seconds before a cached key is checked again.
    max_age
        Seconds since its last successful check that a key may be served for, even while WorkOS is down.
    """

    def __init__(  # noqa: PLR0913
        self,
        workos_api_key: str,
        *,
        require_email: bool = False,
        feature_flags: bool = True,
        ttl: float = 60.0,
        max_age: float = 3600.0,
        max_entries: int = 1024,
        base_url: str = WORKOS_API_BASE_URL,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._workos_api_key = check_api_key(workos_api_key)
        self._require_email = require_email
        self._look_up_feature_flags = feature_flags
        self._ttl = ttl
        self._max_age = max_age
        self._max_entries = max_entries
        self._base_url = base_url
        self._timeout = timeout
        self._transport = transport
        self._clock = clock
        # Keyed by the SHA-256 of the key, so no key is held in memory.
        self._cache: dict[str, _CachedKey] = {}
        # Only unfinished tasks, because a task keeps the context of its request, and so the key, in memory.
        self._rechecks: dict[str, asyncio.Task[None]] = {}

    @staticmethod
    def recognises(token: str) -> bool:
        """Whether ``token`` looks like a WorkOS API key rather than a JWT."""
        return token.startswith(API_KEY_PREFIX)

    async def verify(self, token: str) -> Principal:
        """Return the caller behind ``token``, raising :class:`AuthenticationError` if the key is not live."""
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self._clock()
        cached = self._cache.pop(digest, None)
        if (
            cached is not None
            and now - cached.checked_at < self._max_age
            and not _expired(cached.principal.claims.get("expires_at"))
        ):
            # Back in at the end, so the longest idle key is evicted first.
            self._cache[digest] = cached
            if now - cached.attempted_at >= self._ttl and digest not in self._rechecks:
                cached.attempted_at = now
                task = asyncio.create_task(self._recheck(token, digest, cached))
                self._rechecks[digest] = task
                task.add_done_callback(lambda _: self._rechecks.pop(digest))
            return cached.principal

        try:
            principal = await self._validate(token)
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            raise AuthUnavailableError("Unable to validate the API key") from exc

        while len(self._cache) >= self._max_entries:
            del self._cache[next(iter(self._cache))]
        checked_at = self._clock()
        self._cache[digest] = _CachedKey(principal, checked_at=checked_at, attempted_at=checked_at)
        return principal

    async def _recheck(self, token: str, digest: str, cached: _CachedKey) -> None:
        try:
            principal = await self._validate(token)
        except Exception as exc:
            if _is_outage(exc):
                logger.warning("API key recheck failed, serving the cached key")
                return
            # The next request asks WorkOS itself and reports the refusal or error.
            if self._cache.get(digest) is cached:
                del self._cache[digest]
            return
        cached.principal = principal
        cached.checked_at = cached.attempted_at = self._clock()

    async def _validate(self, token: str) -> Principal:
        async with WorkOSClient(
            self._workos_api_key,
            base_url=self._base_url,
            timeout=self._timeout,
            transport=self._transport,
        ) as client:
            api_key = await client.validate_api_key(token)
            if api_key is None:
                raise AuthenticationError("API key is invalid, expired or revoked")
            return await self._principal(client, api_key)

    async def _principal(self, client: WorkOSClient, api_key: JSONObject) -> Principal:
        key_id = _str(api_key, "id")
        if _expired(api_key.get("expires_at")):
            raise AuthenticationError("API key has expired")
        owner = api_key.get("owner")
        if not isinstance(owner, dict):
            raise TypeError("WorkOS returned an API key without an owner")
        permissions = _str_set(api_key.get("permissions"), "permissions")

        owner_type = owner.get("type")
        if owner_type == "organization":
            organization_id = _str(owner, "id")
            return Principal(
                kind="machine",
                id=key_id,
                organization_id=organization_id,
                permissions=permissions,
                feature_flags=await self._feature_flags(client, organization_id),
                credential="api_key",
                token_id=key_id,
                claims=api_key,
            )
        if owner_type != "user":
            raise AuthenticationError("API key has an unsupported owner")

        user_id = _str(owner, "id")
        organization_id = _str(owner, "organization_id")
        user = await client.get_user(user_id)
        email = _optional_str(user, "email")
        if self._require_email and email is None:
            raise AuthenticationError("API key belongs to a user with no email")
        return Principal(
            kind="user",
            id=user_id,
            organization_id=organization_id,
            permissions=permissions,
            feature_flags=await self._feature_flags(client, organization_id),
            email=email,
            email_verified=user.get("email_verified") is True,
            first_name=_optional_str(user, "first_name"),
            last_name=_optional_str(user, "last_name"),
            credential="api_key",
            token_id=key_id,
            claims=api_key,
        )

    async def _feature_flags(self, client: WorkOSClient, organization_id: str) -> frozenset[str]:
        if not self._look_up_feature_flags:
            return frozenset()
        return frozenset(
            [
                slug
                async for flag in client.list_organization_feature_flags(organization_id)
                if (slug := _optional_str(flag, "slug"))
            ]
        )
