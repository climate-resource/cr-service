"""Sentry SDK initialisation for error monitoring."""

import logging
import os
from typing import TYPE_CHECKING, Any

import sentry_sdk

from cr_service.info import ServiceInfo
from cr_service.settings import ServiceSettings

if TYPE_CHECKING:
    from sentry_sdk._types import DataCollectionUserOptions

logger = logging.getLogger(__name__)

# Sentry collects user details, cookies and request bodies unless told not to.
# Frame variables are sent unfiltered, so a credential held in any local would reach Sentry.
# Its query string filter misses OAuth codes and the referer, and the access log has both, masked.
_DATA_COLLECTION: "DataCollectionUserOptions" = {
    "user_info": False,
    "cookies": {"mode": "off"},
    "http_bodies": [],
    "http_headers": {"request": {"mode": "denylist", "terms": ["referer"]}},
    "url_query_params": {"mode": "off"},
    "stack_frame_variables": False,
}


def init_sentry(settings: ServiceSettings, service: ServiceInfo, **options: Any) -> bool:
    """Initialise Sentry when ``SENTRY_DSN`` is set, returning whether it was.

    ``options`` are passed to ``sentry_sdk.init``, for hooks such as ``before_send``.
    User details, cookies, request bodies, query strings, the referer and stack frame variables stay off,
    so the only user detail Sentry sees is the id the auth hooks attach.
    A ``data_collection`` option overrides these key by key.
    """
    if not settings.sentry_dsn:
        return False

    data_collection: DataCollectionUserOptions = {**_DATA_COLLECTION, **options.pop("data_collection", {})}
    release = os.environ.get("SENTRY_RELEASE") or f"{service.name}@{service.version}"
    sentry_sdk.init(
        dsn=settings.sentry_dsn,
        environment=settings.environment,
        release=release,
        traces_sample_rate=settings.sentry_traces_sample_rate,
        data_collection=data_collection,
        **options,
    )
    logger.info(
        "Sentry initialised",
        extra={"sentry_release": release, "traces_sample_rate": settings.sentry_traces_sample_rate},
    )
    return True
