# Changelog

Versions follow [Semantic Versioning](https://semver.org/) (`<major>.<minor>.<patch>`).

Backward incompatible (breaking) changes will only be introduced in major versions
with advance notice in the **Deprecations** section of releases.

<!--
You should *NOT* be adding new changelog entries to this file,
this file is managed by towncrier.
See `changelog/README.md`.

You *may* edit previous changelogs to fix problems like typo corrections or such.
To add a new changelog entry, please see
`changelog/README.md`
and https://pip.pypa.io/en/latest/development/contributing/#news-entries,
noting that we use the `changelog` directory instead of news,
markdown instead of restructured text and use slightly different categories
from the examples given in that link.
-->

<!-- towncrier release notes start -->

## cr-service v0.9.1 (2026-12-27)

### Bug Fixes

- Traces mask the request's query string the same way as the logs, so credentials in a query and everything under `redact_paths` no longer reach the trace backend.
  A `sig` query parameter is masked in logs and traces. ([#53](https://github.com/climate-resource/cr-service/pull/53))
- Sentry no longer collects query strings or the `referer` header, so credentials in a URL and everything under `redact_paths` stay out of it. ([#54](https://github.com/climate-resource/cr-service/pull/54))


## cr-service v0.9.0 (2026-12-26)

### Features

- An accepted API key is rechecked in the background and served for up to an hour, so requests no longer wait for WorkOS every minute.
  A key revoked while idle works until the recheck started by its next request finishes, and a cached key keeps working for up to an hour of a WorkOS outage.
  `WORKOS_API_KEY_FEATURE_FLAGS=false` skips the feature flag lookup in a service that reads none. ([#52](https://github.com/climate-resource/cr-service/pull/52))

### Bug Fixes

- Sentry no longer collects stack frame variables.
  `WorkOSClient` and the API key verifier refuse a WorkOS API key that cannot be sent as a header, so httpx never quotes it in an error or debug log.
  `WORKOS_API_KEY` drops surrounding whitespace. ([#49](https://github.com/climate-resource/cr-service/pull/49))


## cr-service v0.8.0 (2026-12-08)

### Breaking Changes

- Requires sentry-sdk 3, so `init_sentry` now turns off user details, cookies and request bodies through `data_collection`.
  A `data_collection` passed to `init_sentry` overrides these defaults key by key. ([#42](https://github.com/climate-resource/cr-service/pull/42))

### Improved Documentation

- Documented how to call a service from a terminal or a coding agent with a bookshelf CLI token. ([#43](https://github.com/climate-resource/cr-service/pull/43))

### Trivial/Internal Changes

- [#24](https://github.com/climate-resource/cr-service/pull/24)


## cr-service v0.7.1 (2026-12-07)

### Bug Fixes

- Answers `HEAD` on `/livez` and `/readyz` instead of letting a root static mount return 200.
  `/readyz` now names only the exception class of a failing check in its 503 body, so messages no longer leak.
  Accepts an upstream `X-Request-Id` or `X-Amzn-Trace-Id` only when it is 1 to 128 characters of letters, digits and `-_.:=;/+`.
  Anything else is replaced with a fresh id. ([#45](https://github.com/climate-resource/cr-service/pull/45))

### Improved Documentation

- Publishes the WorkOS service contract under `docs/playbook/` so the playbook renders it beside the code. ([#40](https://github.com/climate-resource/cr-service/pull/40))


## cr-service v0.7.0 (2026-10-26)

### Bug Fixes

- `/livez` now answers on the event loop and sync readiness checks run on their own threads, so slow sync routes holding the request thread pool no longer make the probes time out. ([#31](https://github.com/climate-resource/cr-service/pull/31))


## cr-service v0.6.0 (2026-10-12)

### Breaking Changes

- Requires FastAPI 0.142 or later, and renames `cr_service.tracing.instrument_app(app, service)` to `install_provider(service)`.
  Trace attributes follow the current semantic conventions, such as `http.response.status_code` in place of `http.status_code`.
  `OTEL_TRACES_SAMPLER` is no longer read. ([#22](https://github.com/climate-resource/cr-service/pull/22))

### Features

- Traces requests with FastAPI's native telemetry in place of `opentelemetry-instrumentation-fastapi`,
  adding spans for dependency resolution, the endpoint, serialisation and background tasks.
  Every log line inside a request now carries `trace_id` and `span_id`. ([#22](https://github.com/climate-resource/cr-service/pull/22))

### Bug Fixes

- Traces SQLAlchemy 2.1 statements with `instrument_sqlalchemy`, which the instrumentor's version cap had silently skipped. ([#22](https://github.com/climate-resource/cr-service/pull/22))

### Improved Documentation

- Links the infrastructure playbook for WorkOS URLs, secrets, deploy configuration and observability,
  documents the tracing and profiling variables and the wide event fields,
  and removes the migration guide now that every templated service uses cr-service. ([#17](https://github.com/climate-resource/cr-service/pull/17))

### Trivial/Internal Changes

- [#16](https://github.com/climate-resource/cr-service/pull/16)


## cr-service v0.5.2 (2026-10-02)

### Bug Fixes

- Applies `WORKOS_REQUIRED_FEATURE_FLAG` to organisation API keys, which previously passed it as machines. ([#13](https://github.com/climate-resource/cr-service/pull/13))


## cr-service v0.5.1 (2026-10-01)

### Features

- Shares one JWKS cache per JWKS URL and one API key verifier per `WORKOS_API_KEY` across every `build_authenticator` call in a process.
  `cr_service.auth.clear_auth_caches()` resets them for tests. ([#12](https://github.com/climate-resource/cr-service/pull/12))


## cr-service v0.5.0 (2026-09-30)

### Breaking Changes

- Enforces authorisation in shadow mode.
  With `AUTH_ENFORCE=false` only authentication failures let the caller through as anonymous.
  A missing permission or feature flag, a disallowed organisation or a failed request check now answers 403.
  Refuses trust profiles that share an issuer with `AuthConfigurationError`. ([#11](https://github.com/climate-resource/cr-service/pull/11))

### Features

- Exports `install_auth`, which installs auth without the rest of `setup`.
  Adds `AuthConfig.authenticator_dependency`, a FastAPI dependency that builds the authenticator for each request and can wrap `base_authenticator`.
  Adds `AuthConfig.has_permission`, which decides what `require_permission` accepts.
  Adds `AuthConfig.request_checks`, which can refuse any authenticated request and run again whenever the cached caller is reused.
  Adds the `agent` principal kind and `Principal.delegated_user_id`.
  Adds the `none` credential, which records an attempt as `skipped` even when a service wraps `LocalAuthenticator`.
  Sets `request.state.auth_outcome`.
  Allows `AuthConfig.resource_metadata_url` to be a callable that builds the URL from the request. ([#11](https://github.com/climate-resource/cr-service/pull/11))


## cr-service v0.4.0 (2026-09-30)

### Features

- Accepts WorkOS API keys owned by a user or an organisation as bearer tokens, behind `WORKOS_ACCEPT_API_KEYS`. ([#10](https://github.com/climate-resource/cr-service/pull/10))


## cr-service v0.3.1 (2026-09-28)

### Bug Fixes

- Names the OpenAPI security scheme `HTTPBearer` with the description "Access token", so the schema no longer names the identity provider. ([#9](https://github.com/climate-resource/cr-service/pull/9))


## cr-service v0.3.0 (2026-09-28)

### Features

- Adds `WORKOS_ACCEPT_BOOKSHELF_TOKENS`, which accepts user tokens from the `bookshelf` CLI,
  so `$(bookshelf auth token)` works as a bearer token.
  Adds `AUTH_PROVIDER=fake`, which returns the local identity only for `AUTH_FAKE_TOKEN`.
  Adds `AUTH_LOCAL_ROLES`, the roles of the local identity.
  Adds `AUTH_ALLOW_PRODUCTION_SHADOW`, which allows `AUTH_ENFORCE=false` in production. ([#5](https://github.com/climate-resource/cr-service/pull/5))
- Adds the `x-auth-status` response header, which is `pass`, `fail` or `skipped`. ([#6](https://github.com/climate-resource/cr-service/pull/6))
- Adds `WORKOS_MACHINE_CLIENT_ORGANIZATIONS`, which binds machine clients to the organisations they may act for.
  Refuses machine tokens without an `org_id`.
  Adds `WORKOS_REQUIRE_EMAIL`, which refuses user tokens without an email.
  Adds `try_authenticate`, which returns the caller or `None` without refusing the request.
  Redacts token-like query parameters on the wide event. ([#7](https://github.com/climate-resource/cr-service/pull/7))
- Masks log fields whose names look like credentials, plus names listed in `LOG_REDACT_KEYS`.
  Adds `redact_paths` to `setup`, which logs those routes without their query or referer.
  Logs the wide event at `error` for any 5xx response, not only when the route raised. ([#8](https://github.com/climate-resource/cr-service/pull/8))


## cr-service v0.2.0 (2026-09-28)

### Trivial/Internal Changes

- [#4](https://github.com/climate-resource/cr-service/pull/4)


## cr-service v0.1.0 (2026-09-28)

### Features

- Adds WorkOS access-token verification with FastAPI dependencies, baked-in production and staging WorkOS settings, request-scoped log context, the wide-event middleware, Sentry, tracing, metrics, profiling and health probes. ([#1](https://github.com/climate-resource/cr-service/pull/1))
