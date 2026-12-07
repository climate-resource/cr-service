import logging

import fastapi
import pydantic
import pytest
from fastapi.testclient import TestClient

from cr_service import bind
from tests.conftest import build_app, make_settings


@pytest.fixture
def app():
    app = build_app(make_settings(), auth=None)

    @app.get("/hello")
    def hello() -> dict[str, str]:
        logging.getLogger("svc").info("inside")
        bind(thing_id="t1")
        return {"hello": "world"}

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("boom")

    class Body(pydantic.BaseModel):
        count: int

    @app.post("/items")
    def items(body: Body) -> Body:
        return body

    @app.get("/root")
    def root(request: fastapi.Request) -> dict[str, str]:
        return {"root_path": request.scope.get("root_path", "")}

    return app


def test_correlation_headers(app):
    response = TestClient(app).get("/hello")
    assert len(response.headers["x-request-id"]) == 32
    assert float(response.headers["x-process-time"]) >= 0


def test_reuses_upstream_request_id(app):
    response = TestClient(app).get("/hello", headers={"x-request-id": "upstream"})
    assert response.headers["x-request-id"] == "upstream"


@pytest.mark.parametrize(
    "header",
    ["<script>", "has space", "caf\u00e9", "a" * 129, "id\\x", "a,b"],
)
def test_replaces_malformed_upstream_request_id(app, header):
    response = TestClient(app).get("/hello", headers={"x-request-id": header.encode("utf-8")})
    assert response.headers["x-request-id"] != header
    assert len(response.headers["x-request-id"]) == 32


@pytest.mark.parametrize(
    "header",
    [
        "a" * 128,
        "123e4567-e89b-12d3-a456-426614174000",
        "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8",
    ],
)
def test_keeps_well_formed_upstream_request_id(app, header):
    response = TestClient(app).get("/hello", headers={"x-request-id": header})
    assert response.headers["x-request-id"] == header


def test_reuses_amzn_trace_id(app):
    header = "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1"
    response = TestClient(app).get("/hello", headers={"x-amzn-trace-id": header})
    assert response.headers["x-request-id"] == header


def test_wide_event(app, access_records, caplog):
    TestClient(app).get(
        "/hello?x=1&access_token=secret&Code=abc",
        headers={
            "x-request-id": "req-1",
            "x-forwarded-for": "1.2.3.4, 10.0.0.1",
            "referer": "https://portal.example/cb?code=abc&page=2",
        },
    )
    event = access_records()[-1]
    assert event.msg == "http_request"
    assert event.request_id == "req-1"
    assert event.method == "GET"
    assert event.path == "/hello"
    assert event.referer == "https://portal.example/cb?code=[redacted]&page=2"
    assert event.query == {"x": "1", "access_token": "[redacted]", "Code": "[redacted]"}
    assert event.status == 200
    assert event.client_ip == "1.2.3.4"
    assert event.thing_id == "t1"
    inside = next(record for record in caplog.records if record.msg == "inside")
    assert inside.name == "svc"


def test_validation_errors_on_wide_event(app, access_records):
    response = TestClient(app).post("/items", json={"count": "many"})
    assert response.status_code == 422
    event = access_records()[-1]
    assert event.validation_errors == [
        {"loc": ["body", "count"], "type": "int_parsing", "msg": response.json()["detail"][0]["msg"]}
    ]


def test_5xx_without_exception_logs_error(app, access_records):
    @app.get("/unavailable")
    def unavailable() -> fastapi.Response:
        return fastapi.Response(status_code=503)

    TestClient(app).get("/unavailable")
    assert access_records()[-1].levelno == logging.ERROR
    TestClient(app).get("/hello")
    assert access_records()[-1].levelno == logging.INFO


def test_failing_probe_warns(access_records):
    app = build_app(make_settings(), auth=None, readiness_checks=[lambda: False])
    TestClient(app).get("/readyz")
    event = access_records()[-1]
    assert event.status == 503
    assert event.levelno == logging.WARNING


def test_redact_paths(access_records):
    app = build_app(make_settings(), auth=None, redact_paths=["/api/account/"])

    @app.get("/api/account/callback")
    def callback() -> None: ...

    @app.get("/api/accounts")
    def accounts() -> None: ...

    client = TestClient(app)
    client.get("/api/account/callback?state=s&page=1", headers={"referer": "https://idp.example/?x=1"})
    event = access_records()[-1]
    assert event.query == {}
    assert event.referer is None
    client.get("/api/accounts?page=1")
    assert access_records()[-1].query == {"page": "1"}


def test_unhandled_error(app, access_records):
    response = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert response.status_code == 500
    event = access_records()[-1]
    assert event.levelno == logging.ERROR
    assert event.error_type == "RuntimeError"
    assert event.status == 500


def test_probes_log_at_debug(app, access_records):
    TestClient(app).get("/livez")
    assert access_records()[-1].levelno == logging.DEBUG


def test_forwarded_prefix(app):
    client = TestClient(app)
    assert client.get("/root", headers={"x-forwarded-prefix": "/svc/"}).json() == {"root_path": "/svc"}
    assert client.get("/root", headers={"x-forwarded-prefix": "svc"}).json() == {"root_path": ""}


def test_auth_status_header_from_service_auth():
    app = build_app(make_settings(), auth=None)

    @app.get("/own-auth")
    def own_auth() -> None:
        bind(auth_outcome="shadow_fail")

    @app.get("/own-header")
    def own_header(response: fastapi.Response) -> None:
        bind(auth_outcome="pass")
        response.headers["x-auth-status"] = "skipped"

    client = TestClient(app)
    assert client.get("/own-auth").headers["x-auth-status"] == "fail"
    assert client.get("/own-header").headers.get_list("x-auth-status") == ["skipped"]
