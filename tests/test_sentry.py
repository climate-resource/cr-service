import json

import httpx
import pytest
import sentry_sdk
from fastapi.testclient import TestClient
from sentry_sdk.transport import Transport

from tests.conftest import build_app, make_settings


@pytest.fixture
def sentry():
    """Yield a transport and the list it fills with what Sentry sends, then switch Sentry off again."""
    sent = []

    class Collect(Transport):
        def capture_envelope(self, envelope):
            sent.extend(item.payload.json for item in envelope.items)

    yield Collect, sent
    sentry_sdk.init()


def test_query_strings_and_referer_stay_out(sentry):
    transport, sent = sentry
    settings = make_settings(sentry_dsn="https://key@sentry.example.com/1", sentry_traces_sample_rate=1.0)
    app = build_app(settings, auth=None, sentry_options={"transport": transport})
    # Built at runtime, because Sentry also sends the source lines around the error.
    secret = "-".join(["very", "secret"])

    @app.get("/position")
    def position() -> None:
        with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as upstream:
            upstream.get("https://upstream.example/data", params={"coords": secret})
        raise RuntimeError("boom")

    TestClient(app, raise_server_exceptions=False).get(
        "/position", params={"code": secret}, headers={"referer": f"https://idp.example/?code={secret}"}
    )
    sentry_sdk.flush()

    (event,) = [item for item in sent if "exception" in item]
    assert event["request"]["url"] == "http://testserver/position"
    assert event["tags"]["request_id"]
    assert any("items" in item for item in sent), "no spans were sent"
    assert secret not in json.dumps(sent)
