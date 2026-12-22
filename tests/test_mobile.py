import base64
import json

from services import ollama_client
from services.checks import run_checks
from services.httpmsg import build_exchange
from services.wstg import exercised
from tests.conftest import item, raw, resp


def jwt(**claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256'})}.{enc(claims)}.c2lnbmF0dXJl"


def ex(target, req=None, res=None):
    e = build_exchange(req or raw(path="/api/x"), res or resp(body='{"ok":true}'))
    e.target = target
    return e


def types(e):
    return {c.type for c in run_checks(e)}


def test_browser_only_checks_are_off_for_ios():
    page = resp(headers={"Set-Cookie": "sid=abc123"}, body="<!doctype html><html></html>", ctype="text/html")
    assert {"missing_header", "cookie_flags"} <= types(ex("web", res=page))
    assert not {"missing_header", "cookie_flags"} & types(ex("ios", res=page))
    assert "SESS-02" in exercised(ex("web", res=page))
    assert "SESS-02" not in exercised(ex("ios", res=page))


def test_device_data_names_fields_but_not_values():
    e = ex("ios", req=raw("POST", "/api/events", headers={"Content-Type": "application/json"},
                          body='{"idfa":"ABCD-1234","latitude":51.5,"vendorId":7}'))
    (c,) = [c for c in run_checks(e) if c.type == "device_data_sent"]
    assert "idfa, latitude" in c.title
    assert "ABCD" not in c.evidence and "51.5" not in c.evidence
    e.target = "web"
    assert "device_data_sent" not in types(e)


def test_long_lived_token():
    body = lambda t: resp(body=json.dumps({"access_token": t}))
    assert "long_lived_token" in types(ex("ios", res=body(jwt(iat=0, exp=90 * 86400))))
    assert "long_lived_token" in types(ex("ios", res=body(jwt(sub="1"))))
    assert "long_lived_token" not in types(ex("ios", res=body(jwt(iat=0, exp=3600))))


def test_model_must_explain_and_ios_gets_its_own_prompt():
    assert {"explanation", "recommendation"} <= set(ollama_client.SCHEMA["$defs"]["LLMFinding"]["required"])
    assert "iOS app" in ollama_client.system_prompt(ex("ios"))
    assert "iOS app" not in ollama_client.system_prompt(ex("web"))


def test_ios_engagement_tags_findings_and_report(api):
    e = api.post("/api/engagements", json={"name": "App", "scope": ["localhost:3000"], "target": "ios"}).json()
    assert e["target"] == "ios"
    api.headers["X-Engagement"] = e["id"]
    api.post("/api/analyze", json={"request": raw(path="/api/x?token=abcdef123456"), "response": resp(body="{}")})
    (f,) = api.get("/api/findings").json()["findings"]
    assert api.get(f"/api/findings/{f['id']}").json()["masvs_labels"][0]["id"] == "MASVS-STORAGE-2"
    assert "MASVS-STORAGE-2" in api.get("/api/report?status=candidate").text
    api.headers["X-Engagement"] = api.eid
    assert api.get(f"/api/engagements/{api.eid}").json()["target"] == "web"


def test_checklist_has_every_control_and_never_auto_clears(api):
    e = api.post("/api/engagements", json={"name": "App", "scope": ["localhost:3000"], "target": "ios"}).json()
    api.headers["X-Engagement"] = e["id"]
    view = api.get("/api/masvs").json()
    assert view["summary"] == {"findings": 0, "tested": 0, "na": 0, "untested": 24}
    assert all(c["how"] for cat in view["categories"] for c in cat["controls"])

    api.post("/api/analyze", json={"request": raw(path="/api/x?token=abcdef123456"), "response": resp(body="{}")})
    assert api.put("/api/masvs/MASVS-NETWORK-2", json={"status": "tested", "note": "pinned"}).status_code == 200
    assert api.put("/api/masvs/MASVS-NOPE-1", json={"status": "tested"}).status_code == 404
    s = api.get("/api/masvs").json()["summary"]
    assert (s["findings"], s["tested"], s["untested"]) == (1, 1, 22)
    assert api.get("/api/findings?masvs=MASVS-STORAGE-2").json()["total"] == 1
    assert api.get("/api/findings?masvs=MASVS-AUTH-1").json()["total"] == 0
    report = api.get("/api/report?coverage=true").text
    assert "MASVS v2.1.0 checklist" in report and "pinned" in report
