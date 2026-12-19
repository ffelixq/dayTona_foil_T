"""Offline integration of web assets, real job processing, assessment and Alook preview."""
import time

import pytest
from fastapi.testclient import TestClient

from api.jobs import Settings
from api.main import create_app


@pytest.mark.parametrize("sample", ["basic", "extra"])
def test_provider_survives_api_boundary(sample):
    app = create_app(settings=Settings(live=False))
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000)) as client:
        assert client.get("/").status_code == 200
        assert "explanation_provider" in client.get("/static/app.js").text
        response = client.post("/api/checks", json={
            "kind": "sample", "value": sample, "purpose": "Offline calculator", "consent": True,
        })
        assert response.status_code == 202
        path = "/api/checks/" + response.json()["id"]
        for _ in range(200):
            state = client.get(path).json()
            if state["state"] in {"done", "failed"}:
                break
            time.sleep(0.01)
        assert state["state"] == "done"
        report = state["report"]
        assert report["status"] == "incomplete"
        assert report["explanation_provider"] == "template"
        assert report["explanation_attempts"] == {}
        preview = client.post(path + "/alook/preview", json={
            "question": "Why does this matter?", "evidence_ids": [],
        })
        assert preview.status_code == 200
        assert preview.json()["available"] is False
        assert preview.json()["card"]["check_id"] == report["id"]
