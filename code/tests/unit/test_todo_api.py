"""Unit tests for vulnerable Todo REST API target."""

import sys
from pathlib import Path
import pytest
from starlette.testclient import TestClient

# Ensure vulnerable_targets can be imported
_code_dir = Path(__file__).resolve().parent.parent.parent
if str(_code_dir) not in sys.path:
    sys.path.insert(0, str(_code_dir))

from vulnerable_targets.todo_api.server import app, reset_database


@pytest.fixture(autouse=True)
def clean_db():
    reset_database()
    yield
    reset_database()


def test_todo_api_health_check():
    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"


def test_todo_api_crud_lifecycle():
    client = TestClient(app, raise_server_exceptions=False)

    # 1. List todos
    resp = client.get("/todos")
    assert resp.status_code == 200
    initial_items = resp.json()
    assert len(initial_items) >= 2

    # 2. Create valid todo
    payload = {"title": "Write unit tests", "priority": 2, "completed": False}
    resp = client.post("/todos", json=payload)
    assert resp.status_code == 201
    created = resp.json()
    assert created["title"] == "Write unit tests"
    assert created["priority"] == 2
    assert created["urgency_weight"] == 50  # 100 // 2
    item_id = created["id"]

    # 3. Retrieve created todo
    resp = client.get(f"/todos/{item_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == item_id

    # 4. Update todo
    update_payload = {"title": "Updated title", "priority": 4, "completed": True}
    resp = client.put(f"/todos/{item_id}", json=update_payload)
    assert resp.status_code == 200
    updated = resp.json()
    assert updated["title"] == "Updated title"
    assert updated["urgency_weight"] == 25  # 100 // 4

    # 5. Delete todo
    resp = client.delete(f"/todos/{item_id}")
    assert resp.status_code == 200
    assert resp.json()["deleted"] is True

    # 6. Verify 404
    resp = client.get(f"/todos/{item_id}")
    assert resp.status_code == 404


def test_todo_api_normal_input_rejection():
    client = TestClient(app, raise_server_exceptions=False)

    # Missing title
    resp = client.post("/todos", json={"priority": 1})
    assert resp.status_code == 400
    assert "required" in resp.json()["detail"]

    # Empty string title
    resp = client.post("/todos", json={"title": "   ", "priority": 1})
    assert resp.status_code == 400


def test_todo_api_flaw_zero_division():
    """Verify controlled ZeroDivisionError flaw on priority=0."""
    client = TestClient(app, raise_server_exceptions=False)
    resp = client.post("/todos", json={"title": "Divide by zero", "priority": 0})
    assert resp.status_code == 500

    assert resp.headers.get("X-Error-Type") == "ZeroDivisionError"
    req_id = resp.headers.get("X-Request-ID")
    assert req_id is not None and req_id.startswith("req_")

    data = resp.json()
    assert data["exception"] == "ZeroDivisionError"
    assert "Traceback (most recent call last):" in data["traceback"]
    assert "create_todo" in data["traceback"] or "server.py" in data["traceback"]


def test_todo_api_flaw_attribute_error_on_non_string_title():
    """Verify controlled AttributeError flaw on non-string title (.strip() assumption)."""
    client = TestClient(app, raise_server_exceptions=False)
    resp = client.post("/todos", json={"title": 99999, "priority": 1})
    assert resp.status_code == 500

    assert resp.headers.get("X-Error-Type") == "AttributeError"
    data = resp.json()
    assert data["exception"] == "AttributeError"
    assert "Traceback (most recent call last):" in data["traceback"]
    assert "strip" in data["traceback"]


def test_todo_api_flaw_type_error_on_string_priority():
    """Verify controlled TypeError flaw on string priority operand."""
    client = TestClient(app, raise_server_exceptions=False)
    resp = client.post("/todos", json={"title": "Valid title", "priority": "high"})
    assert resp.status_code == 500

    assert resp.headers.get("X-Error-Type") == "TypeError"
    data = resp.json()
    assert data["exception"] == "TypeError"
    assert "Traceback (most recent call last):" in data["traceback"]
