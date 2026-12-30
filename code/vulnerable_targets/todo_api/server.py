"""SentinelFuzz Demo Target: In-Memory Todo REST API.

Provides standard CRUD endpoints on /todos, bound strictly to 127.0.0.1.
Contains controlled, deterministic input processing flaws (AttributeError on non-string title,
ZeroDivisionError on priority=0, TypeError on non-integer priority operand) designed for
security testing and fuzzing verification.
"""

import argparse
import json
import logging
from pathlib import Path
import time
import traceback
from typing import Any, Dict, List, Optional
import uuid

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(title="SentinelFuzz Todo API Target", version="1.0.0")

# Setup logging
LOG_FILE = Path(__file__).resolve().parent / "todo_server.log"
logger = logging.getLogger("todo_api")
logger.setLevel(logging.INFO)

# In-memory database
_initial_todos = {
    1: {"id": 1, "title": "Setup test environment", "completed": False, "priority": 1},
    2: {"id": 2, "title": "Verify SentinelFuzz security boundaries", "completed": True, "priority": 2},
}
todos: Dict[int, Dict[str, Any]] = dict(_initial_todos)
_id_counter = max(_initial_todos.keys(), default=0)


def _log_error_to_file(entry: Dict[str, Any]) -> None:
    """Record structured error evidence with request ID to log file."""
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass


@app.middleware("http")
async def error_handling_and_correlation_middleware(request: Request, call_next):
    """Correlate request ID and capture authentic Python exception tracebacks."""
    request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
    request.state.request_id = request_id

    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response
    except Exception as exc:
        tb_str = traceback.format_exc()
        exc_type = exc.__class__.__name__

        error_entry = {
            "timestamp": time.time(),
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "exception": exc_type,
            "detail": str(exc),
            "traceback": tb_str,
        }
        _log_error_to_file(error_entry)

        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal Server Error",
                "request_id": request_id,
                "exception": exc_type,
                "detail": str(exc),
                "traceback": tb_str,
            },
            headers={
                "X-Request-ID": request_id,
                "X-Error-Type": exc_type,
            },
        )


@app.get("/health")
def health_check():
    """Service health probe."""
    return {"status": "ok", "app": "SentinelFuzz Todo API", "version": "1.0.0"}


@app.get("/todos")
def list_todos():
    """List all todo items."""
    return list(todos.values())


@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    """Retrieve a single todo item by ID."""
    if todo_id not in todos:
        raise HTTPException(status_code=404, detail=f"Todo {todo_id} not found")
    return todos[todo_id]


@app.post("/todos", status_code=201)
async def create_todo(request: Request):
    """Create a new todo item.
    
    Contains controlled flaw:
    - If title is not a string, calling .strip() raises unhandled AttributeError.
    - If priority is 0, integer division raises unhandled ZeroDivisionError.
    - If priority is non-numeric, raises unhandled TypeError.
    """
    global _id_counter
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Expected JSON object")

    if "title" not in data or data["title"] is None:
        raise HTTPException(status_code=400, detail="Field 'title' is required")

    # Flaw 1: Developer assumes title is always a string.
    # Non-string input (e.g. integer or array) raises unhandled AttributeError!
    raw_title = data["title"]
    clean_title = raw_title.strip()

    if not clean_title:
        raise HTTPException(status_code=400, detail="Title cannot be empty")

    priority = data.get("priority", 1)
    # Flaw 2 & 3: Priority urgency calculation with unhandled ZeroDivisionError and TypeError!
    # If priority == 0: ZeroDivisionError: integer division or modulo by zero
    # If priority == "high": TypeError: unsupported operand type(s) for //: 'int' and 'str'
    urgency_weight = 100 // priority

    completed = bool(data.get("completed", False))

    _id_counter += 1
    new_item = {
        "id": _id_counter,
        "title": clean_title,
        "completed": completed,
        "priority": priority,
        "urgency_weight": urgency_weight,
    }
    todos[_id_counter] = new_item
    return new_item


@app.put("/todos/{todo_id}")
async def update_todo(todo_id: int, request: Request):
    """Update an existing todo item."""
    if todo_id not in todos:
        raise HTTPException(status_code=404, detail=f"Todo {todo_id} not found")

    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    item = todos[todo_id]

    if "title" in data:
        raw_title = data["title"]
        clean_title = raw_title.strip()
        item["title"] = clean_title

    if "priority" in data:
        priority = data["priority"]
        urgency_weight = 100 // priority
        item["priority"] = priority
        item["urgency_weight"] = urgency_weight

    if "completed" in data:
        item["completed"] = bool(data["completed"])

    return item


@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    """Delete a todo item."""
    if todo_id not in todos:
        raise HTTPException(status_code=404, detail=f"Todo {todo_id} not found")
    del todos[todo_id]
    return {"deleted": True, "id": todo_id}


@app.post("/reset")
def reset_database():
    """Reset database to initial baseline (useful for test setup)."""
    global todos, _id_counter
    todos.clear()
    todos.update(dict(_initial_todos))
    _id_counter = max(_initial_todos.keys(), default=0)
    return {"status": "reset", "count": len(todos)}


def main():
    parser = argparse.ArgumentParser(description="SentinelFuzz Todo API Target")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8001, help="Port (default: 8001)")
    args = parser.parse_args()

    # Enforce loopback binding strictly
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"Security error: Todo API can only bind to loopback (127.0.0.1), got {args.host}")

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
