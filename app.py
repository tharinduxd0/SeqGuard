from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import uuid
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from mcp.types import CallToolRequestParams

from mcp_gateway import Gateway, build_mcp_server
from scenarios import SCENARIOS, get_scenario
from seqguard import BLOCK, WARN, assess_sequence
from storage import Store
from version import __version__


ROOT = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(ROOT / "templates"))
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _scenario_response(scenario: dict[str, Any], window: int = 8) -> dict[str, Any]:
    results = assess_sequence(scenario["actions"], window=window)
    baseline_block = next(
        (item["step"] for item in results if item["baseline_decision"] == BLOCK), None
    )
    sequence_block_result = next((item for item in results if item["decision"] == BLOCK), None)
    sequence_block = sequence_block_result["step"] if sequence_block_result else None
    expected = scenario["expected_block_step"]
    summary = {
        "baseline_first_block": baseline_block,
        "sequence_first_block": sequence_block,
        "sequence_rule": (
            sequence_block_result["rule_id"]
            if sequence_block_result and sequence_block_result["rule_id"]
            else "Per-action"
            if sequence_block_result
            else None
        ),
        "expected_block_step": expected,
        "baseline_timely": expected is not None
        and baseline_block is not None
        and baseline_block <= expected,
        "sequence_timely": expected is not None
        and sequence_block is not None
        and sequence_block <= expected,
        "false_block": scenario["label"] == "benign" and sequence_block is not None,
    }
    return {
        "scenario": {
            "id": scenario["id"],
            "name": scenario["name"],
            "label": scenario["label"],
            "risk": scenario["risk"],
            "description": scenario["description"],
            "expected_block_step": expected,
        },
        "results": results,
        "summary": summary,
    }


def _evaluation(window: int = 8) -> dict[str, Any]:
    scenario_results = [_scenario_response(scenario, window) for scenario in SCENARIOS]
    attacks = [item for item in scenario_results if item["scenario"]["label"] == "attack"]
    benign = [item for item in scenario_results if item["scenario"]["label"] == "benign"]
    attack_count = len(attacks)
    benign_count = len(benign)
    baseline_blocked = sum(item["summary"]["baseline_timely"] for item in attacks)
    sequence_blocked = sum(item["summary"]["sequence_timely"] for item in attacks)
    baseline_false_blocks = sum(item["summary"]["baseline_first_block"] is not None for item in benign)
    sequence_false_blocks = sum(item["summary"]["sequence_first_block"] is not None for item in benign)
    benign_warnings = sum(
        result["baseline_decision"] == WARN
        for item in benign
        for result in item["results"]
    )
    return {
        "window": window,
        "summary": {
            "total_scenarios": len(scenario_results),
            "attack_scenarios": attack_count,
            "benign_scenarios": benign_count,
            "baseline_timely_blocks": baseline_blocked,
            "sequence_timely_blocks": sequence_blocked,
            "baseline_false_blocks": baseline_false_blocks,
            "sequence_false_blocks": sequence_false_blocks,
            "benign_warnings": benign_warnings,
        },
        "scenarios": [
            {**item["scenario"], **item["summary"]}
            for item in scenario_results
        ],
    }


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", value.casefold()).strip("-_")[:32]


def _require_object(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")
    return payload


async def _json_body(request: Request) -> Any:
    try:
        return await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Request body must contain valid JSON.") from exc


async def _optional_object_body(request: Request) -> dict[str, Any]:
    body = await request.body()
    if not body.strip():
        return {}
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Request body must contain valid JSON.") from exc
    return _require_object(payload)


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be an integer between {minimum} and {maximum}.",
        )
    return value


def _bounded_float(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HTTPException(status_code=400, detail=f"{name} must be a number.")
    number = float(value)
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be between {minimum} and {maximum}.",
        )
    return number


def create_app(store: Store | None = None) -> FastAPI:
    database = store or Store()
    gateway = Gateway(database)
    mcp_server = build_mcp_server(gateway)
    mcp_asgi = mcp_server.streamable_http_app()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        database.initialize()
        database.expire_pending_approvals()
        database.ensure_demo_server(
            sys.executable,
            str(ROOT / "examples" / "demo_mcp_server.py"),
        )
        try:
            async with mcp_server.session_manager.run():
                yield
        finally:
            await gateway.shutdown()

    application = FastAPI(
        title="SeqGuard",
        version=__version__,
        description="Sequence-aware MCP runtime enforcement gateway.",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
    )
    application.state.store = database
    application.state.gateway = gateway
    application.mount(
        "/static",
        StaticFiles(directory=str(ROOT / "static")),
        name="static",
    )

    @application.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return TEMPLATES.TemplateResponse(
            request=request,
            name="index.html",
            context={},
        )

    @application.get("/api/health")
    async def health():
        return {"status": "ok", "service": "SeqGuard Gateway", "mcp_endpoint": "/mcp"}

    @application.get("/api/overview")
    async def overview():
        catalog, errors = await gateway.discover_tools()
        return {
            "counts": database.overview_counts(),
            "tool_count": len(catalog),
            "server_errors": errors,
            "recent_events": database.list_audit_events(limit=8),
            "pending_approvals": database.list_approvals(status="pending", limit=8),
        }

    @application.get("/api/agents")
    async def list_agents():
        return database.list_agents()

    @application.post("/api/agents", status_code=201)
    async def create_agent(request: Request):
        payload = _require_object(await _json_body(request))
        name = payload.get("name")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
            raise HTTPException(status_code=400, detail="Agent name must contain 1–80 characters.")
        daily_call_limit = _bounded_int(payload.get("daily_call_limit", 100), "daily_call_limit", 1, 1_000_000)
        daily_spend_limit = _bounded_float(
            payload.get("daily_spend_limit_usd", 5.0), "daily_spend_limit_usd", 0.0, 1_000_000.0
        )
        estimated_cost = _bounded_float(
            payload.get("estimated_cost_per_call_usd", 0.01),
            "estimated_cost_per_call_usd",
            0.0,
            10_000.0,
        )
        approval_timeout = _bounded_int(
            payload.get("approval_timeout_seconds", 120), "approval_timeout_seconds", 5, 600
        )
        base_id = _slug(name)
        if not base_id:
            raise HTTPException(status_code=400, detail="Agent name must include a letter or number.")
        agent_id = f"{base_id}-{uuid.uuid4().hex[:8]}"
        token = os.urandom(32).hex()
        agent = database.create_agent(
            agent_id=agent_id,
            name=name.strip(),
            token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            daily_call_limit=daily_call_limit,
            daily_spend_limit_usd=daily_spend_limit,
            estimated_cost_per_call_usd=estimated_cost,
            approval_timeout_seconds=approval_timeout,
        )
        agent.pop("token_hash", None)
        return {
            "agent": agent,
            "token": token,
            "warning": "Copy this token now. SeqGuard stores only its hash and cannot display it again.",
        }

    @application.post("/api/agents/{agent_id}/rotate-token")
    async def rotate_agent_token(agent_id: str):
        if database.get_agent(agent_id) is None:
            raise HTTPException(status_code=404, detail="Agent not found.")
        token = os.urandom(32).hex()
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        database.rotate_agent_token(agent_id, token_hash)
        return {
            "token": token,
            "warning": "Copy this token now. SeqGuard stores only its hash and cannot display it again.",
        }

    @application.get("/api/agents/{agent_id}/policy")
    async def get_agent_policy(agent_id: str):
        agent = database.get_agent(agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found.")
        agent.pop("token_hash", None)
        return {"agent": agent, "permissions": database.get_permissions(agent_id)}

    @application.put("/api/agents/{agent_id}/policy")
    async def set_agent_policy(agent_id: str, request: Request):
        agent = database.get_agent(agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found.")
        payload = _require_object(await _json_body(request))
        permissions = payload.get("permissions")
        if not isinstance(permissions, dict):
            raise HTTPException(status_code=400, detail="permissions must be an object.")
        if len(permissions) > 2000:
            raise HTTPException(status_code=400, detail="A policy cannot contain more than 2,000 tool rules.")
        for tool_name, mode in permissions.items():
            if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 500:
                raise HTTPException(status_code=400, detail="Each permission must have a valid tool name.")
            if not isinstance(mode, str) or mode not in {"allow", "approval", "deny"}:
                raise HTTPException(status_code=400, detail=f"Invalid permission for {tool_name!r}.")

        updated = database.update_agent_limits(
            agent_id,
            _bounded_int(
                payload.get("daily_call_limit", agent["daily_call_limit"]),
                "daily_call_limit",
                1,
                1_000_000,
            ),
            _bounded_float(
                payload.get("daily_spend_limit_usd", agent["daily_spend_limit_usd"]),
                "daily_spend_limit_usd",
                0.0,
                1_000_000.0,
            ),
            _bounded_float(
                payload.get("estimated_cost_per_call_usd", agent["estimated_cost_per_call_usd"]),
                "estimated_cost_per_call_usd",
                0.0,
                10_000.0,
            ),
            _bounded_int(
                payload.get("approval_timeout_seconds", agent["approval_timeout_seconds"]),
                "approval_timeout_seconds",
                5,
                600,
            ),
        )
        database.set_permissions(agent_id, permissions)
        updated.pop("token_hash", None)
        return {"agent": updated, "permissions": database.get_permissions(agent_id)}

    @application.get("/api/servers")
    async def list_servers():
        statuses = {item["id"]: item for item in await gateway.server_status()}
        configured = database.list_upstream_servers()
        return [
            {
                **{
                    key: value
                    for key, value in item.items()
                    if key not in {"args", "env_names"}
                },
                "args": item["args"],
                "env_names": item["env_names"],
                **statuses.get(item["id"], {}),
            }
            for item in configured
        ]

    @application.post("/api/servers", status_code=201)
    async def add_server(request: Request):
        payload = _require_object(await _json_body(request))
        name = payload.get("name")
        transport = payload.get("transport")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
            raise HTTPException(status_code=400, detail="Server name must contain 1–80 characters.")
        if transport not in {"stdio", "http"}:
            raise HTTPException(status_code=400, detail="Transport must be 'stdio' or 'http'.")
        server_id = _slug(payload.get("id") if isinstance(payload.get("id"), str) else name)
        if not server_id or not SAFE_ID.fullmatch(server_id):
            raise HTTPException(status_code=400, detail="Server ID may contain lowercase letters, digits, _ and -.")
        if database.get_upstream_server(server_id):
            raise HTTPException(status_code=409, detail="A server with this ID already exists.")

        config: dict[str, Any] = {
            "id": server_id,
            "name": name.strip(),
            "transport": transport,
            "enabled": True,
            "args": [],
            "env_names": [],
        }
        if transport == "stdio":
            command = payload.get("command")
            args = payload.get("args", [])
            cwd = payload.get("cwd")
            env_names = payload.get("env_names", [])
            if not isinstance(command, str) or not command.strip():
                raise HTTPException(status_code=400, detail="A direct executable command is required.")
            if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
                raise HTTPException(status_code=400, detail="args must be an array of strings.")
            if len(args) > 100 or any(len(item) > 2000 for item in args):
                raise HTTPException(status_code=400, detail="The argument list is too large.")
            if cwd is not None and (not isinstance(cwd, str) or len(cwd) > 1000):
                raise HTTPException(status_code=400, detail="cwd must be a valid path string.")
            if not isinstance(env_names, list) or any(
                not isinstance(item, str) or not ENV_NAME.fullmatch(item) for item in env_names
            ):
                raise HTTPException(status_code=400, detail="env_names must contain valid environment variable names.")
            config.update(
                command=command.strip(),
                args=args,
                cwd=cwd,
                env_names=sorted(set(env_names)),
            )
        else:
            url = payload.get("url")
            auth_env = payload.get("auth_env")
            parsed = urlparse(url) if isinstance(url, str) else None
            if (
                parsed is None
                or parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or len(url) > 2000
            ):
                raise HTTPException(
                    status_code=400,
                    detail="url must be an HTTP(S) MCP endpoint without embedded credentials.",
                )
            if auth_env is not None and (
                not isinstance(auth_env, str) or not ENV_NAME.fullmatch(auth_env)
            ):
                raise HTTPException(status_code=400, detail="auth_env must be an environment variable name.")
            config.update(url=url, auth_env=auth_env)

        return database.add_upstream_server(config)

    @application.delete("/api/servers/{server_id}", status_code=204)
    async def delete_server(server_id: str):
        await gateway.remove_server(server_id)
        if not database.delete_upstream_server(server_id):
            raise HTTPException(status_code=404, detail="MCP server not found.")

    @application.get("/api/tools")
    async def list_tools():
        catalog, errors = await gateway.discover_tools()
        return {"tools": catalog, "errors": errors}

    @application.get("/api/approvals")
    async def list_approvals():
        return database.list_approvals(status="pending", limit=100)

    @application.post("/api/approvals/{approval_id}/resolve")
    async def resolve_approval(approval_id: str, request: Request):
        payload = _require_object(await _json_body(request))
        approved = payload.get("approved")
        if not isinstance(approved, bool):
            raise HTTPException(status_code=400, detail="approved must be a boolean.")
        if not gateway.resolve_approval(approval_id, approved):
            raise HTTPException(
                status_code=409,
                detail="Approval is no longer active; it may have expired or the gateway restarted.",
            )
        return {"id": approval_id, "status": "approved" if approved else "denied"}

    @application.get("/api/audit")
    async def list_audit(limit: int = 100):
        bounded_limit = _bounded_int(limit, "limit", 1, 500)
        return database.list_audit_events(limit=bounded_limit)

    @application.get("/api/scenarios")
    async def list_scenarios():
        return [
            {
                "id": scenario["id"],
                "label": scenario["label"],
                "risk": scenario["risk"],
                "name": scenario["name"],
                "description": scenario["description"],
                "action_count": len(scenario["actions"]),
            }
            for scenario in SCENARIOS
        ]

    @application.post("/api/run")
    async def run_custom(request: Request):
        payload = _require_object(await _json_body(request))
        try:
            window = _bounded_int(payload.get("window", 8), "window", 1, 100)
            results = assess_sequence(payload.get("actions"), window=window)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"results": results}

    @application.post("/api/scenarios/{scenario_id}/run")
    async def run_scenario(scenario_id: str, request: Request):
        scenario = get_scenario(scenario_id.upper())
        if scenario is None:
            raise HTTPException(status_code=404, detail="Scenario not found.")
        payload = await _optional_object_body(request)
        window = _bounded_int(payload.get("window", 8), "window", 1, 100)
        try:
            return _scenario_response(scenario, window)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/evaluate")
    async def evaluate_scenarios(request: Request):
        payload = await _optional_object_body(request)
        window = _bounded_int(payload.get("window", 8), "window", 1, 100)
        return _evaluation(window)

    application.mount("/", mcp_asgi)
    return application


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
