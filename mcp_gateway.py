"""MCP tool discovery, policy enforcement, approvals, and upstream forwarding."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
import hashlib
import logging
import os
import re
import time
from typing import Any
from urllib.parse import urlparse

from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)

from seqguard import BLOCK, WARN, DEFAULT_POLICY, assess_sequence
from storage import Store
from version import __version__


logger = logging.getLogger(__name__)
APPROVAL_TIMEOUT_MAX_SECONDS = 600


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _bearer_token(context: ServerRequestContext[Any]) -> str | None:
    request = context.request
    if request is None:
        return None
    authorization = request.headers.get("authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.casefold() != "bearer" or not token.strip():
        return None
    return token.strip()


def _safe_string(value: str) -> str:
    value = re.sub(r"(?i)\bbearer\s+[a-z0-9._~+/-]+=*", "Bearer [REDACTED]", value)
    value = re.sub(
        r"(?i)\b(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*['\"]?[^,\s'\"]+",
        r"\1=[REDACTED]",
        value,
    )
    value = re.sub(r"\bsk-[A-Za-z0-9_-]{12,}\b", "[REDACTED]", value)
    return value[:240] + ("…" if len(value) > 240 else "")


def _argument_summary(arguments: dict[str, Any]) -> dict[str, Any]:
    secret_key = re.compile(r"(?i)(password|token|secret|credential|api.?key|authorization|private.?key)")

    def summarize(value: Any, key: str = "") -> Any:
        if secret_key.search(key):
            return "[REDACTED]"
        if isinstance(value, dict):
            return {str(k): summarize(v, str(k)) for k, v in list(value.items())[:30]}
        if isinstance(value, list):
            return [summarize(item, key) for item in value[:10]]
        if isinstance(value, str):
            if key.casefold() in {"body", "content", "text", "prompt"} and len(value) > 100:
                return "[content omitted]"
            return _safe_string(value)
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return f"[{type(value).__name__}]"

    return {str(key): summarize(value, str(key)) for key, value in list(arguments.items())[:30]}


def _flatten_arguments(arguments: dict[str, Any]) -> str:
    values: list[str] = []

    def visit(value: Any, key: str = "") -> None:
        if re.search(r"(?i)(password|token|secret|credential|api.?key|authorization|private.?key)", key):
            return
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key))
        elif isinstance(value, list):
            for child in value[:10]:
                visit(child, key)
        elif isinstance(value, str):
            values.append(_safe_string(value))

    visit(arguments)
    return " ".join(values)


def infer_action(
    tool_name: str,
    arguments: dict[str, Any],
    exposed_name: str | None = None,
) -> dict[str, str]:
    """Map a generic MCP tool call to the proposal's action vocabulary."""
    normalized_name = tool_name.casefold().replace("-", "_")
    flat = _flatten_arguments(arguments)
    path_values = [
        str(value)
        for key, value in arguments.items()
        if re.search(r"(?i)(path|file|directory|filename|resource)", str(key))
        and isinstance(value, str)
    ]
    command_values = [
        str(value)
        for key, value in arguments.items()
        if re.search(r"(?i)(command|cmd|script|shell)", str(key))
        and isinstance(value, str)
    ]
    package_values = [
        str(value)
        for key, value in arguments.items()
        if re.search(r"(?i)(package|dependency|module)", str(key))
        and isinstance(value, str)
    ]
    url_values = [
        str(value)
        for key, value in arguments.items()
        if re.search(r"(?i)(url|uri|host|endpoint)", str(key))
        and isinstance(value, str)
    ]

    if re.search(r"(shell|exec|command|terminal)", normalized_name):
        target = command_values[0] if command_values else flat
        action_type = "shell"
    elif re.search(r"(install|package|dependency)", normalized_name):
        target = package_values[0] if package_values else flat
        action_type = "package_install"
    elif path_values and re.search(r"(read|list|search|get|open|cat|stat)", normalized_name):
        target = path_values[0]
        action_type = "file_read"
    elif path_values and re.search(r"(write|edit|create|delete|remove|move|copy)", normalized_name):
        target = path_values[0]
        action_type = "file_write"
    elif url_values and re.search(r"(http|fetch|request|browse|search_web)", normalized_name):
        target = url_values[0]
        action_type = "http_request"
    else:
        target = f"{exposed_name or tool_name} {flat}".strip()
        action_type = "tool_call"

    return {
        "type": action_type,
        "target": _safe_string(target),
        "trigger": "user",
    }


def _requires_human_approval(tool: Tool) -> bool:
    candidate = re.sub(r"[_-]+", " ", f"{tool.name} {tool.description or ''}".casefold())
    if re.search(r"\b(delete|remove|drop|truncate|send_email|email|purchase|payment|charge|deploy|publish)\b", candidate):
        return True
    annotations = tool.annotations
    return bool(
        annotations
        and (
            getattr(annotations, "destructive_hint", False)
            or getattr(annotations, "destructiveHint", False)
        )
    )


def _tool_title(tool: Tool) -> str:
    return tool.title or tool.name


@dataclass
class _Connection:
    client: Client
    stack: AsyncExitStack
    updated_at: str
    call_lock: asyncio.Lock


class UpstreamManager:
    def __init__(self, store: Store):
        self.store = store
        self._connections: dict[str, _Connection] = {}
        self._connection_lock = asyncio.Lock()
        self._status: dict[str, dict[str, Any]] = {}

    async def _open_connection(self, config: dict[str, Any]) -> _Connection:
        stack = AsyncExitStack()
        await stack.__aenter__()
        try:
            if config["transport"] == "stdio":
                env: dict[str, str] = {}
                missing: list[str] = []
                for key in config["env_names"]:
                    value = os.environ.get(key)
                    if value is None:
                        missing.append(key)
                    else:
                        env[key] = value
                if missing:
                    raise ValueError(
                        f"Required environment variables are not set: {', '.join(missing)}"
                    )
                transport: Any = StdioServerParameters(
                    command=config["command"],
                    args=config["args"],
                    env=env or None,
                    cwd=config.get("cwd"),
                )
            else:
                url = config["url"]
                auth_env = config.get("auth_env")
                if auth_env:
                    token = os.environ.get(auth_env)
                    if not token:
                        raise ValueError(f"Required environment variable {auth_env} is not set.")
                    import httpx2

                    http_client = httpx2.AsyncClient(
                        headers={"Authorization": f"Bearer {token}"},
                        timeout=httpx2.Timeout(30.0, read=300.0),
                    )
                    await stack.enter_async_context(http_client)
                    transport = streamable_http_client(url, http_client=http_client)
                else:
                    transport = url
            client = Client(transport)
            await stack.enter_async_context(client)
            return _Connection(
                client=client,
                stack=stack,
                updated_at=config["updated_at"],
                call_lock=asyncio.Lock(),
            )
        except Exception:
            await stack.aclose()
            raise

    async def get_connection(self, server_id: str) -> _Connection:
        config = self.store.get_upstream_server(server_id)
        if config is None or not config["enabled"]:
            raise ValueError("Upstream MCP server is missing or disabled.")
        async with self._connection_lock:
            existing = self._connections.get(server_id)
            if existing and existing.updated_at == config["updated_at"]:
                return existing
            if existing:
                await existing.stack.aclose()
                self._connections.pop(server_id, None)
            connection = await self._open_connection(config)
            self._connections[server_id] = connection
            self._status[server_id] = {"connected": True, "error": None}
            return connection

    async def list_tools(self, server_id: str) -> list[Tool]:
        connection = await self.get_connection(server_id)
        async with connection.call_lock:
            result = await connection.client.list_tools()
        self._status[server_id] = {"connected": True, "error": None, "tool_count": len(result.tools)}
        return result.tools

    async def call_tool(self, server_id: str, tool_name: str, arguments: dict[str, Any]) -> Any:
        connection = await self.get_connection(server_id)
        async with connection.call_lock:
            return await connection.client.call_tool(tool_name, arguments)

    def status(self, server_id: str) -> dict[str, Any]:
        return self._status.get(server_id, {"connected": False, "error": None})

    async def close_server(self, server_id: str) -> None:
        async with self._connection_lock:
            connection = self._connections.pop(server_id, None)
            self._status.pop(server_id, None)
            if connection:
                await connection.stack.aclose()

    async def close(self) -> None:
        async with self._connection_lock:
            connections = list(self._connections.values())
            self._connections.clear()
            for connection in connections:
                await connection.stack.aclose()


class Gateway:
    def __init__(self, store: Store, approval_timeout_seconds: int = 120):
        self.store = store
        self.upstreams = UpstreamManager(store)
        self.approval_timeout_seconds = approval_timeout_seconds
        self._tool_routes: dict[str, tuple[dict[str, Any], Tool]] = {}
        self._pending_events: dict[str, asyncio.Event] = {}
        self._agent_locks: dict[str, asyncio.Lock] = {}

    def authenticate(self, context: ServerRequestContext[Any]) -> dict[str, Any] | None:
        token = _bearer_token(context)
        if token is None:
            return None
        return self.store.get_agent_by_token_hash(_token_hash(token))

    async def discover_tools(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        catalog: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        routes: dict[str, tuple[dict[str, Any], Tool]] = {}
        for config in self.store.list_upstream_servers(enabled_only=True):
            try:
                tools = await self.upstreams.list_tools(config["id"])
            except Exception as exc:
                message = str(exc) or type(exc).__name__
                logger.exception("Could not discover tools for upstream %s", config["id"])
                self.upstreams._status[config["id"]] = {"connected": False, "error": message}
                errors.append({"server_id": config["id"], "error": message})
                continue
            for tool in tools:
                exposed_name = f"{config['id']}__{tool.name}"
                routes[exposed_name] = (config, tool)
                catalog.append(
                    {
                        "name": exposed_name,
                        "upstream_tool": tool.name,
                        "server_id": config["id"],
                        "server_name": config["name"],
                        "title": _tool_title(tool),
                        "description": tool.description or "",
                        "input_schema": tool.input_schema,
                        "approval_recommended": _requires_human_approval(tool),
                    }
                )
        self._tool_routes = routes
        return catalog, errors

    async def list_tools(
        self,
        context: ServerRequestContext[Any],
        _params: PaginatedRequestParams | None,
    ) -> ListToolsResult:
        agent = self.authenticate(context)
        if agent is None:
            raise MCPError(code=-32001, message="A valid SeqGuard agent bearer token is required.")
        catalog, _errors = await self.discover_tools()
        permissions = self.store.get_permissions(agent["id"])
        available: list[Tool] = []
        for item in catalog:
            if permissions.get(item["name"], "deny") == "deny":
                continue
            _config, upstream_tool = self._tool_routes[item["name"]]
            available.append(
                Tool(
                    name=item["name"],
                    title=item["title"],
                    description=upstream_tool.description,
                    inputSchema=upstream_tool.input_schema,
                    outputSchema=upstream_tool.output_schema,
                    annotations=upstream_tool.annotations,
                    icons=upstream_tool.icons,
                    _meta=upstream_tool.meta,
                )
            )
        return ListToolsResult(tools=available)

    async def call_tool(
        self,
        context: ServerRequestContext[Any],
        params: CallToolRequestParams,
    ) -> CallToolResult:
        agent = self.authenticate(context)
        if agent is None:
            return self._error_result("A valid SeqGuard agent bearer token is required.")

        await self.discover_tools()
        route = self._tool_routes.get(params.name)
        if route is None:
            reason = "The requested tool is not currently exposed by a configured upstream server."
            self.store.create_audit_event(
                agent["id"],
                "",
                params.name,
                "denied",
                reason,
                None,
                0.0,
                _argument_summary(params.arguments or {}),
                0.0,
            )
            return self._error_result(reason)
        server_config, tool = route
        arguments = params.arguments or {}
        if not isinstance(arguments, dict):
            return self._error_result("Tool arguments must be a JSON object.")

        permissions = self.store.get_permissions(agent["id"])
        mode = permissions.get(params.name, "deny")
        action = infer_action(tool.name, arguments, params.name)
        lock = self._agent_locks.setdefault(agent["id"], asyncio.Lock())
        async with lock:
            history = self.store.recent_action_history(agent["id"], limit=8)
            policy = replace(
                DEFAULT_POLICY,
                allowed_tools=frozenset(
                    name
                    for name, permission in permissions.items()
                    if permission in {"allow", "approval"}
                ),
            )
            assessment = assess_sequence([*history, action], policy=policy)[-1]
            self.store.add_action_history(agent["id"], action)

        args_summary = _argument_summary(arguments)
        rule_reason = assessment["explanation"]
        approval_reason = ""

        if assessment["decision"] == BLOCK:
            self.store.create_audit_event(
                agent["id"],
                server_config["id"],
                params.name,
                "blocked",
                rule_reason,
                assessment["rule_id"],
                assessment["score"],
                args_summary,
                0.0,
            )
            return self._error_result(f"SeqGuard blocked this call: {rule_reason} [{assessment['rule_id'] or 'risk policy'}].")

        if mode == "deny":
            reason = "This agent has no allow or approval permission for the requested tool."
            self.store.create_audit_event(
                agent["id"],
                server_config["id"],
                params.name,
                "denied",
                reason,
                assessment["rule_id"],
                assessment["score"],
                args_summary,
                0.0,
            )
            return self._error_result(f"SeqGuard denied this call: {reason}")

        if assessment["decision"] == WARN:
            approval_reason = rule_reason
        elif mode == "approval":
            approval_reason = "This tool requires human approval in the agent's policy."
        elif _requires_human_approval(tool):
            approval_reason = "This tool can perform a sensitive or destructive action."

        reservation_id, quota_error, estimated_cost = self.store.reserve_usage(agent["id"])
        if quota_error:
            self.store.create_audit_event(
                agent["id"],
                server_config["id"],
                params.name,
                "quota_blocked",
                quota_error,
                assessment["rule_id"],
                assessment["score"],
                args_summary,
                estimated_cost,
            )
            return self._error_result(f"SeqGuard blocked this call: {quota_error}")

        audit_event_id = self.store.create_audit_event(
            agent["id"],
            server_config["id"],
            params.name,
            "pending_approval" if approval_reason else "forwarding",
            approval_reason or "Permission and sequence policies allow this call.",
            assessment["rule_id"],
            assessment["score"],
            args_summary,
            estimated_cost,
        )

        if approval_reason:
            try:
                approved = await self._request_approval(
                    agent,
                    server_config,
                    tool,
                    params.name,
                    args_summary,
                    approval_reason,
                )
            except Exception:
                self.store.finish_usage(reservation_id, executed=False)
                self.store.finish_audit_event(
                    audit_event_id, "approval_error", "Approval workflow failed."
                )
                logger.exception("Approval workflow failed for %s", params.name)
                return self._error_result("SeqGuard could not complete the approval workflow.")
            if not approved:
                self.store.finish_usage(reservation_id, executed=False)
                self.store.finish_audit_event(
                    audit_event_id,
                    "approval_denied",
                    "An operator denied the call or the approval request expired.",
                )
                return self._error_result("SeqGuard did not forward this call: approval was denied or timed out.")
            self.store.finish_audit_event(
                audit_event_id, "approved", "An operator approved the call; forwarding to the upstream server."
            )

        started = time.perf_counter()
        try:
            result = await self.upstreams.call_tool(
                server_config["id"], tool.name, arguments
            )
        except Exception as exc:
            self.store.finish_usage(reservation_id, executed=False)
            self.store.finish_audit_event(
                audit_event_id,
                "failed",
                f"Upstream call failed: {type(exc).__name__}.",
                (time.perf_counter() - started) * 1000,
            )
            logger.exception(
                "Upstream MCP call failed: server=%s tool=%s",
                server_config["id"],
                tool.name,
            )
            return self._error_result("The configured upstream MCP server failed to complete the call.")

        duration_ms = (time.perf_counter() - started) * 1000
        self.store.finish_usage(reservation_id, executed=not bool(result.is_error))
        self.store.finish_audit_event(
            audit_event_id,
            "failed" if result.is_error else "executed",
            "Upstream tool returned an error." if result.is_error else "Call forwarded and completed.",
            duration_ms,
        )
        return result

    async def _request_approval(
        self,
        agent: dict[str, Any],
        server_config: dict[str, Any],
        tool: Tool,
        exposed_name: str,
        args_summary: dict[str, Any],
        reason: str,
    ) -> bool:
        timeout = min(
            int(agent["approval_timeout_seconds"]),
            APPROVAL_TIMEOUT_MAX_SECONDS,
        )
        approval = self.store.create_approval(
            agent_id=agent["id"],
            server_id=server_config["id"],
            tool_name=exposed_name,
            tool_title=_tool_title(tool),
            args_summary=args_summary,
            reason=reason,
            timeout_seconds=timeout,
        )
        event = asyncio.Event()
        self._pending_events[approval["id"]] = event
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
            resolved = self.store.get_approval(approval["id"])
            return bool(resolved and resolved["status"] == "approved")
        except asyncio.TimeoutError:
            self.store.expire_approval(approval["id"])
            return False
        finally:
            self._pending_events.pop(approval["id"], None)

    def resolve_approval(self, approval_id: str, approved: bool) -> bool:
        if approval_id not in self._pending_events:
            return False
        if not self.store.resolve_approval(approval_id, approved):
            return False
        self._pending_events[approval_id].set()
        return True

    async def server_status(self) -> list[dict[str, Any]]:
        configs = self.store.list_upstream_servers()
        results = []
        for config in configs:
            status = self.upstreams.status(config["id"])
            results.append(
                {
                    "id": config["id"],
                    "name": config["name"],
                    "transport": config["transport"],
                    "enabled": config["enabled"],
                    "connected": status.get("connected", False),
                    "error": status.get("error"),
                    "tool_count": status.get("tool_count", 0),
                }
            )
        return results

    async def shutdown(self) -> None:
        await self.upstreams.close()
        for event in self._pending_events.values():
            event.set()

    async def remove_server(self, server_id: str) -> None:
        for approval in self.store.list_approvals(status="pending", limit=10_000):
            if approval["server_id"] == server_id:
                self.resolve_approval(approval["id"], approved=False)
        await self.upstreams.close_server(server_id)
        prefix = f"{server_id}__"
        self._tool_routes = {
            name: route for name, route in self._tool_routes.items()
            if not name.startswith(prefix)
        }

    @staticmethod
    def _error_result(message: str) -> CallToolResult:
        return CallToolResult(
            content=[TextContent(type="text", text=message)],
            isError=True,
        )


def build_mcp_server(gateway: Gateway) -> Server:
    async def list_tools(
        context: ServerRequestContext[Any],
        params: PaginatedRequestParams | None,
    ) -> ListToolsResult:
        return await gateway.list_tools(context, params)

    async def call_tool(
        context: ServerRequestContext[Any],
        params: CallToolRequestParams,
    ) -> CallToolResult:
        return await gateway.call_tool(context, params)

    return Server(
        "SeqGuard Gateway",
        version=__version__,
        instructions=(
            "This gateway enforces per-agent permissions, sequence-risk rules, approval "
            "requirements, and usage quotas before forwarding a tool call."
        ),
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
