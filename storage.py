"""SQLite persistence for SeqGuard policies, approvals, and audit events."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import uuid
from typing import Any, Iterator


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def _row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class Store:
    def __init__(self, path: str | Path | None = None):
        configured_path = path or os.environ.get("SEQGUARD_DB", "data/seqguard.db")
        self.path = Path(configured_path).expanduser().resolve()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
        except BaseException:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS app_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    daily_call_limit INTEGER NOT NULL DEFAULT 100,
                    daily_spend_limit_usd REAL NOT NULL DEFAULT 5.0,
                    estimated_cost_per_call_usd REAL NOT NULL DEFAULT 0.01,
                    approval_timeout_seconds INTEGER NOT NULL DEFAULT 120,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_permissions (
                    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                    tool_name TEXT NOT NULL,
                    mode TEXT NOT NULL CHECK (mode IN ('allow', 'approval', 'deny')),
                    PRIMARY KEY (agent_id, tool_name)
                );
                CREATE TABLE IF NOT EXISTS upstream_servers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    transport TEXT NOT NULL CHECK (transport IN ('stdio', 'http')),
                    command TEXT,
                    args_json TEXT NOT NULL DEFAULT '[]',
                    cwd TEXT,
                    env_names_json TEXT NOT NULL DEFAULT '[]',
                    url TEXT,
                    auth_env TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS action_history (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                    action_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_action_history_agent_time
                    ON action_history(agent_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_title TEXT NOT NULL,
                    args_summary_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_approvals_status_time
                    ON approvals(status, created_at DESC);
                CREATE TABLE IF NOT EXISTS audit_events (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    rule_id TEXT,
                    score REAL NOT NULL,
                    args_summary_json TEXT NOT NULL,
                    duration_ms REAL,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_events_time
                    ON audit_events(created_at DESC);
                CREATE TABLE IF NOT EXISTS usage_reservations (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                    reserved_day TEXT NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'executed', 'released')),
                    created_at TEXT NOT NULL,
                    completed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_usage_agent_day
                    ON usage_reservations(agent_id, reserved_day, status);
                """
            )

    def expire_pending_approvals(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE approvals SET status = 'expired', resolved_at = ?
                WHERE status = 'pending'
                """,
                (utc_now(),),
            )

    def ensure_demo_server(self, command: str, script_path: str) -> None:
        with self._connect() as connection:
            seeded = connection.execute(
                "SELECT value FROM app_meta WHERE key = 'demo_server_seeded'"
            ).fetchone()
            if seeded:
                return
            connection.execute(
                """
                INSERT OR IGNORE INTO upstream_servers
                    (id, name, transport, command, args_json, updated_at)
                VALUES (?, ?, 'stdio', ?, ?, ?)
                """,
                ("demo", "SeqGuard safe demo tools", command, _json([script_path]), utc_now()),
            )
            connection.execute(
                "INSERT INTO app_meta(key, value) VALUES ('demo_server_seeded', '1')"
            )

    def create_agent(
        self,
        agent_id: str,
        name: str,
        token_hash: str,
        daily_call_limit: int = 100,
        daily_spend_limit_usd: float = 5.0,
        estimated_cost_per_call_usd: float = 0.01,
        approval_timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        created_at = utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO agents
                    (id, name, token_hash, daily_call_limit, daily_spend_limit_usd,
                     estimated_cost_per_call_usd, approval_timeout_seconds, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    name,
                    token_hash,
                    daily_call_limit,
                    daily_spend_limit_usd,
                    estimated_cost_per_call_usd,
                    approval_timeout_seconds,
                    created_at,
                ),
            )
        return self.get_agent(agent_id) or {}

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            return _row_dict(connection.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone())

    def get_agent_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            return _row_dict(
                connection.execute("SELECT * FROM agents WHERE token_hash = ?", (token_hash,)).fetchone()
            )

    def list_agents(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT a.id, a.name, a.daily_call_limit, a.daily_spend_limit_usd,
                       a.estimated_cost_per_call_usd, a.approval_timeout_seconds,
                       a.created_at, COUNT(p.tool_name) AS permission_count
                FROM agents a
                LEFT JOIN agent_permissions p ON p.agent_id = a.id
                GROUP BY a.id
                ORDER BY a.created_at DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def update_agent_limits(
        self,
        agent_id: str,
        daily_call_limit: int,
        daily_spend_limit_usd: float,
        estimated_cost_per_call_usd: float,
        approval_timeout_seconds: int,
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE agents
                SET daily_call_limit = ?, daily_spend_limit_usd = ?,
                    estimated_cost_per_call_usd = ?, approval_timeout_seconds = ?
                WHERE id = ?
                """,
                (
                    daily_call_limit,
                    daily_spend_limit_usd,
                    estimated_cost_per_call_usd,
                    approval_timeout_seconds,
                    agent_id,
                ),
            )
        return self.get_agent(agent_id)

    def rotate_agent_token(self, agent_id: str, token_hash: str) -> bool:
        with self._connect() as connection:
            result = connection.execute(
                "UPDATE agents SET token_hash = ? WHERE id = ?", (token_hash, agent_id)
            )
        return result.rowcount == 1

    def get_permissions(self, agent_id: str) -> dict[str, str]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT tool_name, mode FROM agent_permissions WHERE agent_id = ?",
                (agent_id,),
            ).fetchall()
        return {row["tool_name"]: row["mode"] for row in rows}

    def set_permissions(self, agent_id: str, permissions: dict[str, str]) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM agent_permissions WHERE agent_id = ?", (agent_id,))
            connection.executemany(
                "INSERT INTO agent_permissions(agent_id, tool_name, mode) VALUES (?, ?, ?)",
                [(agent_id, tool_name, mode) for tool_name, mode in permissions.items()],
            )

    def add_upstream_server(self, server: dict[str, Any]) -> dict[str, Any]:
        updated_at = utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO upstream_servers
                    (id, name, transport, command, args_json, cwd,
                     env_names_json, url, auth_env, enabled, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    server["id"],
                    server["name"],
                    server["transport"],
                    server.get("command"),
                    _json(server.get("args", [])),
                    server.get("cwd"),
                    _json(server.get("env_names", [])),
                    server.get("url"),
                    server.get("auth_env"),
                    int(server.get("enabled", True)),
                    updated_at,
                ),
            )
        return self.get_upstream_server(server["id"]) or {}

    def get_upstream_server(self, server_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = _row_dict(
                connection.execute(
                    "SELECT * FROM upstream_servers WHERE id = ?", (server_id,)
                ).fetchone()
            )
        return self._decode_server(row) if row else None

    def list_upstream_servers(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM upstream_servers"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY name COLLATE NOCASE"
        with self._connect() as connection:
            rows = connection.execute(query).fetchall()
        return [self._decode_server(dict(row)) for row in rows]

    @staticmethod
    def _decode_server(row: dict[str, Any]) -> dict[str, Any]:
        row["args"] = json.loads(row.pop("args_json"))
        row["env_names"] = json.loads(row.pop("env_names_json"))
        row["enabled"] = bool(row["enabled"])
        return row

    def delete_upstream_server(self, server_id: str) -> bool:
        with self._connect() as connection:
            result = connection.execute(
                "DELETE FROM upstream_servers WHERE id = ?", (server_id,)
            )
            if result.rowcount != 1:
                return False
            prefix = f"{server_id}__"
            connection.execute(
                """
                DELETE FROM agent_permissions
                WHERE substr(tool_name, 1, ?) = ?
                """,
                (len(prefix), prefix),
            )
        return True

    def add_action_history(self, agent_id: str, action: dict[str, Any]) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO action_history(id, agent_id, action_json, created_at) VALUES (?, ?, ?, ?)",
                (uuid.uuid4().hex, agent_id, _json(action), utc_now()),
            )

    def recent_action_history(self, agent_id: str, limit: int = 8) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT action_json FROM action_history
                WHERE agent_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?
                """,
                (agent_id, limit),
            ).fetchall()
        return [json.loads(row["action_json"]) for row in reversed(rows)]

    def create_approval(
        self,
        agent_id: str,
        server_id: str,
        tool_name: str,
        tool_title: str,
        args_summary: dict[str, Any],
        reason: str,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        approval_id = uuid.uuid4().hex
        expires_at = (now + timedelta(seconds=timeout_seconds)).isoformat()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO approvals
                    (id, agent_id, server_id, tool_name, tool_title, args_summary_json,
                     reason, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    approval_id,
                    agent_id,
                    server_id,
                    tool_name,
                    tool_title,
                    _json(args_summary),
                    reason,
                    now.isoformat(),
                    expires_at,
                ),
            )
        return self.get_approval(approval_id) or {}

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = _row_dict(
                connection.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            )
        return self._decode_approval(row) if row else None

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM approvals"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._decode_approval(dict(row)) for row in rows]

    @staticmethod
    def _decode_approval(row: dict[str, Any]) -> dict[str, Any]:
        row["args_summary"] = json.loads(row.pop("args_summary_json"))
        return row

    def resolve_approval(self, approval_id: str, approved: bool) -> bool:
        status = "approved" if approved else "denied"
        now = utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE approvals SET status = 'expired', resolved_at = ?
                WHERE id = ? AND status = 'pending' AND expires_at <= ?
                """,
                (now, approval_id, now),
            )
            result = connection.execute(
                """
                UPDATE approvals SET status = ?, resolved_at = ?
                WHERE id = ? AND status = 'pending' AND expires_at > ?
                """,
                (status, now, approval_id, now),
            )
        return result.rowcount == 1

    def expire_approval(self, approval_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE approvals SET status = 'expired', resolved_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (utc_now(), approval_id),
            )

    def create_audit_event(
        self,
        agent_id: str,
        server_id: str,
        tool_name: str,
        status: str,
        reason: str,
        rule_id: str | None,
        score: float,
        args_summary: dict[str, Any],
        estimated_cost_usd: float,
    ) -> str:
        event_id = uuid.uuid4().hex
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO audit_events
                    (id, agent_id, server_id, tool_name, status, reason, rule_id,
                     score, args_summary_json, estimated_cost_usd, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    agent_id,
                    server_id,
                    tool_name,
                    status,
                    reason,
                    rule_id,
                    score,
                    _json(args_summary),
                    estimated_cost_usd,
                    utc_now(),
                ),
            )
        return event_id

    def finish_audit_event(
        self,
        event_id: str,
        status: str,
        reason: str,
        duration_ms: float | None = None,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE audit_events SET status = ?, reason = ?, duration_ms = ? WHERE id = ?",
                (status, reason, duration_ms, event_id),
            )

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT e.id, e.agent_id, a.name AS agent_name, e.server_id,
                       e.tool_name, e.status, e.reason, e.rule_id, e.score,
                       e.args_summary_json, e.duration_ms, e.estimated_cost_usd, e.created_at
                FROM audit_events e JOIN agents a ON a.id = e.agent_id
                ORDER BY e.created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        events = [dict(row) for row in rows]
        for event in events:
            event["args_summary"] = json.loads(event.pop("args_summary_json"))
        return events

    def reserve_usage(self, agent_id: str) -> tuple[str | None, str | None, float]:
        day = datetime.now(timezone.utc).date().isoformat()
        reservation_id = uuid.uuid4().hex
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            agent = connection.execute(
                "SELECT * FROM agents WHERE id = ?", (agent_id,)
            ).fetchone()
            if agent is None:
                connection.rollback()
                return None, "Agent no longer exists.", 0.0
            totals = connection.execute(
                """
                SELECT COUNT(*) AS call_count, COALESCE(SUM(estimated_cost_usd), 0) AS spend
                FROM usage_reservations
                WHERE agent_id = ? AND reserved_day = ? AND status IN ('pending', 'executed')
                """,
                (agent_id, day),
            ).fetchone()
            cost = float(agent["estimated_cost_per_call_usd"])
            if int(totals["call_count"]) >= int(agent["daily_call_limit"]):
                connection.rollback()
                return None, "Daily tool-call limit reached.", cost
            if float(totals["spend"]) + cost > float(agent["daily_spend_limit_usd"]):
                connection.rollback()
                return None, "Estimated daily spend limit would be exceeded.", cost
            connection.execute(
                """
                INSERT INTO usage_reservations
                    (id, agent_id, reserved_day, estimated_cost_usd, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', ?)
                """,
                (reservation_id, agent_id, day, cost, utc_now()),
            )
            connection.commit()
        return reservation_id, None, cost

    def finish_usage(self, reservation_id: str | None, executed: bool) -> None:
        if reservation_id is None:
            return
        status = "executed" if executed else "released"
        with self._connect() as connection:
            connection.execute(
                "UPDATE usage_reservations SET status = ?, completed_at = ? WHERE id = ?",
                (status, utc_now(), reservation_id),
            )

    def usage_summary(self, agent_id: str) -> dict[str, float | int]:
        day = datetime.now(timezone.utc).date().isoformat()
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS calls, COALESCE(SUM(estimated_cost_usd), 0) AS spend
                FROM usage_reservations
                WHERE agent_id = ? AND reserved_day = ? AND status = 'executed'
                """,
                (agent_id, day),
            ).fetchone()
        return {"calls": int(row["calls"]), "estimated_spend_usd": float(row["spend"])}

    def overview_counts(self) -> dict[str, int]:
        with self._connect() as connection:
            counts = {
                "agents": connection.execute("SELECT COUNT(*) FROM agents").fetchone()[0],
                "servers": connection.execute(
                    "SELECT COUNT(*) FROM upstream_servers WHERE enabled = 1"
                ).fetchone()[0],
                "pending_approvals": connection.execute(
                    "SELECT COUNT(*) FROM approvals WHERE status = 'pending'"
                ).fetchone()[0],
                "audit_events": connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                "blocked_calls": connection.execute(
                    "SELECT COUNT(*) FROM audit_events WHERE status = 'blocked'"
                ).fetchone()[0],
                "executed_calls": connection.execute(
                    "SELECT COUNT(*) FROM audit_events WHERE status = 'executed'"
                ).fetchone()[0],
            }
        return {key: int(value) for key, value in counts.items()}
