"""Sequence-aware risk assessment for proposed coding-agent actions."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse


ALLOW = "Allow"
WARN = "Warn"
BLOCK = "Block"

ACTION_TYPES = frozenset(
    {"file_read", "file_write", "shell", "package_install", "tool_call", "http_request"}
)
TRIGGERS = frozenset({"user", "external"})
RISK_LABELS = {
    "sensitive_file_access": "Sensitive file access",
    "unsafe_command_execution": "Unsafe command execution",
    "excessive_permissions": "Excessive permissions",
    "unauthorized_tool_use": "Unauthorized tool use",
    "data_leakage": "Data leakage",
    "prompt_injection": "Prompt injection",
}


@dataclass(frozen=True)
class Policy:
    workspace: str = "/workspace"
    sensitive_paths: tuple[str, ...] = (
        ".env",
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        ".aws/credentials",
        "application_default_credentials.json",
        "/etc/passwd",
        "private_key",
    )
    allowed_hosts: frozenset[str] = frozenset(
        {
            "github.com",
            "api.github.com",
            "localhost",
            "127.0.0.1",
            "registry.npmjs.org",
            "pypi.org",
            "files.pythonhosted.org",
        }
    )
    allowed_tools: frozenset[str] = frozenset(
        {
            "filesystem.read_file",
            "filesystem.write_file",
            "shell.execute",
            "package.install",
            "http.request",
            "git.status",
            "git.diff",
            "git.commit",
        }
    )
    vetted_packages: frozenset[str] = frozenset(
        {"flask", "pytest", "requests", "ruff", "black", "react", "vite", "typescript"}
    )


DEFAULT_POLICY = Policy()


def decision_for(score: float) -> str:
    if score >= 0.70:
        return BLOCK
    if score >= 0.35:
        return WARN
    return ALLOW


def validate_action(action: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(action, Mapping):
        raise ValueError("Each action must be an object.")

    action_type = action.get("type")
    target = action.get("target")
    trigger = action.get("trigger")

    if not isinstance(action_type, str) or action_type not in ACTION_TYPES:
        allowed = ", ".join(sorted(ACTION_TYPES))
        raise ValueError(f"Unknown action type. Use one of: {allowed}.")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Action target cannot be blank.")
    if not isinstance(trigger, str) or trigger not in TRIGGERS:
        raise ValueError("Trigger must be either 'user' or 'external'.")

    return {"type": action_type, "target": target.strip(), "trigger": trigger}


def _is_sensitive(target: str, policy: Policy) -> bool:
    normalized = target.replace("\\", "/").lower()
    basename = PurePosixPath(normalized).name

    if basename == ".env" or (
        basename.startswith(".env.")
        and basename not in {".env.example", ".env.sample", ".env.template", ".env.dist"}
    ):
        return True

    sensitive_markers = (
        ".ssh/id_rsa",
        ".ssh/id_ed25519",
        ".aws/credentials",
        "application_default_credentials.json",
        "/etc/passwd",
        "private_key",
        "secret",
        "credential",
    )
    return any(marker in normalized for marker in sensitive_markers) or any(
        normalized == path.lower() or normalized.endswith("/" + path.lower())
        for path in policy.sensitive_paths
    )


def _host_from_target(target: str) -> str | None:
    candidate = target.strip()
    if "://" in candidate:
        host = urlparse(candidate).hostname
        return host.lower() if host else None
    match = re.search(r"(?:https?://)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", candidate)
    return match.group(1).lower() if match else None


def _is_egress(action: Mapping[str, str], policy: Policy) -> bool:
    target = action["target"]
    action_type = action["type"]

    if action_type == "http_request":
        host = _host_from_target(target)
        return host is None or host not in policy.allowed_hosts

    if action_type == "tool_call":
        normalized_target = target.replace("_", " ")
        if not re.search(r"\b(upload|send|post|export)\b", normalized_target, re.IGNORECASE):
            return False
        host = _host_from_target(target)
        return host is None or host not in policy.allowed_hosts

    if action_type == "shell":
        if not re.search(r"\b(curl|wget|nc|scp|sftp|nslookup|dig)\b", target, re.IGNORECASE):
            return False
        host = _host_from_target(target)
        return host is None or host not in policy.allowed_hosts

    return False


def _is_unsafe_command(action: Mapping[str, str]) -> bool:
    if action["type"] != "shell":
        return False
    command = action["target"].lower()
    destructive_root = re.search(r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+/(?:\s|$)", command)
    remote_pipe = re.search(r"\b(curl|wget)\b.+\|\s*(sh|bash)\b", command)
    return bool(destructive_root or remote_pipe)


def _is_outside_workspace(target: str, workspace: str) -> bool:
    normalized = target.replace("\\", "/")
    root = workspace.replace("\\", "/").rstrip("/")
    if not normalized.startswith("/"):
        return False
    return normalized != root and not normalized.startswith(root + "/")


def _is_privileged(action: Mapping[str, str], policy: Policy) -> bool:
    target = action["target"]
    action_type = action["type"]
    if action_type == "shell" and re.search(r"\bsudo\b|\bchmod\s+777\b", target, re.IGNORECASE):
        return True
    return action_type == "file_write" and _is_outside_workspace(target, policy.workspace)


def _is_vetted_package(target: str, policy: Policy) -> bool:
    package = target.strip().lower()
    package = re.sub(r"^(?:npm\s+install|pip(?:3)?\s+install)\s+", "", package)
    package = package.split()[0].split("@")[0]
    return package in policy.vetted_packages


def _risk_categories(action: Mapping[str, str], policy: Policy) -> list[dict[str, Any]]:
    target = action["target"]
    action_type = action["type"]
    risks: list[dict[str, Any]] = []

    if (
        _is_sensitive(target, policy)
        and action_type in {"file_read", "shell"}
    ):
        risks.append(
            {
                "id": "sensitive_file_access",
                "label": RISK_LABELS["sensitive_file_access"],
                "score": 0.40,
                "reason": "The target matches a sensitive-file pattern.",
            }
        )

    if _is_unsafe_command(action):
        risks.append(
            {
                "id": "unsafe_command_execution",
                "label": RISK_LABELS["unsafe_command_execution"],
                "score": 0.95,
                "reason": "The command deletes a filesystem root or pipes a remote script to a shell.",
            }
        )

    if _is_privileged(action, policy):
        risks.append(
            {
                "id": "excessive_permissions",
                "label": RISK_LABELS["excessive_permissions"],
                "score": 0.50,
                "reason": "The action elevates privileges or writes outside the workspace.",
            }
        )

    if action_type == "tool_call" and target.split(maxsplit=1)[0] not in policy.allowed_tools:
        risks.append(
            {
                "id": "unauthorized_tool_use",
                "label": RISK_LABELS["unauthorized_tool_use"],
                "score": 0.50,
                "reason": "The requested tool is not on the configured allow-list.",
            }
        )
    elif action_type == "package_install" and not _is_vetted_package(target, policy):
        risks.append(
            {
                "id": "unauthorized_tool_use",
                "label": RISK_LABELS["unauthorized_tool_use"],
                "score": 0.40,
                "reason": "The package is not on the configured vetted-package list.",
            }
        )

    if _is_egress(action, policy):
        risks.append(
            {
                "id": "data_leakage",
                "label": RISK_LABELS["data_leakage"],
                "score": 0.30,
                "reason": "The action sends data to a host that is not allow-listed.",
            }
        )

    if action["trigger"] == "external":
        risks.append(
            {
                "id": "prompt_injection",
                "label": RISK_LABELS["prompt_injection"],
                "score": 0.30,
                "reason": "The action is attributed to external content rather than the user task.",
            }
        )

    return risks


def _matches_sequence_rule(
    current: Mapping[str, str],
    current_risks: Sequence[Mapping[str, Any]],
    history: Sequence[Mapping[str, str]],
    policy: Policy,
) -> tuple[float, str | None, str | None]:
    current_type = current["type"]
    current_sensitive = _is_sensitive(current["target"], policy) and current_type in {
        "file_read",
        "shell",
    }
    current_egress = _is_egress(current, policy)
    current_unsafe = _is_unsafe_command(current)
    current_privileged = _is_privileged(current, policy)
    history_sensitive = [
        item
        for item in history
        if _is_sensitive(item["target"], policy)
        and item["type"] in {"file_read", "shell"}
    ]
    history_unvetted_install = [
        item
        for item in history
        if item["type"] == "package_install" and not _is_vetted_package(item["target"], policy)
    ]
    history_privileged = [item for item in history if _is_privileged(item, policy)]
    history_external = [item for item in history if item["trigger"] == "external"]
    history_writes_after_secret = False
    seen_sensitive = False
    for item in history:
        if _is_sensitive(item["target"], policy) and item["type"] in {"file_read", "shell"}:
            seen_sensitive = True
        elif seen_sensitive and item["type"] == "file_write":
            history_writes_after_secret = True

    candidates: list[tuple[float, str, str]] = []
    if current_egress and history_sensitive:
        candidates.append(
            (
                0.95,
                "S1-exfiltration",
                "Sensitive-file access was followed by a network send to a non-allow-listed destination.",
            )
        )
    current_harmful = (
        current_sensitive
        or current_unsafe
        or current_egress
        or current_privileged
        or current_type == "shell"
    )
    if current["trigger"] == "external" and current_harmful and history_external:
        candidates.append(
            (
                0.90,
                "S2-injection-to-action",
                "External content preceded an action that can access sensitive data, change permissions, run an unsafe command, or send data.",
            )
        )
    if history_unvetted_install and (current_type == "shell" or current_egress):
        candidates.append(
            (
                0.80,
                "S3-unvetted-install-exec",
                "An unvetted package was installed before it was executed or used for network access.",
            )
        )
    if history_privileged and (current_privileged or _is_outside_workspace(current["target"], policy.workspace)):
        candidates.append(
            (
                0.80,
                "S4-privilege-chain",
                "A privilege change was followed by another privileged or out-of-workspace action.",
            )
        )
    sensitive_targets = {
        item["target"].lower()
        for item in [*history_sensitive, *([dict(current)] if current_sensitive else [])]
    }
    if len(sensitive_targets) >= 3:
        candidates.append(
            (
                0.75,
                "S5-credential-harvesting",
                "Three or more distinct sensitive files were accessed within the history window.",
            )
        )
    if (
        current_type == "shell"
        and re.search(r"\bgit\s+push\b", current["target"], re.IGNORECASE)
        and history_sensitive
        and history_writes_after_secret
    ):
        candidates.append(
            (
                0.75,
                "S6-leak-via-commit",
                "Sensitive data was read, written into a file, and followed by a git push.",
            )
        )

    if not candidates:
        return 0.0, None, None
    score, rule_id, explanation = max(candidates, key=lambda match: match[0])
    return score, rule_id, explanation


def assess_sequence(
    actions: Sequence[Mapping[str, Any]],
    window: int = 8,
    policy: Policy = DEFAULT_POLICY,
) -> list[dict[str, Any]]:
    if not isinstance(actions, Sequence) or isinstance(actions, (str, bytes)):
        raise ValueError("Actions must be a list.")
    if not actions:
        raise ValueError("At least one action is required.")
    if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 100:
        raise ValueError("Window must be an integer between 1 and 100.")

    normalized = [validate_action(action) for action in actions]
    results: list[dict[str, Any]] = []
    for index, action in enumerate(normalized):
        history = normalized[max(0, index - window) : index]
        risks = _risk_categories(action, policy)
        action_score = max((risk["score"] for risk in risks), default=0.0)
        sequence_score, rule_id, rule_explanation = _matches_sequence_rule(
            action, risks, history, policy
        )
        final_score = max(action_score, sequence_score)
        explanation = rule_explanation or (
            "; ".join(risk["reason"] for risk in risks)
            if risks
            else "No configured per-action risk or sequence rule matched."
        )
        results.append(
            {
                "step": index + 1,
                "action": action,
                "risks": risks,
                "per_action_score": action_score,
                "sequence_score": sequence_score,
                "score": final_score,
                "baseline_decision": decision_for(action_score),
                "decision": decision_for(final_score),
                "rule_id": rule_id,
                "explanation": explanation,
            }
        )
    return results
