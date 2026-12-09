# SeqGuard

![Project status: experimental](https://img.shields.io/badge/status-experimental-orange)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

**A security gateway for MCP tool calls.** SeqGuard gives each agent its own identity and tool permissions, pauses selected actions for human approval, and records the decisions before forwarding calls to upstream MCP servers.

It is for developers who need a self-hosted control point between MCP-compatible agents and the tools they use. The dashboard and bundled sample server run locally; there is no hosted demo.

> [!WARNING]
> SeqGuard is experimental and intended for local evaluation. It is not production-hardened: the dashboard and management API have no user authentication or role-based access control. See [Security](#security).

## Contents

- [Features](#features)
- [Technology](#technology)
- [Architecture](#architecture)
- [Getting started](#getting-started)
- [Connect an MCP client](#connect-an-mcp-client)
- [Policies and approvals](#policies-and-approvals)
- [Configuration](#configuration)
- [API](#api)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Versioning and releases](#versioning-and-releases)
- [Deployment](#deployment)
- [Security](#security)
- [Contributing and support](#contributing-and-support)
- [License](#license)

## Features

- **Per-agent identity:** Bearer tokens identify MCP clients; tokens are shown once and only their SHA-256 hashes are stored.
- **Default-deny access:** Allow, deny, or require approval for each discovered tool. New and unconfigured tools stay unavailable.
- **Approval workflow:** Hold gated calls until an operator approves or denies them in the dashboard.
- **Sequence-aware risk checks:** Evaluate inferred actions against six risk categories and six sequence rules.
- **Audit history:** Record decisions, redacted argument summaries, latency, and estimated usage in SQLite.
- **Usage limits:** Set daily call and estimated-spend limits per agent. Spend is an estimate, not provider billing data.
- **Safe local demo:** Try discovery, forwarding, denial, and approval with sample tools. The demo's email and delete operations do not send email or delete data.
- **Synthetic scenario lab:** Evaluate the sequence rules against reproducible attack and benign scenarios. These results are not a production security benchmark.

## Technology

| Area | Technology |
| --- | --- |
| Runtime and API | Python 3.11+, FastAPI, Uvicorn |
| Agent integration | Model Context Protocol (MCP) SDK, Streamable HTTP |
| Upstream transports | stdio and Streamable HTTP |
| Dashboard | Jinja2, HTML, CSS, vanilla JavaScript |
| Persistence | SQLite |
| Tests and CI | `unittest`, GitHub Actions |

## Architecture

The MCP endpoint and dashboard/API are served by the same FastAPI process. MCP bearer tokens authenticate agent calls; they do **not** authenticate the dashboard or management API.

```mermaid
flowchart LR
    client[MCP client / agent] -->|Streamable HTTP + bearer token| app[FastAPI application]
    operator[Operator] -->|Dashboard and management API| app
    app --> gateway[MCP gateway]
    gateway --> policy[Permissions and sequence risk checks]
    policy -->|Allowed| upstream[Configured MCP servers]
    policy -->|Approval required| queue[Approval queue]
    queue -->|Approved| upstream
    gateway --> store[(SQLite)]
    app --> store
```

The gateway can enforce only calls routed through its MCP endpoint. An agent with a separate direct connection to an upstream can bypass SeqGuard.

## Getting started

Requires Python 3.11 or newer. From the project directory:

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

**macOS or Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:8000> for the dashboard. The API reference is at <http://127.0.0.1:8000/api/docs>. On startup, SeqGuard creates the local database and seeds the `demo` MCP server.

To try a safe tool call:

1. In **Agents & policies**, create an agent and copy its bearer token. It cannot be viewed again; rotate it if lost.
2. In **MCP servers**, discover the bundled `demo` server's tools.
3. Set `demo__search_documents` to **Allow** for that agent.
4. Connect an MCP client as described below and call `search_documents`.
5. To test approvals, set a simulated delete tool to **Approval**, call it, and resolve the request in the dashboard. The sample delete operation has no side effects.

## Connect an MCP client

Configure the client to use SeqGuard's Streamable HTTP endpoint and the agent's token. Example configuration:

```json
{
  "mcpServers": {
    "seqguard": {
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_AGENT_TOKEN"
      }
    }
  }
}
```

Replace `YOUR_AGENT_TOKEN` with the one-time token. MCP host configuration formats vary; use the equivalent endpoint and authorization-header settings for your client. The client sees only tools allowed by that agent's policy.

## Policies and approvals

| Policy | Behavior |
| --- | --- |
| **Deny** | Reject the call without forwarding it upstream. |
| **Allow** | Permit the call subject to risk checks and configured usage limits. |
| **Approval** | Wait for an operator's decision before forwarding. |

Unconfigured tools are denied. A sequence rule may also block a call before it reaches an upstream. Pending approvals expire after the configured timeout; pending calls are expired on gateway restart and are never replayed automatically.

Risk checks cover sensitive-file access, unsafe command execution, excessive permissions, unauthorized tool use, data leakage, and prompt injection. The runtime infers actions from generic MCP tool names and arguments, so classification is heuristic. Standard MCP calls do not reliably provide prompt-injection provenance; live attribution for the S2 rule is limited, and the scenario lab uses synthetic inputs.

Approval and audit records contain redacted and truncated argument summaries. Raw arguments remain in memory while approval is pending. Daily limits reserve estimated usage before forwarding and release the reservation if a call is denied or fails.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `SEQGUARD_DB` | `data/seqguard.db` | SQLite database path. |
| Upstream environment variable names | None | Configure names in the dashboard for stdio environment values or an HTTP bearer credential. Set the values in the SeqGuard process environment before startup. |

SeqGuard does not load a `.env` file automatically. For example, set an upstream credential in PowerShell before starting the app:

```powershell
$env:MY_MCP_TOKEN = "your-upstream-token"
python app.py
```

Enter `MY_MCP_TOKEN`—not its value—in the upstream server configuration. The actual value is read from the process environment and is not stored in SQLite.

## API

The interactive OpenAPI documentation is available at <http://127.0.0.1:8000/api/docs>.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/health` | Service status |
| `GET /api/overview` | Counts, tool discovery status, and recent events |
| `/api/agents` | Create/list agents and rotate tokens |
| `/api/agents/{id}/policy` | Read or update tool permissions and usage limits |
| `/api/servers` | Configure or remove upstream MCP servers |
| `GET /api/tools` | Discover upstream tools |
| `/api/approvals` and `/api/approvals/{id}/resolve` | List and resolve pending requests |
| `GET /api/audit` | Read recent decisions |
| `/api/scenarios`, `/api/run`, `/api/scenarios/{id}/run`, `/api/evaluate` | Synthetic scenario lab |

## Project structure

```text
.
├── app.py                    # FastAPI dashboard, control API, and MCP mount
├── mcp_gateway.py            # MCP auth, policy enforcement, approvals, forwarding
├── seqguard.py               # Risk categories and sequence rules
├── storage.py                # SQLite persistence
├── version.py                # Canonical application version
├── scenarios.py              # Synthetic evaluation scenarios
├── CHANGELOG.md              # Unreleased and published changes
├── examples/
│   └── demo_mcp_server.py    # Side-effect-free sample MCP tools
├── templates/                # Dashboard HTML
├── static/                   # Dashboard JavaScript and CSS
└── tests/                    # Unit and integration tests
```

## Testing

Run the test suite from the project directory:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions also checks Python compilation and dependencies, then runs the tests on Windows and Linux with Python 3.11 and 3.12.

## Versioning and releases

SeqGuard uses semantic versioning. The current development version is **0.2.0**, defined in [`version.py`](./version.py) and shared by the HTTP API and MCP server. No Git tags or GitHub Releases have been published yet; check the [Releases page](https://github.com/tharinduxd0/SeqGuard/releases) for published versions.

Before `1.0.0`, minor releases may include breaking changes; patch releases are for compatible fixes. Each user-visible change is recorded under `[Unreleased]` in the [changelog](./CHANGELOG.md). The version advances when preparing a release, not for every commit. See [Contributing](./CONTRIBUTING.md#commits-and-releases) for the release steps.

## Deployment

There is no production deployment configuration yet. The app binds to `127.0.0.1:8000` by default. Keep it on loopback for local evaluation; do not expose it directly to a network.

## Security

SeqGuard is an early self-hosted gateway, not a certified or complete security boundary.

- The dashboard and management API have no user authentication or role-based access control. The MCP bearer token protects MCP calls only.
- The default loopback binding does not make the management interface safe to expose through a proxy or public network.
- Upstream stdio servers run with the gateway process's OS-user permissions. SeqGuard does not sandbox agents, upstream servers, the filesystem, or network access.
- Heuristic risk classification and argument redaction can miss or misclassify actions.
- Estimated spending is not a billing control, and synthetic evaluation results do not prove production security.

Review [SECURITY.md](./SECURITY.md) for vulnerability reporting. Rotate any credentials that have been exposed, and only configure upstream servers you trust.

## Contributing and support

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request. Use the repository's Issues tab for bugs and feature requests; report vulnerabilities privately as described in [SECURITY.md](./SECURITY.md).

## License

SeqGuard is licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
