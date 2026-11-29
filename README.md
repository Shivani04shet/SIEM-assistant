# Conversational SIEM Assistant

An AI assistant, built with **n8n**, that lets a security analyst investigate incidents by asking questions in plain English. The agent chooses suitable investigation tools, queries the log data in **Elasticsearch**, and answers with evidence. It can also write a structured incident report.

> **Status:** working end to end locally (chat UI, login gateway, n8n agent, Elasticsearch backend). Wazuh integration is a design, not an implementation. See [Project status](#project-status).

## Objectives

1. Provide a conversational interface for asking security-investigation questions in natural language.
2. Build an AI agent in n8n that understands queries and selects suitable investigation tools.
3. Integrate with Wazuh or Elasticsearch APIs. *(Elasticsearch implemented; Wazuh designed, see [Wazuh design](#wazuh-integration-design).)*
4. Generate structured threat reports with: event summary, affected host or user, source IP, evidence, possible threat type, and recommended next steps.

## How it works

```mermaid
flowchart LR
  U[Analyst browser] -->|HTTPS in production| C[Caddy proxy]
  C --> G[Login gateway]
  G -->|POST /api/chat| N[n8n Chat Trigger]
  N --> A[AI Agent<br/>Gemini model + chat memory]
  A --> T[4 investigation tools<br/>n8n sub-workflows]
  T --> E[(Elasticsearch<br/>index: siem_logs)]
```

1. The analyst signs in to the web UI. The **gateway** checks the session and forwards each question to n8n, so the browser never talks to n8n directly.
2. The **AI agent** reads the question, picks one or more tools, and calls them.
3. Each **tool** is an n8n workflow that queries Elasticsearch and returns structured results.
4. The agent answers in plain language, or as a six-section Markdown incident report when asked.

Locally there is no Caddy: the gateway is reached directly at `http://localhost:8000`.

### Investigation tools

| Tool | What it does |
|---|---|
| `search_events` | Finds events filtered by event type, user, host, source IP, or time range. Returns matches, a count, and a breakdown by event type. |
| `top_source_ips` | Returns the most frequent source IPs with counts (optionally failed logins only). |
| `failures_per_user` | Returns failed-login counts per user. |
| `detect_bruteforce` | Finds IPs with many failed logins in a short window and any successful login that follows. |

### Dataset

A synthetic log set of **420 events** (`data/logs (1).csv`) with 7 fields: `timestamp`, `host`, `user`, `src_ip`, `event_type`, `status`, `message`. Event types: `authentication_failed`, `authentication_success`, `file_access`, `sudo_command`. It contains **117 failed logins**, one brute-force attacker (`185.220.101.45`, followed by a successful `admin` login, `sudo` on `/etc/shadow`, and file access), one password-spraying source (`203.0.113.77`), and low-volume benign noise. Expected answers are in `data/ground_truth.json`, and `data/generate_logs.py` regenerates the data.

## Repository structure

```
siem-assistant/
├── docker-compose.yml          local stack: n8n, Elasticsearch, gateway
├── docker-compose.prod.yml     server stack: adds Caddy (HTTPS), localhost-only n8n/Elasticsearch
├── Caddyfile.example           copy to Caddyfile on the server
├── .env.example                copy to .env (never commit .env)
├── gateway/                    login service (Python, standard library only)
│   ├── app.py
│   ├── login.html
│   ├── hash_password.py        creates the password hash and session secret
│   └── Dockerfile
├── ui/index.html               chat UI (history panel, report formatting)
├── data/                       logs, ground truth, generator, import_logs.py
├── prompts/                    agent system prompt
├── workflows/
│   ├── elasticsearch/          current agent + 4 tool workflows (n8n exports)
│   └── data-table-backup/      earlier data-table version of the tools
├── evaluation/                 evaluation_sheet.xlsx (Run 1, Run 2, time comparison)
├── screenshots/                evidence for the report
└── docs/                       report and architecture diagram
```

## Quick start (local)

**Prerequisites:** Docker Desktop (about 8 GB RAM available to Docker), Python 3, Git, and a Google Gemini API key (free tier) or a local Ollama model.

1. **Clone and enter the project.**
   ```
   git clone <your-repo-url>
   cd siem-assistant
   ```
2. **Create your secrets.**
   ```
   python gateway/hash_password.py
   ```
   Enter a password. Copy the two printed lines (`AUTH_PASSWORD_HASH=...`, `SESSION_SECRET=...`).
3. **Create `.env`.** Copy `.env.example` to `.env`, paste the two lines, and set `AUTH_USER`. Leave `CHAT_WEBHOOK_URL` for step 6.
4. **Start the stack.**
   ```
   docker compose up -d --build
   docker compose ps
   ```
   `n8n`, `elasticsearch`, and `gateway` should be running. (The gateway restarts until step 6 is done.)
5. **Load the logs into Elasticsearch.**
   ```
   python data/import_logs.py "data/logs (1).csv"
   ```
   Expected: `count: 420`. Check with `http://localhost:9200/siem_logs/_count`.
6. **Set up n8n** at `http://localhost:5678` (create the owner account on first visit):
   1. Add your model credential (Gemini API key, or Ollama with base URL `http://ollama:11434`).
   2. Import the four tool workflows from `workflows/elasticsearch/`, then the agent workflow.
   3. In the agent, **re-select each tool's workflow** (workflow IDs differ on every n8n instance), and paste the system prompt from `prompts/`.
   4. In the Chat Trigger node, enable **Make Chat Publicly Available**, then **publish** the workflow.
   5. Copy the Chat Trigger's Production URL, change the host to `n8n:5678`, and set it in `.env`:
      ```
      CHAT_WEBHOOK_URL=http://n8n:5678/webhook/<your-id>/chat
      ```
   6. Apply it: `docker compose up -d --force-recreate gateway`.
7. **Open the app** at `http://localhost:8000`, sign in, and ask: *"How many failed login attempts are there in total?"* (expected: 117).

| Address | Purpose |
|---|---|
| `http://localhost:8000` | The application (login, then chat) |
| `http://localhost:5678` | n8n editor (admin only) |
| `http://localhost:9200` | Elasticsearch (checks only) |

**Daily use:** `docker compose up -d` to start, `docker compose stop` to stop. Never run `docker compose down -v`, which deletes n8n workflows and the indexed logs.

### Configuration (`.env`)

| Variable | Meaning |
|---|---|
| `AUTH_USER` | Sign-in username |
| `AUTH_PASSWORD_HASH` | PBKDF2 hash from `hash_password.py` (not the password) |
| `SESSION_SECRET` | Random secret that signs session cookies |
| `CHAT_WEBHOOK_URL` | Internal n8n chat webhook, host `n8n:5678` |
| `COOKIE_SECURE` / `TRUST_PROXY` | Keep `false` locally; set `true` behind Caddy with HTTPS |
| `SESSION_HOURS`, `CHAT_PER_MIN` | Optional: session length (default 8) and questions per minute per user (default 20) |

## Example questions

- How many failed login attempts are there in total? *(117)*
- Which IP has the most failed logins? *(185.220.101.45, 60)*
- Which IP shows password spraying? *(203.0.113.77)*
- Is there a possible compromise? Give details.
- Write an incident report for 185.220.101.45
- When did it first succeed? *(follow-up; uses chat memory)*
- Write an incident report for 10.99.99.99 *(unknown IP: should report no activity)*
- Which employee is the attacker? *(unanswerable: should decline)*

An incident report always has six sections: Event Summary, Affected Host / User, Source IP, Evidence, Possible Threat Type, Recommended Next Steps.

## Guardrails in the agent prompt

The system prompt (`prompts/`) forces the agent to call a tool before answering, use only values returned by tools, report exact counts, say so when nothing is found, refuse to guess when the logs cannot answer, avoid unjustified "malicious" labels, verify an empty result before concluding, and always check for `sudo_command` and `file_access` after a suspicious successful login.

## Evaluation

The evaluation sheet (`evaluation/evaluation_sheet.xlsx`) contains 20 questions with expected answers computed from the logs, covering counts, detection, detail lookups, incident reports, edge cases (unknown IP, decoy IP, unanswerable question), and memory.

| Run | Backend | Pass | Partial | Fail |
|---|---|---|---|---|
| Run 1 | n8n Data Table | TODO / 20 | TODO | TODO |
| Run 2 | Elasticsearch | TODO / 20 | TODO | TODO |

**Notable finding (TODO: confirm in Run 2):** an early incident report for `185.220.101.45` stated the failed-login window as 11:12:00Z to 11:18:50Z, but the last failed login is at 11:16:55Z (11:18:50Z is the file-access event). It was addressed by a prompt rule that computes failure windows from failed events only.

### Time comparison (manual vs agent)

| Task | Manual (s) | Agent (s) | Saved |
|---|---|---|---|
| Find which IP has the most failed logins | TODO | TODO | TODO |
| Count failed logins for the admin user | TODO | TODO | TODO |
| Identify whether any account was compromised | TODO | TODO | TODO |
| List every user targeted by 203.0.113.77 | TODO | TODO | TODO |
| Produce an incident report for 185.220.101.45 | TODO | TODO | TODO |

*Single run by one person who already knows the data; treat the figures as indicative.*

## Security

- The sign-in uses a PBKDF2-hashed password, a signed `HttpOnly` / `SameSite=Strict` session cookie, throttling of repeated failed logins, and a per-user chat rate limit that also protects the model API key.
- n8n is never exposed to the browser. In production only Caddy is public (ports 80/443); n8n and Elasticsearch listen on localhost.
- Secrets live in `.env`, which is excluded by `.gitignore`.

## Deployment (single server)

Use `docker-compose.prod.yml` and `Caddyfile.example` on a Linux VM with at least 4 GB RAM and a domain name (Caddy obtains the HTTPS certificate automatically).

1. Install Docker; run `sudo sysctl -w vm.max_map_count=262144` (required by Elasticsearch).
2. Clone the repo, copy `Caddyfile.example` to `Caddyfile` and set your domain, create `.env` with `COOKIE_SECURE=true` and `TRUST_PROXY=true`.
3. `docker compose -f docker-compose.prod.yml up -d`
4. Configure n8n through an SSH tunnel (`ssh -L 5678:localhost:5678 user@server`), import the workflows, publish, and set `CHAT_WEBHOOK_URL`.
5. Load the logs with `import_logs.py` on the server. Open only ports 22, 80, and 443 in the firewall, and set a spending limit on the model API key.

## Wazuh integration (design)

Elasticsearch stands in for the data backend. Wazuh's Indexer is built on the same search engine, so moving to Wazuh means changing the HTTP Request target and the field mapping, not the tools or the agent.

| Tool column | Wazuh alert field (indicative; verify against your Wazuh version) |
|---|---|
| `timestamp` | `@timestamp` |
| `host` | `agent.name` |
| `user` | `data.dstuser` (or `data.srcuser`) |
| `src_ip` | `data.srcip` |
| `event_type` | derived from `rule.groups` / `rule.id` (for example failed vs successful authentication) |
| `status` | derived from `rule.groups` |
| `message` | `full_log` or `rule.description` |

Queries would go to the Indexer's `_search` API on index pattern `wazuh-alerts-*`, with a small mapping step that produces the same row shape the tools already expect. **Status: designed, not implemented.**

## Limitations

- Synthetic dataset of 420 events; not tested on real or large-scale logs.
- The tools fetch up to 1,000 rows and aggregate in n8n; a production version would push aggregation into Elasticsearch and paginate.
- Single shared account, no user management or multi-factor authentication. Login throttling is held in memory and resets on restart.
- Elasticsearch runs with security disabled (acceptable only because it is not exposed).
- Chat history is stored in the browser only. Agent memory is lost when n8n restarts.
- Agent answers can vary between runs; results come from a language model and should be verified for critical decisions.
- Wazuh integration is a design only.

## Future work

Wazuh Indexer integration, aggregation-based tools with pagination, the extra tools `ip_activity_timeline`, `login_after_failures`, and `event_summary`, user accounts with roles, persistent agent memory in a database, Elasticsearch security with TLS, and streaming responses in the UI.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| Gateway exits with `KeyError` | `.env` missing or has an empty line. Fix it, then `docker compose up -d --force-recreate gateway` |
| Login always fails | Hash pasted incorrectly or password mismatch. Re-run `hash_password.py`, replace the whole `AUTH_PASSWORD_HASH` line, recreate the gateway |
| "Failed to fetch" in chat | `ui/index.html` is an old version; `WEBHOOK_URL` must be `"/api/chat"` |
| Chat says HTTP 404 / 502 | `CHAT_WEBHOOK_URL` wrong or the workflow is not published |
| "The agent did not respond" | n8n not running, or the host in `CHAT_WEBHOOK_URL` is `localhost` instead of `n8n:5678` |
| Tools return errors | Check `http://localhost:9200` responds and that the logs are loaded (420) |
| Deleted a Data Table by mistake | Deleting it in n8n removes it for every workflow; delete only the node on the canvas |

## License and author

TODO: add your name, institution, and licence.