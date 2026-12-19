# ELK Security Monitoring & Detection Lab

A local SOC lab that turns real web attack traffic into parsed logs, Kibana
detection alerts and incident-response evidence.

**Attack scripts → Nginx JSON logs → Filebeat → Elasticsearch → Kibana detection rules → alerts → triage runbook**

Validated on macOS arm64 with Docker Compose, Elastic Stack `8.19.26`, Nginx
`1.29-alpine`, MariaDB `11.4` and DVWA.

## Highlights

- **Real traffic, real alerts, no fabricated logs** — 5 custom detection rules
  produced **10 alerts (7 High, 3 Medium)** from scripted SQLi, XSS, LFI, command
  injection and brute-force traffic on a clean rebuild (`make verify-detections`).
- **End-to-end detection engineering** — ECS-style Nginx JSON logs, Filebeat
  ingestion into `logs-nginx.access-*`, Kibana data view, detection rules,
  MITRE ATT&CK mapping, alert verification and a SOC triage runbook.
- **Rules as code** — all detection rules live in
  [`detections/rules/`](detections/rules) and are loaded idempotently into Kibana
  by `scripts/setup-detections.sh`; a clean stack rebuild reproduces them.
- **Isolated attack target** — DVWA and MariaDB publish no host ports; Nginx is
  the single entry point and log choke point. Only Nginx, Elasticsearch and
  Kibana bind to `127.0.0.1`.
- **Evidence first** — screenshots and command outputs were captured from the
  running stack: [`docs/evidence.md`](docs/evidence.md).

![Alerts overview in Kibana](docs/assets/03-alerts-overview.png)

## Architecture

```mermaid
flowchart LR
    attacker["Attack scripts\n(scripts/attacks/*.sh)"] -->|"HTTP :8081"| nginx["Nginx reverse proxy\nJSON access log"]
    nginx -->|"proxy_pass"| dvwa["DVWA\n(intentionally vulnerable)"]
    dvwa --> db[("MariaDB 11.4")]
    nginx -->|"nginx-logs volume\naccess.json.log"| filebeat["Filebeat 8.19.26\nfilestream + ndjson"]
    filebeat -->|"logs-nginx.access-default"| es[("Elasticsearch 8.19.26\nsingle node, basic auth")]
    es --> kibana["Kibana 8.19.26\nDiscover + Detection Engine"]
    kibana --> alerts[(".alerts-security.alerts-default")]
    rules["detections/rules/*.json"] -->|"setup-detections.sh"| kibana
```

More detail: [`docs/architecture.md`](docs/architecture.md).

## Detection rules

Rules run every minute over the previous two minutes on `logs-nginx.access-*`.

| Rule ID | Type | Severity / risk | MITRE ATT&CK | Detects |
|---|---|---|---|---|
| `nginx-web-sqli` | query | High / 73 | T1190 | SQL quote + SQL keywords in `url.query` |
| `nginx-web-xss` | query | Medium / 47 | T1059.007 | Encoded script/HTML tags and JS handlers in `url.query` |
| `nginx-web-lfi` | query | High / 73 | T1083 | Traversal sequences and sensitive file paths in `url.query` |
| `nginx-web-cmdi` | query | High / 73 | T1059 | Shell metacharacters + OS commands in `url.query` |
| `nginx-web-login-bruteforce` | threshold | Medium / 47 | T1110 | ≥ 5 POST `/login.php` 302 from one `source.ip` in 2 minutes |

Detection logic, encoding notes and tuning: [`docs/detections.md`](docs/detections.md).

## Quick start

Requires Docker Compose v2, `make`, `curl`, `python3`; ports `8081`, `5601`,
`9200` free; about 4 GB Docker memory recommended.

```sh
make up                 # start stack, init DVWA, create data view and rules
make verify-detections  # send real attacks and wait for all 5 rules to alert
```

| Service | URL | Local demo credentials |
|---|---|---|
| Kibana UI | http://localhost:5601 | `elastic` / `ELASTIC_PASSWORD` from `.env` (`local-demo-elastic` default) |
| DVWA via Nginx | http://localhost:8081 | `admin` / `password` |
| Elasticsearch API | http://localhost:9200 | `elastic` / `ELASTIC_PASSWORD`; unauthenticated requests return `401` |

> Use `elastic` for the Kibana UI. `kibana_system` is the internal service
> account Kibana uses to connect to Elasticsearch and cannot access the UI.
> `.env` is git-ignored; demo credentials must be changed for anything real.

Other targets: `make attacks`, `make setup-detections`, `make down` (keep
volumes), `make reset` (delete volumes), `make status`, `make logs`. Full setup
and design notes: [`docs/architecture.md`](docs/architecture.md).

## Scope and limitations

- Local demo only: Elasticsearch basic auth is enabled but **TLS is off**,
  single node, ES heap 1 GB; do not expose to untrusted networks.
- Detection source is Nginx access logs only: POST bodies are not logged, there
  is no WAF/IDS/endpoint telemetry, and encoded/query-string rules can miss
  double-encoding or unusual evasions.
- The brute-force rule matches `POST /login.php` with status `302`; DVWA returns
  `302` for both successful and failed logins, so its count includes successful
  logins too (documented in [`docs/detections.md`](docs/detections.md)).
- Filebeat and the demo UI use `elastic` credentials instead of dedicated
  least-privilege users; alerts stay in Kibana with no external notifications.

## Documentation

- [Architecture](docs/architecture.md) — components, data flow, auth, isolation,
  design decisions
- [Detections](docs/detections.md) — rule queries, encoding, tuning, rules-as-code
- [Evidence](docs/evidence.md) — verified outputs and Kibana screenshots
- [Triage runbook](docs/runbooks/web-attack-triage.md) — SOC alert triage and
  per-rule playbooks
