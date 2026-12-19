# Architecture

## Purpose

This lab demonstrates an end-to-end web attack detection pipeline on a local
machine: a deliberately vulnerable target receives real attack traffic, the
reverse proxy records structured JSON logs, Filebeat ships them to
Elasticsearch, and Kibana detection rules turn matching requests into alerts
for SOC-style triage.

Validated stack: Elastic Stack `8.19.26` (Elasticsearch, Kibana, Filebeat),
Nginx `1.29-alpine`, MariaDB `11.4`, DVWA (`ghcr.io/digininja/dvwa:latest`),
Docker Compose on macOS arm64.

## Components

| Service | Image | Host exposure | Purpose |
|---|---|---|---|
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.19.26` | `127.0.0.1:9200` | Log storage, search, security realm |
| `kibana-setup` | same as Elasticsearch | none (one-shot) | Sets the `kibana_system` password before Kibana starts |
| `kibana` | `docker.elastic.co/kibana/kibana:8.19.26` | `127.0.0.1:5601` | Discover, data view, Detection Engine, alert views |
| `db` | `mariadb:11.4` | none (internal only) | DVWA database |
| `dvwa` | `ghcr.io/digininja/dvwa:latest` | none (internal only) | Intentionally vulnerable web target |
| `nginx` | `nginx:1.29-alpine` | `127.0.0.1:8081` | Reverse proxy and JSON access log source |
| `filebeat` | `docker.elastic.co/beats/filebeat:8.19.26` | none | Reads Nginx JSON logs and writes to Elasticsearch |

Ports can be changed through `.env` (`DVWA_HTTP_PORT`, `KIBANA_PORT`,
`ELASTICSEARCH_PORT`). All host bindings are hard-coded to `127.0.0.1` in
`docker-compose.yml`.

## Data flow

```mermaid
flowchart LR
    scripts["scripts/attacks/*.sh"] -->|"HTTP 127.0.0.1:8081"| nginx["Nginx :80"]
    nginx -->|"proxy_pass http://dvwa:80"| dvwa["DVWA :80"]
    dvwa --> db[("MariaDB :3306")]
    nginx -->|"JSON line per request"| logfile["/var/log/nginx/access.json.log\n(nginx-logs volume)"]
    logfile -->|"filestream + ndjson"| filebeat["Filebeat"]
    filebeat -->|"logs-nginx.access-default"| es[("Elasticsearch\n.ds-logs-nginx.access-default-*")]
    es --> kibana["Kibana nginx-access data view"]
    kibana --> rules["5 detection rules\n(interval 1m, lookback 2m)"]
    rules --> alerts[(".internal.alerts-security.alerts-default")]
    rulesjson["detections/rules/*.json"] -.->|"setup-detections.sh"| kibana
```

### 1. Attack traffic enters through Nginx

The scripts in `scripts/attacks/` use `curl` against `http://localhost:8081`.
They log into DVWA with a CSRF token, then send requests for SQL injection,
reflected XSS, local file inclusion and command injection, plus repeated failed
login attempts. They refuse to target anything except `localhost` / `127.0.0.1`.

Nginx is the single entry point for the target. `config/nginx/conf.d/default.conf`
proxies `/` to `http://dvwa:80` and forwards `X-Real-IP`, `X-Forwarded-For` and
`X-Forwarded-Proto`. `/healthz` returns `ok` without writing an access log entry.

### 2. Nginx writes ECS-style JSON logs

`config/nginx/nginx.conf` defines `log_format json_combined escape=json` and
writes to `/var/log/nginx/access.json.log`.

The image's default `access.log` is a symlink to `/dev/stdout`, which would put
logs in the Docker log driver instead of the shared volume. Using a named file
inside the `nginx-logs` volume gives Filebeat real, readable JSON lines.

Each JSON line contains fields such as:

```json
{
  "@timestamp": "2026-12-19T09:07:21+00:00",
  "event": {"dataset": "nginx.access", "module": "nginx", "category": ["web"]},
  "source": {"ip": "172.19.0.1", "port": "58624"},
  "destination": {"address": "172.19.0.6", "port": 80},
  "http": {
    "request": {"method": "GET", "referrer": ""},
    "response": {"status_code": 200, "body": {"bytes": 5387}},
    "version": "HTTP/1.1"
  },
  "url": {
    "original": "/vulnerabilities/sqli/?id=1%27...",
    "path": "/vulnerabilities/sqli/",
    "query": "id=1%27..."
  },
  "user_agent": {"original": "curl/8.7.1"},
  "nginx": {"request_time": 0.004, "upstream_response_time": "0.004"},
  "host": {"name": "localhost"}
}
```

`url.query` preserves the raw, URL-encoded query string exactly as received;
this is what detection rules match. `source.ip` is the Docker bridge gateway
(`172.19.0.1`) for traffic originating from the host in this lab, not a real
remote client address.

### 3. Filebeat parses and ships logs

`config/filebeat/filebeat.yml` uses a `filestream` input mounted read-only on
the `nginx-logs` volume:

- `parsers: ndjson` with `target: ""` lifts the top-level JSON fields to the
  document root (instead of nesting them under a `json` object).
- `fields: {service: {name: nginx}}` with `fields_under_root: true` adds
  `service.name: nginx`.
- Output goes to Elasticsearch using basic auth
  (`ELASTIC_PASSWORD`, username defaults to `elastic`).
- Index target is `logs-nginx.access-default`. Filebeat 8.x treats a target
  beginning with `logs-` as a **data stream**, so the backing index is
  `.ds-logs-nginx.access-default-*` and the template name is
  `logs-nginx.access-default` with pattern `logs-nginx.access-*`.
- `setup.ilm.enabled: false`; one primary shard and zero replicas are configured.
- `filebeat-data` volume stores the registry so a restart resumes from the last
  read offset instead of re-sending old lines.

### 4. Kibana data view and detection rules

`scripts/setup-kibana.sh` creates the data view:

| Property | Value |
|---|---|
| Name | `nginx-access` |
| Title pattern | `logs-nginx.access-*` |
| Time field | `@timestamp` |

The detection rules in `detections/rules/*.json` query this data view pattern
with KQL every minute (`interval: 1m`) over `now-2m`. `scripts/setup-detections.sh`
creates missing rules via `POST /api/detection_engine/rules` and updates
existing ones (matched by `rule_id`) via `PUT /api/detection_engine/rules`, so
re-running it is idempotent.

Matched events become alerts in
`.internal.alerts-security.alerts-default` (alias
`.alerts-security.alerts-default`) and are visible in **Security → Alerts**.

Detection details are in [`detections.md`](detections.md).

## Startup sequence

`scripts/up.sh` orchestrates startup:

1. Wait for `elasticsearch` to become healthy.
2. Start `kibana`, which runs `kibana-setup` first to set `kibana_system`'s
   password.
3. Wait for MariaDB, start DVWA and Nginx.
4. Start Filebeat.
5. Wait for Elasticsearch cluster health, Kibana `/api/status` and
   `DVWA_URL/login.php`.
6. Run `scripts/setup-dvwa.sh` to initialize/reset the DVWA database through
   `setup.php` (with CSRF token).
7. Run `scripts/setup-kibana.sh` to ensure the `nginx-access` data view exists.
8. Poll `logs-nginx.access-*/_count` until Filebeat has ingested at least one
   document (guards against a broken ingest path).
9. Run `scripts/setup-detections.sh` to load/update all rules from
   `detections/rules/*.json`.

`scripts/down.sh` stops containers and keeps volumes; `down.sh --volumes` (used
by `make reset`) removes all data volumes including Elasticsearch, Kibana,
DVWA database, Nginx logs and Filebeat registry.

## Volumes

| Volume | Mounted at | Contains |
|---|---|---|
| `es-data` | Elasticsearch `/usr/share/elasticsearch/data` | Cluster state, indices, rules, alerts |
| `dvwa-db-data` | MariaDB `/var/lib/mysql` | DVWA database |
| `nginx-logs` | Nginx `/var/log/nginx` (rw), Filebeat `/var/log/nginx` (ro) | `access.json.log` and Nginx error log |
| `filebeat-data` | Filebeat `/usr/share/filebeat/data` | Filestream registry / checkpoints |

## Authentication and identity

Elasticsearch security is enabled with basic authentication. TLS/HTTP SSL is
disabled for localhost-only demo use.

There are two distinct authentication paths:

1. **Kibana server → Elasticsearch**
   - `config/kibana/kibana.yml` sets `elasticsearch.username: kibana_system`
     and `elasticsearch.password: ${KIBANA_SYSTEM_PASSWORD}`.
   - `kibana_system` is the built-in service account for the Kibana process.
     It is not a UI user; logging into the Kibana web UI with it produces
     "You do not have permission to access the requested page".
   - `kibana-setup` sets this password at startup using `elastic` superuser
     credentials, because Elasticsearch 8 has no default password for
     `kibana_system`.

2. **Human user → Kibana UI**
   - For local demo, the UI login is `elastic` / `ELASTIC_PASSWORD`
     (`superuser`), which can open Security → Rules, Alerts and Discover.
   - In production, use a dedicated user with a scoped role (for example a
     `kibana_admin` or custom detection-analyst role) instead of `elastic`.

Filebeat currently connects as `elastic` / `ELASTIC_PASSWORD`, matching the
demo simplicity; a production deployment should create a dedicated ingest user
with write access limited to the `logs-nginx.access-*` data stream and template
management if needed.

`KIBANA_ENCRYPTION_KEY` (≥ 32 characters) configures
`xpack.encryptedSavedObjects.encryptionKey`. It is required by the detection
engine for encrypted saved objects; without it the detection rules API fails
with HTTP 500.

Local credentials are demo-only and live in the git-ignored `.env` (copied from
`.env.example` on first run by `scripts/lib.sh`).

## Trust boundaries and isolation

| Boundary | Control |
|---|---|
| Host → lab services | Only `127.0.0.1` ports `8081`, `5601`, `9200` are published |
| Internet → DVWA | DVWA and MariaDB publish no host ports; only reachable via Nginx on the Compose network |
| Nginx → DVWA | Reverse proxy on internal Docker network |
| Nginx logs → Filebeat | Shared `nginx-logs` volume mounted read-only into Filebeat |
| Filebeat → Elasticsearch | Internal HTTP with basic auth on Compose network |
| User → Kibana UI | Elasticsearch native realm login; `elastic` for local demo |
| Rules → Kibana | `detections/rules/*.json` imported through Kibana API; no manual UI-only edits required |

DVWA is intentionally vulnerable: keep it isolated inside the Compose network
and never expose port `8081` beyond localhost or a dedicated lab network.

## Design decisions

- **Nginx as choke point and log source**: every request to DVWA passes through
  one place where it can be logged in a structured format, without modifying
  DVWA itself.
- **JSON log format**: avoids fragile grok/dissect patterns; Filebeat's
  `ndjson` parser maps fields directly and detection rules work on stable field
  names (`url.query`, `http.response.status_code`, `source.ip`).
- **Filebeat over direct Docker log scraping**: Filebeat adds registry
  checkpointing, structured parsing, template loading and Elasticsearch output
  handling, matching real-world shipping patterns.
- **Data stream output**: Filebeat 8 defaults to data streams for `logs-*`
  names; using `logs-nginx.access-default` follows that convention and matches
  the `logs-nginx.access-*` data view and detection index pattern.
- **Rules as code**: rule definitions live in Git and are imported by script so
  a clean rebuild reproduces the same detections and every change is reviewable.
- **Detection engine with encrypted saved objects**: Kibana Detection Engine
  requires `xpack.encryptedSavedObjects.encryptionKey`; the key is provided via
  environment variable from `.env`.

## Known limitations

- Single-node Elasticsearch with zero replicas and no TLS; not for production.
- No resource limits/requests other than the 1 GB ES heap.
- No log rotation for `access.json.log` in this lab; long-running use would need
  a rotation policy and Filebeat handling.
- No dedicated least-privilege users for Filebeat/UI; demo uses `elastic`.
- Logs carry no authenticated username for DVWA because Nginx access logs only
  record HTTP metadata; brute-force detection relies on source IP and request
  pattern.
- Alerts are not routed to external notification channels.
