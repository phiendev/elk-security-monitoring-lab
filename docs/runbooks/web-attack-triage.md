# Runbook: Web Attack Alert Triage

SOC-style triage process for alerts produced by this lab. The same structure
applies to production web alerts, with environment-specific containment steps.

## Scope and safety

- This lab is local and intentionally vulnerable. Do not expose it to untrusted
  networks; DVWA and Elasticsearch ports are bound to `127.0.0.1`.
- Demo credentials in `.env` are not production credentials.
- Preserve evidence before deleting volumes. `make reset` deletes Elasticsearch
  data including alerts and logs.
- **Source IP caveat**: in this Compose lab all host-originated traffic reaches
  Nginx from the Docker bridge gateway (`172.19.0.1`). That is not a real
  external attacker IP. In production, `source.ip` comes from the real client
  or trusted reverse proxy.

## Alert sources

| Signal | Where to find it |
|---|---|
| Detection rules | Kibana → Security → Rules → Detection rules (SIEM) |
| Alerts | Kibana → Security → Alerts; index `.alerts-security.alerts-default` |
| Raw request logs | Kibana → Discover, data view `nginx-access` (`logs-nginx.access-*`) |
| End-to-end check | `make verify-detections` |
| Rule definitions | `detections/rules/*.json` in Git |

Current alert rules and severity:

| Rule ID | Severity | MITRE | Trigger |
|---|---|---|---|
| `nginx-web-sqli` | High (73) | T1190 | SQL quote + SQL keyword in `url.query` |
| `nginx-web-xss` | Medium (47) | T1059.007 | Encoded script/HTML tags or JS handlers in `url.query` |
| `nginx-web-lfi` | High (73) | T1083 | Traversal sequences / sensitive file paths in `url.query` |
| `nginx-web-cmdi` | High (73) | T1059 | Shell metacharacter + command token in `url.query` |
| `nginx-web-login-bruteforce` | Medium (47) | T1110 | ≥ 5 POST `/login.php` 302 from one `source.ip` in 2 minutes |

## Triage workflow

```text
Alert received
   │
   ▼
1. Validate alert details (rule, severity, timestamp, source.ip, payload)
   │
   ▼
2. Correlate with raw Nginx events in Discover
   │
   ▼
3. Decide: true positive / false positive / benign scanner
   │
   ├── False positive ──► document reason, tune rule / exception, close
   │
   ▼ True positive
4. Classify impact + sequence (single attempt vs active exploitation/brute force)
   │
   ▼
5. Contain (production: block source/WAF, disable account), preserve evidence
   │
   ▼
6. Escalate if High or confirmed compromise
   │
   ▼
7. Close with timeline, actions, follow-up detection improvements
```

### Step 1 — Validate the alert

In Kibana → **Security → Alerts**, open the alert and record:

- Alert timestamp and rule name / `rule_id`
- Severity and risk score
- `source.ip`, `destination.ip`, `host.name`
- `http.request.method`, `http.response.status_code`
- `url.path`, `url.query` (decode URL encoding for readability)
- `user_agent.original`
- MITRE ATT&CK mapping and rule description

Open the alert's **Table** or **JSON** tab to inspect the underlying event
fields. Do not rely only on the alert reason text.

### Step 2 — Correlate raw events

In Kibana → **Discover** with data view `nginx-access`, run queries such as:

```text
event.dataset:"nginx.access" and url.path:*vulnerabilities*
```

```text
event.dataset:"nginx.access" and source.ip:"172.19.0.1"
```

```text
event.dataset:"nginx.access" and url.query:*UNION* or url.query:*script* or url.query:*passwd* or url.query:*whoami*
```

```text
event.dataset:"nginx.access" and url.path:"/login.php" and http.request.method:"POST"
```

Look for:

- multiple attack types from the same `source.ip` / `user_agent.original`;
- repeated requests in a short time window;
- responses returning `200` (request reached the application) vs `4xx`/`5xx`;
- requests to `/setup.php`, `/login.php` or other sensitive paths;
- timing correlation with the alert's rule execution timestamp.

### Step 3 — Classify

| Classification | Guidance |
|---|---|
| **True positive** | Payload matches the rule intent, request reached the app (for example HTTP 200 on a DVWA vulnerability path), or repeated login attempts are visible in the series |
| **False positive** | Benign parameter happens to contain a keyword/metacharacter; verify decoded payload and context before closing |
| **Benign/expected test** | Traffic matches known lab verification (`make attacks` / `verify-detections`), loopback source or documented scanner; note it and close after confirming no real exposure |
| **Needs investigation** | Ambiguous payload, encoded content, unexpected source, or evidence of follow-on activity |

In this lab, `source.ip = 172.19.0.1` and `user_agent.original = curl/8.7.1`
during a verification run are expected from the local attack scripts. That does
not make the detection false: it confirms the real detection path worked.

### Step 4 — Prioritize and escalate

- **High** (`nginx-web-sqli`, `nginx-web-lfi`, `nginx-web-cmdi`): treat as
  potential server compromise or data exposure; investigate immediately.
- **Medium** (`nginx-web-xss`, `nginx-web-login-bruteforce`): triage next; brute
  force may precede account compromise, XSS may require client-side follow-up.

Escalate when a High alert is confirmed with HTTP 200 on a vulnerable endpoint,
multiple attack types are seen from one source, login succeeds after repeated
failures, or sensitive files are returned.

## Per-rule playbooks

### SQL injection (`nginx-web-sqli`)

1. Decode `url.query` (`%27` = `'`, `%20` = space) and identify the parameter.
2. Check response status and surrounding events for enumeration (e.g. multiple
   payload variants, `UNION`, `SLEEP`, errors) from the same source.
3. If confirmed: treat the database as potentially compromised; in production
   block the source, review DB logs/access, rotate DB credentials if exposure is
   suspected, and fix parameterized queries.
4. Evidence to keep: alert ID, raw Nginx document, decoded payload, timestamp,
   source IP, UA.

### XSS (`nginx-web-xss`)

1. Decode query and determine whether input is reflected in the response
   (`%3Cscript%3E`, `onerror`, etc.).
2. Check whether the victim is an authenticated admin or session-bearing user;
   XSS can steal sessions.
3. In production: block input/WAF rule, review sessions/tokens, sanitize output.
4. Lab note: DVWA reflected XSS is intentionally vulnerable; the alert confirms
   the request reached the endpoint (HTTP 200).

### Local file inclusion (`nginx-web-lfi`)

1. Decode traversal payload (`..%2F` = `../`, `%2e%2e` = `..`) and identify the
   target path (`/etc/passwd`, etc.).
2. Check response size/status for signs of successful file disclosure; review
   nearby requests from the same source (enumeration of files).
3. If confirmed: isolate the host, rotate secrets that could be read from disk,
   patch file inclusion flaws, and preserve web/DB logs.
4. High severity because local file disclosure can expose credentials and
   configuration.

### Command injection (`nginx-web-cmdi`)

1. Decode payload (`%3B` = `;`, `%7C` = `|`, `%26%26` = `&&`) and identify the
   injected command (`id`, `whoami`, `uname -a`, ...).
2. Treat as potential remote code execution; check for follow-on requests,
   outbound connections or subsequent commands.
3. If confirmed: isolate the container/host immediately, preserve disk/log
   evidence, rotate all secrets reachable from the host, rebuild from trusted
   images, and patch the vulnerable input path.
4. Lab note: DVWA command injection is intentional and returns HTTP 200; do not
   expose it.

### Brute force (`nginx-web-login-bruteforce`)

1. Filter Discover for `POST /login.php` from the source IP; count attempts,
   time range and cadence.
2. Check whether any login succeeded. In this lab DVWA returns `302` for both
   success and failure and Nginx does not log the `Location` header; the rule's
   threshold count can therefore include successful logins made by test
   scripts. In production, use response location/session evidence or app auth
   logs.
3. If confirmed: block the source IP or rate-limit, verify account lockout
   policy, check for successful logins after the burst, force password reset if
   compromise is suspected.
4. Threshold context: value `5` over a 2-minute window per `source.ip`.

## Evidence preservation

For any confirmed or suspicious alert, preserve:

- alert document ID and timestamp from `kibana.alert.rule.execution.*` /
  `@timestamp`;
- raw Nginx JSON line(s) (from Discover or `url.original`, `url.query`,
  `source.ip`, `user_agent.original`, status code);
- list of related events from the same `source.ip` within the investigation
  window;
- rule name, severity, risk score, MITRE technique;
- actions taken and timeline.

Useful ES query via authenticated API:

```sh
source .env
curl -fsS -u "elastic:${ELASTIC_PASSWORD}" \
  "http://localhost:9200/logs-nginx.access-*/_search?q=url.path:*vulnerabilities*&size=10" \
  -H 'Content-Type: application/json' | python3 -m json.tool
```

## Closure and tuning

Close an alert only after:

- classification and rationale are recorded;
- false positives are followed by a rule/exception tuning note (file path in
  `detections/rules/`, commit or change request);
- confirmed incidents have containment/remediation actions recorded and
  residual risk noted.

Potential tuning actions:

- Add allowlists / Kibana exception lists for known benign scanner paths.
- Normalize/decode `url.query` in the ingest pipeline to reduce encoding gaps.
- For brute force, log `$upstream_http_location` (or application auth logs) and
  match failed-login redirects specifically.
- Raise or lower severity based on response status (for example `200` on a
  vulnerable endpoint vs `4xx`).

## Lab verification procedure

To reproduce an alert set for training:

```sh
make up
make verify-detections
```

To reset after training:

```sh
make reset    # deletes volumes: Elasticsearch data, logs, DVWA DB
make up
```
