# Detection rules

The lab ships 5 custom Kibana detection rules stored as JSON in
[`detections/rules/`](../detections/rules). They are written specifically for
the lab's Nginx ECS-style logs and the attack traffic produced by
[`scripts/attacks/`](../scripts/attacks), not copied from Elastic prebuilt rules
or Sigma. The MITRE ATT&CK mappings follow standard technique IDs.

## Data source and field notes

All rules query `logs-nginx.access-*` (`event.dataset: "nginx.access"`) and run
every minute (`interval: 1m`) over the previous two minutes (`from: now-2m`).

Useful fields:

| Field | Type | Notes |
|---|---|---|
| `@timestamp` | date | Event timestamp from Nginx `$time_iso8601` |
| `event.dataset` | keyword | `nginx.access` |
| `url.query` | keyword | Raw URL-encoded query string from Nginx `$args` |
| `url.path` | wildcard | Request path |
| `url.original` | wildcard | Full request URI |
| `http.request.method` | keyword | `GET`, `POST`, ... |
| `http.response.status_code` | long | Upstream Nginx response status |
| `source.ip` | ip | Client address (Docker bridge gateway `172.19.0.1` for host traffic in this lab) |
| `user_agent.original` | keyword | User-Agent string (`curl/8.7.1` for lab scripts) |

Because Nginx logs `$args` verbatim, payload characters are URL-encoded in
`url.query`:

| Character | In `url.query` |
|---|---|
| `'` | `%27` |
| `"` | `%22` |
| `<` | `%3C` |
| `;` | `%3B` |
| `\|` | `%7C` |
| `&` | `%26` |
| space | `%20` |

Wildcard queries on keyword fields in KQL are case-sensitive, so rules list
common case variants explicitly (for example both `UNION` and `union`). Patterns
are combinations of a metacharacter and a keyword/context, rather than a single
broad word, to reduce false positives on benign traffic.

## Rule catalog

| Rule ID | File | Type | Severity | Risk | MITRE ATT&CK |
|---|---|---|---|---|---|
| `nginx-web-sqli` | `sql-injection-attempts.json` | query | High | 73 | Initial Access (TA0001) / T1190 |
| `nginx-web-xss` | `xss-attempts.json` | query | Medium | 47 | Execution (TA0002) / T1059.007 |
| `nginx-web-lfi` | `local-file-inclusion-attempts.json` | query | High | 73 | Discovery (TA0007) / T1083 |
| `nginx-web-cmdi` | `command-injection-attempts.json` | query | High | 73 | Execution (TA0002) / T1059 |
| `nginx-web-login-bruteforce` | `login-bruteforce.json` | threshold | Medium | 47 | Credential Access (TA0006) / T1110 |

### `nginx-web-sqli` — SQL Injection Attempt

**Query**

```text
event.dataset:"nginx.access" and url.query:(*%27* or *%22*) and url.query:(*OR* or *or* or *UNION* or *union* or *SELECT* or *select* or *SLEEP* or *sleep* or *--* or *%23*)
```

**Logic**: requires an encoded quote/apostrophe (`%27` or `%22`) **and** a SQL
keyword/comment marker (`OR`, `UNION`, `SELECT`, `SLEEP`, `--`, `#`) in the same
query string. The attack scripts send:

```text
id=1%27%20OR%20%271%27%3D%271&Submit=Submit
id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20-&Submit=Submit
```

**Trade-offs**: SQL keywords alone would match benign search terms, so the quote
is required. Attackers using alternative encodings, whitespace tricks or
payloads without quotes may evade this simple pattern.

### `nginx-web-xss` — Cross-Site Scripting Attempt

**Query**

```text
event.dataset:"nginx.access" and url.query:(*%3Cscript* or *%3cscript* or *%3Cimg* or *%3cimg* or *%3Csvg* or *%3csvg* or *%3Ciframe* or *%3ciframe* or *onerror* or *onload* or *javascript* or *JavaScript*)
```

**Logic**: looks for URL-encoded HTML tags commonly used for reflected XSS
(`%3Cscript`, `%3Cimg`, `%3Csvg`, `%3Ciframe` in both cases) and JavaScript
event handlers / URI schemes (`onerror`, `onload`, `javascript`, `JavaScript`).
The lab scripts send:

```text
name=%3Cscript%3Ealert(1)%3C/script%3E
name=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E
```

**Note**: raw `<` cannot be placed inside a KQL wildcard term (the KQL parser
treats `<` as an operator and fails), so the rule targets the encoded form that
Nginx logs for scripted payloads. Double-encoded or non-encoded payloads are a
known gap.

### `nginx-web-lfi` — Local File Inclusion Attempt

**Query**

```text
event.dataset:"nginx.access" and url.query:(*..%2F* or *..%2f* or *..%5C* or *..%5c* or *%2e%2e* or *%2E%2E* or *etc%2Fpasswd* or *etc%2fpasswd* or *etc/passwd*)
```

**Logic**: matches directory traversal encodings (`../` as `..%2F`, `..\` as
`..%5C`, fully encoded `%2e%2e`) and sensitive file paths (`etc/passwd` raw or
encoded). Lab payloads:

```text
page=../../../../etc/passwd
page=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

**Trade-offs**: legitimate applications sometimes pass relative paths in query
parameters. A production rule would add application-specific path exclusions or
allowlists.

### `nginx-web-cmdi` — Command Injection Attempt

**Query**

```text
event.dataset:"nginx.access" and url.query:(*%3B* or *%3b* or *%7C* or *%7c* or *%26%26* or *%60*) and url.query:(*id* or *whoami* or *uname* or *cat* or *curl* or *wget* or *bash* or *ping*)
```

**Logic**: requires both a shell metacharacter (`;`, `|`, `&&`, backtick — raw
encoded forms) and a common command token. Lab payloads:

```text
ip=127.0.0.1%3Bid
ip=127.0.0.1%7Cwhoami
ip=127.0.0.1%26%26uname%20-a
```

**Trade-offs**: words such as `id` or `ping` can appear in legitimate queries;
the metacharacter requirement narrows matches. Command payloads carried only in
a POST body would not be visible because Nginx access logs do not record body
contents.

### `nginx-web-login-bruteforce` — DVWA Login Brute Force

**Type**: threshold

**Query**

```text
event.dataset:"nginx.access" and url.path:"/login.php" and http.request.method:"POST" and http.response.status_code:302
```

**Threshold**: `field: ["source.ip"]`, `value: 5`, grouped per `source.ip`
within the `now-2m` window, evaluated every `1m`.

**Logic**: a single failed login is normal; repeated login POSTs from one source
IP within a short window indicate brute force. The lab script sends 8 failed
logins in quick succession against `admin`.

**Known caveat**: DVWA returns HTTP `302` for both successful and failed logins
(`Location: index.php` vs `Location: login.php`). Nginx's access log does not
record the `Location` header, so this rule counts all `POST /login.php` 302
responses. During verification the threshold result count was `12` = 8 failed
attempts + 4 successful logins performed by the injection scripts. The rule
still fires on the scripted 8 failures, but a production version should log and
match the redirect location (for example `$upstream_http_location`) or a
DVWA-specific failure indicator. This is documented as a deliberate lab
limitation.

## Rules as code

Each rule file is a full Kibana detection rule definition. Example fields:

| Field | Purpose |
|---|---|
| `rule_id` | Stable key used to find/update rules idempotently |
| `name`, `description`, `tags` | Display and triage metadata |
| `severity`, `risk_score` | Triage priority (High 73, Medium 47 in this lab) |
| `type` | `query` or `threshold` |
| `query`, `language`, `index` | KQL filter over `logs-nginx.access-*` |
| `interval`, `from` | Run schedule and lookback window |
| `threshold` | Grouping field and count threshold for threshold rules |
| `enabled` | Rules are enabled immediately when loaded |
| `threat` | MITRE ATT&CK tactic/technique mapping |

Workflow:

1. Edit or add a JSON file under `detections/rules/`.
2. Run `make setup-detections` (or `./scripts/setup-detections.sh`).
   - Missing `rule_id`: `POST /api/detection_engine/rules` (create).
   - Existing `rule_id`: `PUT /api/detection_engine/rules` (update).
   - `scripts/up.sh` also runs this after setup completes.
3. Send traffic with `make attacks`, or run the full end-to-end check with
   `make verify-detections`.
4. If the rule fails to execute, check `execution_summary` via
   `GET /api/detection_engine/rules?rule_id=<id>` (Kibana returns status
   `succeeded`/`failed` and the error message).

`scripts/verify-detections.sh`:

- reads expected `rule_id`s from `detections/rules/*.json`;
- records `START_TS` in UTC before sending attacks;
- sends all attack scripts (unless `--no-attacks`);
- polls `.internal.alerts-security.alerts-default*/_search` using a `range`
  filter on `kibana.alert.rule.execution.timestamp >= START_TS`, aggregated by
  `kibana.alert.rule.rule_id`;
- waits up to 180 seconds (checking every 5 seconds) for every expected rule to
  produce at least one alert;
- prints a summary table and exits non-zero on timeout.

## Tuning and false positives

- **Severity/risk**: direct server-side compromise attempts (SQLi, LFI, CMDI)
  are High/73; client-side XSS and brute force are Medium/47.
- **Interval/window**: 1-minute run interval with a 2-minute lookback avoids
  missing events that arrive just after a rule run. Larger lookbacks increase
  duplicate alerts for the same events across runs.
- **Wildcards over regex**: KQL wildcard terms keep queries readable and avoid
  regex dialect/escaping issues; the trade-off is explicit case variants and
  encoded forms.
- **Source IP caveat**: in this Compose lab all host-originated requests appear
  from the Docker bridge gateway (`172.19.0.1`). In a real environment,
  `source.ip` would be the actual client or proxy IP; account for trusted
  reverse proxies via `X-Forwarded-For` only if the proxy is configured and
  trusted.

## Known gaps and next steps

- No POST body inspection for the Nginx access log; add body capture only with
  careful sensitive-data handling, or add an application/WAF log source.
- No URL decoding/normalization pipeline; a Filebeat `urldecode` processor or
  ingest pipeline could create a normalized field to simplify and strengthen
  rules against double encoding.
- Rules are custom/lab-focused; production SOC teams commonly start from
  Elastic prebuilt rules or Sigma and tune field mappings and thresholds to
  their environment.
- No allowlist/exceptions management; Kibana exception lists could suppress
  known benign scanners.
- Alert notification actions are not configured.
