# ELK Security Monitoring & Detection Lab

A local SOC lab that turns real web attack traffic into parsed logs, detection
alerts and incident-response evidence.

**Attacker scripts / OWASP ZAP / Nmap → Nginx JSON logs → Filebeat → Elasticsearch → Kibana detection rules → alerts → triage runbook**

The lab targets DVWA (an intentionally vulnerable web app) behind Nginx. Every
request is logged by Nginx, shipped by Filebeat into Elasticsearch and evaluated
by Kibana detection rules. Attack traffic is generated locally; no fabricated
logs or screenshots.

> Work in progress: the stack, detection rules, evidence and docs are being
> built step by step. See the repository history for progress.

## Planned stack

| Component | Role |
|---|---|
| `dvwa` | Intentionally vulnerable target (isolated, not published to the host) |
| `nginx` | Reverse proxy and JSON access/error log source |
| `filebeat` | Log shipper and ECS parsing |
| `elasticsearch` | Log storage and search (single node, local demo) |
| `kibana` | Discover, detection rules, alerts, dashboards |

## Scope and limitations

- Local demo only: Elasticsearch security (TLS/auth) is disabled, single node,
  1 GB heap; do not expose it to an untrusted network.
- Log coverage is Nginx HTTP logs only — no WAF, IDS, host/endpoint or
  Kubernetes audit logs.
- DVWA is deliberately vulnerable and must stay isolated inside the compose
  network.
- Alerts stay in Kibana (no email/Slack/PagerDuty integration).

## Repository layout

```text
config/             component configuration (elasticsearch, kibana, nginx, filebeat)
detections/rules/   Kibana detection rules exported as NDJSON (rules-as-code)
scripts/            setup, verification and attack traffic scripts
docs/               architecture, detection rules, incident response, evidence
```
