# 🎯 Threat Intel IOC Enrichment

**Domain:** Threat Intelligence / SOC | **Author:** Phanindra Akkireddi — Security Engineer | IAM/IGA Saviynt | SOC SIEM | Agentic AI

Enriches IP/domain/hash IOCs with confidence, campaign, MITRE technique and expiry; separates BLOCK from MONITOR to avoid false-positive blocking.

> Demo project with synthetic data only. No employer data, no network calls, no API key needed.

## Architecture
```text
IOCs -> Intel feed -> Confidence -> Blocklist
```

## Run it
```bash
python3 ioc_enrichment.py
```

## Sample output (tested)
```text
=== Threat Intel IOC Enrichment ===
203.0.113.45 [IP] confidence 92% campaign='Credential phishing kit' MITRE T1566.002 expires 2027-01-15 -> BLOCK
micros0ft-secure-login.example [Domain] confidence 88% campaign='Brand impersonation' MITRE T1583.001 expires 2027-01-10 -> BLOCK
a1b2c3d4e5f6demo-hash [SHA256] confidence 75% campaign='Loader sample (demo)' MITRE T1204.002 expires 2026-12-31 -> BLOCK
198.51.100.10 [IP] confidence 20% campaign='Shared hosting, low confidence' MITRE - expires 2026-12-25 -> MONITOR
unknown.example: NO MATCH - monitor, do not block on absence of intel
Blocklist candidates (3): 203.0.113.45, micros0ft-secure-login.example, a1b2c3d4e5f6demo-hash
Action: Push to firewall/proxy/EDR only after analyst approval; auto-expire on expiry date.
```

## What this shows
- Explainable scoring / decision logic, not a black box
- MITRE ATT&CK or control mapping where relevant
- Human approval before any blocking, purge or access change
- Clear next action an analyst / IAM engineer can take

## Skills demonstrated
Threat Intelligence / SOC, Python, detection logic, risk scoring, audit-ready reporting.

## Safety
Defensive portfolio demo. Use only on systems and data you are authorised to test.
