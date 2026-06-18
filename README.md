# threat-intel-pipeline

Pulls indicators of compromise (IOCs) from public threat intelligence feeds and ships them to Datadog as structured log events for correlation and alerting.

## Feeds

| Feed | Source | Indicator Types |
|---|---|---|
| CISA KEV | cisa.gov | CVEs (known exploited vulnerabilities) |
| AlienVault OTX | otx.alienvault.com | IPs, domains, URLs, file hashes |
| ThreatFox | abuse.ch | Malware C2 IPs, domains, URLs |
| MalwareBazaar | abuse.ch | Malware file hashes (SHA256, SHA1, MD5) |
| Feodo Tracker | abuse.ch | Botnet C2 server IPs |
| URLhaus | abuse.ch | Malicious URLs hosting malware |
| OpenPhish | openphish.com | Phishing URLs |

## How it works

Each feed module exposes two functions:
- `fetch_data()` — pulls raw data from the feed's API or public endpoint
- `process_data(data, standardize_indicator_type)` — normalizes entries into structured Datadog log payloads

`main.py` dynamically loads each feed module, runs both functions, and ships the resulting IOC log events to Datadog in bulk.

All indicator types are normalized to a consistent taxonomy (`ip`, `domain`, `url`, `md5`, `sha1`, `sha256`, `cve`, `email`, `file`) via `standardize_indicator_type()`.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Fill in your API keys
python main.py
```

## Required environment variables

| Variable | Description |
|---|---|
| `DD_API_KEY` | Datadog API key with log write scope |
| `OTX_API_KEY` | AlienVault OTX API key |
| `THREATFOX_API_KEY` | ThreatFox API key |
| `MALWAREBAZAAR_API_KEY` | MalwareBazaar API key |

CISA, URLhaus, OpenPhish, and Feodo Tracker are unauthenticated public feeds — no API key required.

## Adding a new feed

1. Create `feeds/myfeed.py` with `fetch_data()` and `process_data()` following the existing pattern
2. Add the feed name to the `feeds` list in `main.py`

## Security

No credentials are hardcoded. All API keys are loaded from environment variables. See `.env.example`.
