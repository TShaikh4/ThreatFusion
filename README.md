# ThreatFusion

## 1. What this is
ThreatFusion is a threat intelligence aggregation tool that simulates the source collection, normalization, and product delivery stages of an operational intel workflow.

The project ingests free/open threat feeds, normalizes each record into a common schema, applies explainable classification logic, removes overlap across sources, and publishes an analyst-readable daily HTML digest.

## 2. Data sources and why
ThreatFusion uses three complementary free sources:

1. **CISA Known Exploited Vulnerabilities (KEV)**
   - URL: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
   - Why: authoritative list of vulnerabilities with confirmed exploitation in the wild.

2. **AlienVault OTX Pulses (Subscribed)**
   - Endpoint: `https://otx.alienvault.com/api/v1/pulses/subscribed`
   - Why: campaign/actor context, tags, and indicators (IPs/domains/hash artifacts).

3. **CISA Cybersecurity Advisories RSS**
   - URL: `https://www.cisa.gov/cybersecurity-advisories/all.xml`
   - Why: timely advisory narrative and warning-level context that complements CVE-centric data.

Together these represent three distinct intel types: exploited vulnerabilities, actor/campaign telemetry, and advisories/warnings.

## 3. Schema design decisions
All sources are mapped into one deterministic schema (`ThreatItem`):

- `id`: stable SHA256-derived identifier from source + canonical key
- `source`: `CISA_KEV | CISA_ALERTS | OTX`
- `title`, `description`, `date_published`
- `threat_category`: `credential | ransomware | phishing | vulnerability | apt | other`
- `severity`: `critical | high | medium | low`
- `affected_sectors`: inferred list (currently finance/government keyword-based)
- `indicators`: extracted IOCs when available
- `source_url`: analyst reference link

### Severity logic (explicit and explainable)
- **CRITICAL**: ransomware cue OR `cvss_score >= 9.0` OR "actively exploited"
- **HIGH**: phishing/credential cue OR `cvss_score >= 7.0`
- **MEDIUM**: `cvss_score >= 4.0` OR vulnerability cue
- **LOW**: fallback

### Category logic (priority order)
1. ransomware
2. credential
3. phishing
4. vulnerability
5. apt
6. other

### Finance relevance logic
`FINANCE_KEYWORDS = ["bank", "financial", "payment", "swift", "atm", "fraud", "credential", "phishing", "account takeover"]`

If any keyword matches title/description/tags, the record is tagged with `finance` in `affected_sectors` and surfaced in the Finance Highlights section.

## 4. Limitations and known gaps
- **OTX pulse quality is variable**: pulse confidence and source provenance are not weighted yet.
- **No source reliability scoring**: all records are currently treated as equal inputs during classification.
- **Keyword-based sector inference**: may produce false positives/false negatives compared with entity-aware NLP.
- **No persistence/history layer**: each run is stateless and does not compute day-over-day deltas.
- **No temporal decay or priority aging**: older high-severity items are not down-weighted.
- **No analyst feedback loop**: severity/category overrides are not yet captured.

## 5. Sample output screenshot
![ThreatFusion Sample Digest](docs/assets/sample-digest.png)

## 6. Setup and usage

### Prerequisites
- Python 3.12+
- `uv` (recommended) or `pip`

### Install (uv)
```bash
uv sync
```

### Install (pip fallback)
```bash
python3 -m pip install -e .
python3 -m pip install pytest
```

### Optional environment variables
- `OTX_API_KEY`: OTX API key for pulse collection
- `REQUEST_TIMEOUT_SECONDS`: HTTP timeout in seconds (default: `20`)

### Local `.env` file (recommended for OTX key)
ThreatFusion automatically loads a local `.env` file from the project root.
You can start from `.env.example` (`cp .env.example .env`).

Example:
```bash
OTX_API_KEY=your_otx_api_key_here
REQUEST_TIMEOUT_SECONDS=20
```

### Generate digest
```bash
python main.py
```

### CLI options
```bash
python main.py \
  --output-path reports/threatfusion-custom.html \
  --max-items-per-source 100 \
  --timezone America/Toronto \
  --otx-api-key "$OTX_API_KEY"
```

### Strict mode
```bash
python main.py --strict
```
`--strict` exits non-zero if any source fails. Default behavior is partial-success with warning/error notes embedded in the report header.

### Run tests
```bash
uv run pytest
```

If `uv` is unavailable:
```bash
python3 -m pytest
```

## Project structure
```text
threatfusion/
├── main.py
├── config.py
├── models.py
├── collectors/
│   ├── cisa_kev.py
│   ├── cisa_alerts.py
│   └── otx.py
├── processor/
│   ├── normalizer.py
│   ├── classifier.py
│   └── deduplicator.py
├── reporter/
│   ├── digest.py
│   └── renderer.py
├── templates/
│   └── digest.html
├── tests/
│   ├── fixtures/
│   ├── test_normalizer.py
│   ├── test_classifier.py
│   ├── test_deduplicator.py
│   └── test_pipeline.py
└── docs/assets/sample-digest.png
```
