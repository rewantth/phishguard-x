# PhishGuard X — Intelligence & Threat Analysis Suite

PhishGuard X is a phishing detection and email threat analysis application for reviewing suspicious messages and linked destinations. It analyzes sender identity, message content, URLs, and domain-deception indicators to produce a threat score, structured findings, confidence metrics, remediation guidance, and an investigation dashboard.

## Product Overview

The platform accepts sender identity details, subject lines, email bodies, URLs, displayed-vs-actual link artifacts, and optional raw header input. A modular rule engine evaluates message manipulation, credential harvesting, URL risk, domain deception, and brand impersonation to support phishing review workflows.

## Feature Highlights

- Dark-mode investigation interface with chart-based threat visualizations
- Flask backend with clean, modular phishing detection architecture
- Weighted scoring engine with severity mapping and confidence calculation
- Structured finding objects with rule IDs, evidence, remediation, and confidence
- URL risk analysis for shorteners, IP links, risky TLDs, redirects, and obfuscation
- Sender identity analysis for impersonation, free-provider misuse, and brand mismatch
- Domain intelligence-style heuristics for entropy, trust wording, and lookalike detection
- Investigation dashboard with score visualizations, collapsible findings, and exportable reports
- Included phishing and legitimate sample library
- Unit tests validating scoring and core phishing detections

## Architecture Overview

PhishGuard X is split into small, extendable modules:

- `app.py` handles the Flask routes, page rendering, API mode, and error handling.
- `analyzer.py` orchestrates normalization, detection modules, scoring, and final result assembly.
- `email_checks.py` inspects message content for urgency, coercion, credential bait, and scam-like phrasing.
- `sender_checks.py` evaluates sender identity risk, free-provider abuse, and impersonation patterns.
- `url_checks.py` analyzes URL structure, redirects, risky TLDs, shorteners, IP destinations, and mismatch signals.
- `domain_checks.py` aggregates intelligence-style deception heuristics across sender and linked domains.
- `intelligence.py` applies domain analysis for entropy, random naming style, trust wording, and brand spoofing.
- `scoring.py` calculates weighted category scores, final severity, confidence, summaries, and verdicts.
- `utils.py` contains shared dataclasses, normalization helpers, URL/domain parsing, and evidence builders.
- `templates/` and `static/` provide the web interface and client-side report actions.

## Detection Engine Explanation

The detection engine is rule-based by design so that every output is explainable. Each triggered rule emits a structured finding with:

- `rule_id`
- `title`
- `category`
- `severity`
- `score_contribution`
- `explanation`
- `evidence`
- `affected_input`
- `remediation`
- `confidence`

The platform inspects:

- Urgency, fear, forced action, credential harvesting, payroll bait, and scam formatting
- Suspicious sender local parts, role impersonation, brand claims, and display-name/domain mismatch
- URL shorteners, risky TLDs, IP-hosted links, redirects, obfuscation, and deceptive login wording
- Domain entropy, trust wording, suspicious keyword clusters, deep subdomains, and likely lookalike domains

## Scoring Methodology

- Every rule contributes a weighted score based on signal severity and confidence.
- Total score is normalized to a 0–100 phishing likelihood scale.
- Severity mapping:
  - `0–24` = Low
  - `25–49` = Medium
  - `50–74` = High
  - `75–100` = Critical
- Category breakdowns are maintained for:
  - Sender Identity Risk
  - Message Manipulation Risk
  - Credential Harvesting Risk
  - URL Risk
  - Domain Deception Risk
  - Brand Impersonation Risk
- Confidence is derived from weighted finding confidence, evidence diversity, and signal volume.

## Folder Structure

```text
.
├── app.py
├── analyzer.py
├── constants.py
├── domain_checks.py
├── email_checks.py
├── intelligence.py
├── requirements.txt
├── scoring.py
├── sender_checks.py
├── url_checks.py
├── utils.py
├── static
│   ├── assets
│   ├── script.js
│   └── style.css
├── templates
│   ├── base.html
│   ├── index.html
│   └── result.html
└── tests
    ├── test_analyzer.py
    ├── test_email_checks.py
    ├── test_scoring.py
    ├── test_sender_checks.py
    └── test_url_checks.py
```

## Installation Steps

1. Create and activate a virtual environment.
2. Install dependencies from `requirements.txt`.
3. Run the Flask app locally.
4. Open the application in your browser and load one of the included sample messages.

## Local Run Instructions

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`.

## Running Tests

```bash
pytest
```

## Example Test Inputs

Use the built-in sample buttons for:

- Microsoft account suspension alert
- Bank verification message
- Payroll direct deposit update request
- Package delivery message
- University account warning
- Legitimate HR announcement
- Legitimate Microsoft password reset notification
- Legitimate university notice
- Legitimate internal IT maintenance email

## Planned Enhancements

- WHOIS and domain age enrichment
- URL and domain reputation enrichment
- Full raw email header parsing and SPF/DKIM/DMARC analysis
- Attachment metadata and malware scanning workflow
- ML phishing classifier and ensemble decisioning
- REST API mode for ingestion from secure mail pipelines
- Browser extension for quick link analysis
- Admin analytics dashboard with trends and detection metrics
- User submission history and analyst notes
- Campaign clustering and sender infrastructure correlation
- SIEM/SOAR export integrations
- Real-time threat intelligence feeds

## Deployment Notes

For Render, Railway, Fly.io, or similar platforms:

- Use `gunicorn app:app` as the production start command.
- Set Python version in your deployment environment if needed.
- Install dependencies from `requirements.txt`.
- Optionally disable Flask debug mode and place the app behind a reverse proxy or platform TLS edge.

## Security Disclaimer

PhishGuard X is limited to defensive phishing analysis, education, and awareness. It does not include email spoofing, credential collection, phishing delivery, or other misuse-oriented functionality.

## Future Enhancement Roadmap

- Domain age and registration enrichment
- Reputation feeds and sandbox detonation links
- Campaign correlation by infrastructure and subject clustering
- Case management workflows
- Multi-tenant SaaS administration and RBAC
- Browser-based extension and mail client add-ins
