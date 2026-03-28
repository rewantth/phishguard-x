# PhishGuard X — Intelligence & Threat Analysis Suite

PhishGuard X is a flagship, enterprise-style phishing detection platform built to showcase detection engineering depth, premium product design, and full-stack execution. It analyzes sender identity, message content, linked destinations, and domain deception indicators to produce an analyst-ready threat score, structured findings, confidence, remediation guidance, and a polished SOC-style investigation dashboard.

## Product Overview

PhishGuard X blends the feel of a phishing detection platform, threat intelligence console, SOC analyst dashboard, and premium cybersecurity SaaS application. The platform accepts sender identity details, subject lines, email bodies, URLs, displayed-vs-actual link artifacts, and raw header placeholders. A modular rule engine then simulates enterprise-grade phishing heuristics across message manipulation, credential harvesting, URL risk, domain deception, and brand impersonation.

## Screenshot Placeholders

- `docs/screenshots/landing-page.png` — Hero section and analysis workspace
- `docs/screenshots/sample-library.png` — Demo autofill and investigation form
- `docs/screenshots/dashboard-overview.png` — Threat score, severity, and executive summary
- `docs/screenshots/findings-panel.png` — Triggered rules and evidence drilldown
- `docs/screenshots/url-analysis.png` — Suspicious URL investigation and domain heuristics

## Feature Highlights

- Premium landing page with futuristic cyber-themed visual design
- Flask backend with clean, modular phishing detection architecture
- Weighted scoring engine with severity mapping and confidence calculation
- Structured finding objects with rule IDs, evidence, remediation, and confidence
- URL risk analysis for shorteners, IP links, risky TLDs, redirects, and obfuscation
- Sender identity analysis for impersonation, free-provider misuse, and brand mismatch
- Domain intelligence-style heuristics for entropy, trust wording, and lookalike detection
- Analyst dashboard with score visualizations, collapsible findings, and exportable reports
- Built-in phishing and legitimate sample library for demos, GitHub, and interview walkthroughs
- Unit tests validating scoring and core phishing detections

## Architecture Overview

PhishGuard X is intentionally split into small, extendable modules:

- `app.py` handles the Flask routes, page rendering, API mode, and error handling.
- `analyzer.py` orchestrates normalization, detection modules, scoring, and final result assembly.
- `email_checks.py` inspects message content for urgency, coercion, credential bait, and scam-like phrasing.
- `sender_checks.py` evaluates sender identity risk, free-provider abuse, and impersonation patterns.
- `url_checks.py` analyzes URL structure, redirects, risky TLDs, shorteners, IP destinations, and mismatch signals.
- `domain_checks.py` aggregates intelligence-style deception heuristics across sender and linked domains.
- `intelligence.py` simulates enterprise domain analysis for entropy, random naming style, trust wording, and brand spoofing.
- `scoring.py` calculates weighted category scores, final severity, confidence, executive summary, and verdict language.
- `utils.py` contains shared dataclasses, normalization helpers, URL/domain parsing, and evidence builders.
- `templates/` and `static/` provide the premium UI layer and client-side report actions.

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
4. Open the application in your browser and load one of the built-in phishing samples.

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

Use the built-in demo buttons for:

- Fake Microsoft account suspension alert
- Fake bank verification message
- Fake payroll direct deposit update request
- Fake package delivery scam
- Fake university account warning
- Legitimate HR announcement
- Legitimate Microsoft password reset notification
- Legitimate university notice
- Legitimate internal IT maintenance email

## How This Project Demonstrates Detection Engineering Skills

- Shows how to break phishing detections into modular rule packs instead of hard-coding logic in one file
- Demonstrates evidence-driven scoring with explicit categories, remediation, and confidence
- Simulates domain intelligence heuristics without depending on external APIs
- Balances detection coverage with explainability, a key requirement for analyst adoption
- Produces structured outputs that could later feed SIEMs, SOAR playbooks, APIs, or ML pipelines

## How To Present This Project In Interviews

- Start with the analyst problem: defenders need explainable phishing triage, not just a yes or no answer.
- Walk through the modular backend: separate checks for content, sender, URLs, and domain intelligence.
- Show the scoring engine and explain how weighted findings become a final severity and verdict.
- Demo the phishing and legitimate sample library to show both strong detections and low-risk outcomes.
- End on extensibility: headers, external enrichment, attachment scanning, and REST integrations are natural next steps.

## Why This Project Is Strong For Cybersecurity Portfolios

- It is clearly defensive and practical.
- It demonstrates threat-analysis reasoning rather than generic web CRUD development.
- It looks like a real security product and creates immediate visual impact in a portfolio.
- It gives you concrete talking points around phishing, brand impersonation, domain deception, and secure product design.

## Planned Enterprise Enhancements

- WHOIS and domain age enrichment
- VirusTotal-style URL and domain reputation enrichment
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

PhishGuard X is built strictly for defensive cybersecurity, phishing analysis, education, and awareness. It does not include email spoofing, credential collection, phishing delivery, or other misuse-oriented functionality.

## Interview Talking Points

- Built an explainable phishing detection engine with modular Python rule packs
- Implemented weighted scoring, severity classification, and confidence modeling
- Designed a premium cyber-themed investigation dashboard with Flask, Jinja, CSS, JavaScript, and Chart.js
- Created reusable detection outputs that could plug into future APIs, SIEM pipelines, and enrichment workflows
- Balanced security realism, UI polish, and maintainable architecture in a single project

## Resume-Ready Bullet Points

- Built PhishGuard X, an enterprise-style phishing detection and threat analysis platform using Python, Flask, Jinja, JavaScript, CSS, and Chart.js
- Engineered modular phishing detections for sender spoofing, social-engineering content, URL abuse, and domain deception heuristics
- Developed a weighted risk scoring model with structured findings, severity classification, confidence metrics, and remediation guidance
- Designed a polished SOC-inspired dashboard that visualizes threat posture, category breakdowns, suspicious URLs, and analyst evidence
- Implemented reusable testing for core detections including urgency, credential lures, sender mismatch, suspicious TLDs, and score calculation
- Structured the platform for future integrations such as WHOIS enrichment, attachment analysis, APIs, and SIEM exports

## Future Enhancement Roadmap

- Domain age and registration enrichment
- Reputation feeds and sandbox detonation links
- Campaign correlation by infrastructure and subject clustering
- Analyst case management workflows
- Multi-tenant SaaS administration and RBAC
- Browser-based extension and mail client add-ins

