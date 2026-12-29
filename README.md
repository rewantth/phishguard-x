# PhishGuard X

PhishGuard X looks at a suspicious email and tells you why it might be phishing. You give it the sender,
subject, body, any links, and optionally the raw headers, and it returns a risk score from 0 to 100, a
severity band, and a list of the specific signals that fired. Every signal comes with an explanation and
a suggested next step, so the output is something you can act on rather than a single opaque number.

It runs as a small Flask web app, a JSON API, and a command-line tool. The detection logic is plain
rule-based Python, so you can read exactly how each score is produced.

## What's new in this version

- Bulk URL scanning. Paste or feed in a list of URLs (plain text or a CSV) and get back one report that
  scores each URL, sorts them by severity, and lists the exact signals that fired for each one. Reports
  export to JSON or to a standalone HTML page. This is available from the web UI (`/scan`), the JSON API
  (`POST /api/scan`), and the CLI (`phishguard scan`).
- Raw email header analysis. If you paste the message headers, PhishGuard X now parses them and checks
  for SPF, DKIM, and DMARC results that did not pass, a Reply-To or Return-Path domain that does not
  match the From domain, and a sending chain that starts from a bare IP address. Previous versions
  accepted headers but did nothing with them.
- A command-line interface with two subcommands, `analyze` and `scan`, for use in scripts and pipelines.
- Input and request hardening: non-object payloads are rejected cleanly, and the web app caps request
  body size.
- Packaging with `pyproject.toml`, a Dockerfile, and a GitHub Actions workflow that runs the tests on
  Python 3.9 through 3.12 and builds and health-checks the container image.
- The committed virtual environment that was checked into the repository by mistake has been removed.

## How it works

You provide whatever you have about a message. A set of detection modules each inspect one aspect of it
and emit findings. Each finding is a small record with a rule ID, a category, a severity, a score
contribution, an explanation, the evidence that triggered it, and a remediation note. The scoring module
adds up the contributions, maps the total to a severity band, and estimates a confidence level based on
how many independent signal families agreed.

The detection modules are:

- `email_checks.py` reads the subject and body for urgency, fear, credential requests, payroll and
  payment bait, generic greetings, and scam-style phrasing.
- `sender_checks.py` looks at the sender address and display name for impersonation, use of a free email
  provider for a corporate identity, and brand claims that do not match the sending domain.
- `url_checks.py` inspects links for shorteners, IP-address destinations, risky TLDs, redirects,
  obfuscation, and display-text that disagrees with the real destination.
- `domain_checks.py` and `intelligence.py` score domains for entropy, trust-building keywords, deep
  subdomains, and lookalike brand names.
- `header_checks.py` parses raw headers for authentication failures and sender or routing mismatches.

`analyzer.py` runs the modules, collects the findings, and assembles the final result. `scanner.py`
builds the bulk URL report on top of the URL engine.

## Running it

### Web app

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`. Use the sample buttons on the home page to load example phishing and
legitimate messages, or go to `http://127.0.0.1:5000/scan` for the bulk URL scanner.

### Command line

Install the project (or just run `python cli.py`) and analyze a single message:

```bash
phishguard analyze \
  --sender-name "Microsoft Security Team" \
  --sender-email "security-alert@secure-microsoft-login.xyz" \
  --subject "Verify immediately" \
  --body "Confirm your password and MFA code now." \
  --format text
```

You can also pass the whole payload as JSON on stdin with `--json-file -`, and point `--headers-file` at
a file of raw headers. Pass `--fail-on-risk` to exit with code 2 when the verdict is High or Critical,
which is useful in a pipeline.

Bulk-scan a list of URLs and write both report formats:

```bash
phishguard scan --input urls.txt --json-out report.json --html-out report.html
```

`--input` accepts a text file with one URL per line or a CSV (it uses a column named `url`, or the one
you name with `--column`, or the first column).

### Docker

```bash
docker build -t phishguard-x .
docker run -p 8000:8000 phishguard-x
```

The image runs the app under gunicorn and exposes a health check at `/health`.

## JSON API

- `POST /api/analyze` takes a JSON object with the email fields and returns the full analysis.
- `POST /api/scan` takes `{"urls": [...]}` or `{"urls_text": "..."}` and returns the bulk report.
- `GET /health` returns a small status object.

```bash
curl -s -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"urls": ["http://192.168.10.55/login", "https://bit.ly/x"]}'
```

## Scoring

Scores run from 0 to 100 and map to severity bands: 0 to 24 is Low, 25 to 49 is Medium, 50 to 74 is
High, and 75 to 100 is Critical. Findings are grouped into six categories: sender identity, message
manipulation, credential harvesting, URL risk, domain deception, and brand impersonation. Confidence is
derived from the weighted confidence of the findings, how many categories were involved, and how many
findings fired in total.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite covers the scoring math, each detection module, the header parser, the bulk scanner, the CLI,
and the Flask routes.

## Project layout

```text
.
├── app.py              Flask routes, web UI, JSON API, error handling
├── analyzer.py         Orchestration and result assembly
├── scanner.py          Bulk URL scanning and report export
├── cli.py              Command-line interface
├── header_checks.py    Raw header parsing and authentication checks
├── email_checks.py     Subject and body analysis
├── sender_checks.py    Sender identity analysis
├── url_checks.py        URL analysis
├── domain_checks.py    Domain deception analysis
├── intelligence.py     Domain scoring heuristics
├── scoring.py          Weighted scoring, severity, confidence
├── constants.py        Patterns, sample library, shared data
├── utils.py            Dataclasses and helpers
├── templates/          Web interface
├── static/             CSS and client-side report actions
└── tests/              Test suite
```

## Scope

PhishGuard X is for defensive analysis, triage, and awareness. It inspects messages that are given to it
and explains the risk. It does not send email, collect credentials, or deliver phishing, and the domain
heuristics are structural: they do not perform live WHOIS, reputation, or DNS lookups.

## Possible next steps

- WHOIS and domain-age enrichment
- Reputation feeds and sandbox detonation links
- Full SPF, DKIM, and DMARC record validation rather than reading reported results
- Saved scan history and analyst notes

## License

MIT. See [LICENSE](LICENSE).
