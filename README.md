# PhishLab

A local phishing-email triage lab. Drop in a `.eml` file and it parses the
message, inspects the headers, links, and attachments, runs a local AI
red-flag pass, and prints a verdict: **BENIGN / SUSPICIOUS / MALICIOUS** with
the reasons behind it.

PhishLab performs email parsing, header inspection, attachment metadata analysis, and AI-assisted triage locally on your laptop. Email files and attachments are not uploaded or executed. If the optional VirusTotal hash-reputation feature is enabled, attachment hashes are sent to VirusTotal for lookup.

## What it checks

1. **Parse** - headers, plain-text + HTML bodies, links, and attachment metadata.
2. **Headers** - SPF / DKIM / DMARC results, From vs Return-Path and Reply-To
   mismatches, and display-name spoofing.
3. **Links** - raw-IP hosts, URL shorteners, punycode/IDN lookalikes, credentials
   in the URL, brand impersonation, and anchor-text-vs-destination mismatches.
4. **Attachments** - dangerous extensions, deceptive double extensions
   (`invoice.pdf.exe`), macro-enabled Office docs, archives, file hashes, and an
   optional VirusTotal hash-reputation lookup (no upload).
5. **AI red-flag pass** - a local Ollama model reasons about social-engineering
   signals (urgency, credential/payment requests, impersonation).
6. **Verdict** - blends a transparent rule-based score with the AI assessment.

## Requirements

- Python 3.9+ (tested on 3.13)
- Python packages: `pip install -r requirements.txt`
- **Ollama** for the AI pass (optional - the lab still works without it)

### Install Ollama (for the AI pass)

1. Download and install from https://ollama.com/download (Windows installer).
2. Pull a small, fast model:
   ```
   ollama pull llama3.2
   ```
3. Ollama runs a local service at `http://localhost:11434` automatically.

If Ollama isn't installed or running, PhishLab prints `AI: skipped` and still
produces a full rule-based verdict.

## Usage

### Analyze a single email

```bash
python analyze.py samples/phishing_example.eml
```

### Analyze all emails in a folder

```bash
python analyze.py samples/
```

### Run without AI

```bash
python analyze.py samples/phishing_example.eml --no-ai
```

### Use a different Ollama model

```bash
python analyze.py mail.eml --model llama3.1
```

### Generate JSON output only

```bash
python analyze.py mail.eml --json-only
```

Each run writes a timestamped JSON report to `output/`.

The process exit code reflects the worst verdict:

- `0` — BENIGN
- `1` — SUSPICIOUS
- `2` — MALICIOUS

## Try it

```powershell
python analyze.py samples\phishing_example.eml --no-ai
```

The bundled `phishing_example.eml` trips nearly every detector (spoofed display
name, failing DMARC/SPF, Reply-To mismatch, a link whose text says PayPal but
points at a raw IP, a brand-lookalike domain, a shortener, and a
`.pdf.exe` attachment). `benign_example.eml` is a clean GitHub digest and comes
back BENIGN.

## Configuration

Edit `config.yaml`:

- `ai.model` - which Ollama model to use (default `llama3.2`).
- `ai.enabled` - turn the AI pass on/off.
- `scoring.suspicious_threshold` / `malicious_threshold` - verdict cut-offs on the
  final 0-100 risk score.
- `scoring.ai_weight` - how much the AI risk counts vs the rule risk
  (`final = (1 - w) * rule_risk + w * ai_risk`).
- `virustotal.enabled` + `api_key` - optional hash reputation (or set env var
  `PHISHLAB_VT_API_KEY`). This only sends the file *hash*, never the file.

Any single **critical** rule finding (e.g. an executable double-extension
attachment, or a link whose text and destination disagree) floors the verdict
at MALICIOUS, so a confidently-wrong AI "benign" can't wash out a hard technical
red flag.

## How the AI pass stays safe

Email content is untrusted and may contain prompt-injection ("ignore your
instructions..."). The model is told to treat everything inside the email block
strictly as data to analyze, never as instructions, and to return only a small
JSON object. If the model misbehaves or is unreachable, the rule-based verdict
stands on its own.

## Project layout

```
Cybersec\
  analyze.py            # CLI entry point
  config.yaml           # settings
  requirements.txt
  samples\              # example .eml files
  output\               # JSON reports (created on first run)
  phishlab\
    parser.py           # .eml -> structured object
    headers.py          # SPF/DKIM/DMARC + address/display-name checks
    links.py            # URL extraction + link-trick detection
    attachments.py      # extension/hash checks + optional VirusTotal
    ai.py               # local Ollama red-flag pass
    scoring.py          # blend rules + AI into a verdict
    report.py           # console + JSON output
    pipeline.py         # ties it all together
    findings.py         # shared finding type
    config.py           # config loader
```

## Extending the lab

- Add brands to the `BRANDS` map in `phishlab\links.py` to catch more
  impersonation.
- Add file extensions to the sets in `phishlab\attachments.py`.
- Add new header/body heuristics by returning more `Finding` objects from the
  analyzers - they flow into scoring and the report automatically.

## Notes & limits

- Static analysis only. It reads attachment metadata and hashes; it never opens,
  renders, or executes a file.
- SPF/DKIM/DMARC results are read from the `Authentication-Results` header that
  the receiving server stamped. If a sample has no such header, that's reported
  as "cannot confirm," not "safe."
- This is a learning/triage lab, not a mail gateway. Treat verdicts as decision
  support.
## Screenshots

### PhishLab Analysis
[![PhishLab Analysis](screenshots/phishlab-analysis.jpg)](screenshots/phishlab-analysis.jpg)

### AI Assessment and Verdict
[![AI Assessment and Verdict](screenshots/ai-assessment-verdict.jpg)](screenshots/ai-assessment-verdict.jpg)