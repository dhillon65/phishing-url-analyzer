# Phishing URL Analyzer

A Python-based cybersecurity tool that analyzes URLs and identifies common phishing indicators.

## Features

- URL length analysis
- IP-based URL detection
- Suspicious keyword detection
- URL shortener detection
- Excessive subdomain detection
- URL obfuscation detection (@ symbol)
- Risk scoring system
- Automated phishing analysis

## Installation

Clone the repository:

```bash
git clone https://github.com/dhillon65/phishing-url-analyzer
cd phishing-url-analyzer
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run:

```bash
python analyzer.py
```

Example:

```text
Enter URL:
http://192.168.1.10/login
```

Output:

```text
========== URL ANALYSIS REPORT ==========
URL        : http://192.168.1.10/login
Risk Score : 4
Risk Level : Medium

Findings:
 - IP address used instead of domain
 - Suspicious keyword detected: login
=========================================
```

## Run Tests

```bash
pytest
```

## Risk Levels

| Score | Level |
|---------|---------|
| 0-2 | Low |
| 3-5 | Medium |
| 6+ | High |

## Educational Purpose

This project demonstrates:

- Phishing detection concepts
- URL reputation analysis
- Security automation
- Python cybersecurity scripting
- Risk scoring methodologies

## Future Improvements

- WHOIS analysis
- Domain age checking
- VirusTotal integration
- DNS reputation lookups
- CSV/JSON export
- Batch URL scanning
- Flask web dashboard

## License

MIT License