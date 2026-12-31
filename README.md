# Cyber Validator

A lightweight, modular Python CLI tool for **email, domain, and phone number validation** and **public DNS/WHOIS/TLS inspection**. Designed for cybersecurity students and defensive/anti-fraud analysis.

## Features

- **Email Validation (`email`)**
  - RFC-style syntax validation
  - Disposable/temporary email domain detection
  - MX record lookup to verify mail server configuration
  - Domain SPF and DMARC policy presence checks

- **Domain Inspection (`domain`)**
  - DNS record resolution (`A`, `AAAA`, `MX`, `NS`, `TXT`)
  - Email security records (`SPF`, `DMARC`)
  - SSL/TLS certificate inspection (issuer, subject, validity dates)
  - Public WHOIS registration lookup

- **Phone Number Validation (`phone`)**
  - Format & validity verification
  - International & E.164 formatting
  - Country/region, carrier, and line-type identification

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Validate an email address
python3 -m cyber_validator.cli email user@example.com

# Inspect a domain
python3 -m cyber_validator.cli domain example.com

# Validate a phone number (include country code, e.g. +14155552671)
python3 -m cyber_validator.cli phone +14155552671

# Output as JSON
python3 -m cyber_validator.cli email user@example.com --json
```

## Running Tests

```bash
python3 -m unittest discover -s tests
```
