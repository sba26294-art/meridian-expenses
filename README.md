# Meridian Expenses

A small staff expense-claim portal (Node.js / Express), originally issued as
an intentionally vulnerable teaching artefact for CCT PGDip Cybersecurity,
Secure Programming and Scripting, **CA1**. This repository contains the
**remediated** version, built for **CA2** (Automated Security Testing
Pipeline and Software Assurance Briefing): every defect identified in CA1 —
plus three defects missed at the time — is fixed, and the application is
wrapped in an automated CI security pipeline (SAST, SCA, secret detection,
and custom authorisation tests).

## What it is

Staff sign in, submit expense claims, view their own claims, and download
receipts. Finance and admin roles exist. See the CA2 report for full
context, the remediation rationale for each fix, and the pipeline design.

## Prerequisites

- Node.js (tested on v22+)
- npm

## Setup

```
npm install
```

## Running the app locally

The JWT signing secret is **not** hardcoded (see the CA2 report for why) —
it must be supplied as an environment variable before starting the app.

**PowerShell:**
```
$env:JWT_SECRET = "any-long-random-value-for-local-dev-only"
npm run seed
npm start
```

**macOS/Linux (bash):**
```
export JWT_SECRET="any-long-random-value-for-local-dev-only"
npm run seed
npm start
```

The app will be available at http://127.0.0.1:3000.

Sample accounts (seeded by `npm run seed`):

| Username | Password     | Role    |
|----------|--------------|---------|
| `jdoe`   | `password1`  | staff   |
| `rsmith` | `letmein`    | staff   |
| `achen`  | `Summer2026` | finance |
| `admin`  | `admin`      | admin   |

## Running the automated tests

```
npm test
```

This runs the custom authorisation test suite (`tests/security/`), which
seeds its own throwaway test database and dummy JWT secret automatically —
no manual setup required.

## Running the linter (SAST)

```
npm run lint
```

## CI pipeline

This repository runs an automated security pipeline on every pull request
(see `.github/workflows/security.yml`): static analysis, dependency/supply-
chain scanning, secret detection, and the custom authorisation tests above.
See the CA2 report for the full pipeline design, threshold justification,
and critical evaluation.

## Rules of engagement

This application is for educational purposes only. Test only on your own
machine, on localhost. Do not deploy it or expose it beyond localhost.
