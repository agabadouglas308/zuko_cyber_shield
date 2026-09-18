# Zuko Cyber-Shield

A self-assessment and documentation platform for **NIST SP 800-171 Rev 2** — the security requirements US defense contractors must meet under **DFARS 252.204-7012**.

Zuko Cyber-Shield replaces the 110-row spreadsheet most contractors currently use with a tool that computes the SPRS score automatically, tracks evidence, and generates the two documents DoD requires: a **System Security Plan (SSP)** and a **Plan of Action & Milestones (POA&M)**.

---

## What it is — and what it isn't

**It is** a Governance, Risk, and Compliance (GRC) tool. It helps an organization document, track, and prove that security controls are implemented.

**It is not** a security operations tool. It does not monitor networks, detect intrusions, scan for vulnerabilities, or block anything. It documents what already exists.

This distinction matters. Tools like CrowdStrike, Splunk, or Tenable defend infrastructure. Zuko Cyber-Shield produces the paperwork that proves defenses exist — which is what DFARS requires and what auditors check.

---

## Features

- **Full NIST SP 800-171 Rev 2 catalog** — 110 controls across 14 families, with the official DoD Assessment Methodology weights (verified: weights sum to 313, so the -203 floor is reachable)
- **Accurate SPRS scoring** — implements the DoD methodology exactly, including the two controls with partial-credit rules (MFA 3.5.3, FIPS cryptography 3.13.11)
- **Per-control assessment** — status (Met / Not Met / Partial / N/A), implementation narrative, and evidence attachments
- **Live score** — updates as controls are marked; a prioritized gap list sorts unmet controls by point value so you fix the highest-impact items first
- **Evidence upload** — attach the policy document, config screenshot, or export that proves each control
- **Plan of Action & Milestones** — for every unmet control, a remediation plan, owner, and target date (required before finalization)
- **SSP and POA&M PDF export** — generated from your assessment data, with a disclaimer, ready to hand to a customer or auditor
- **Score history** — snapshots recorded at each finalization, charted over time
- **Multi-organization** — one user can belong to multiple organizations with different roles
- **Role-based access** — Admin (full control), Assessor (edit assessments and evidence), Viewer (read-only)
- **Invite flow** — tokenized, expiring invitations
- **Immutable audit log** — every assessment creation, control edit, evidence upload, finalization, login, and invite is recorded with user, timestamp, IP, and the specific change. Cannot be edited or deleted from the application.
- **AI narrative drafting** — optional; describe your implementation in plain English and the tool drafts a formal narrative for you to review and edit before saving

---

## Tech stack

- **Backend:** Django 5.x, PostgreSQL
- **Frontend:** Django templates, Tailwind CSS (via CDN)
- **PDF generation:** WeasyPrint (HTML → PDF)
- **Charts:** Chart.js (via CDN)
- **AI drafting:** Groq API (free tier, OpenAI-compatible)
- **Config:** `django-environ` for environment-based settings

---

## Setup (local development)

### Prerequisites

- Python 3.12+
- PostgreSQL 15+

### Install

```bash
git clone git@github.com:agabadouglas308/zuko_cyber_shield.git
cd zuko_cyber_shield

python -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
