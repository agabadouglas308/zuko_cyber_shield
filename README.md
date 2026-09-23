A unified **compliance and detection platform** for MSPs serving regulated clients. Combines NIST SP 800-171 self-assessment with live endpoint monitoring, so compliance claims are backed by evidence — not just documents.

Built for Managed Service Providers who want to sell **continuous compliance** as a recurring service, not a one-time audit.

---

## The Problem

Most organizations treat compliance as a manual, annual exercise. A consultant fills in a spreadsheet, produces a PDF, and everyone moves on. The problem: **reality drifts.** A control marked "Met" in March — MFA enforced, logs retained, patches applied — can silently fail by June. Nobody notices until the next audit, or until an incident.

The data confirms this is a systemic failure:

- **69% of defense contractors** claimed NIST SP 800-171 compliance. Only **30%** passed objective assessment.
- Manual compliance work consumes **400–600 hours of staff time annually** per organization.
- The CMMC consulting market is projected at **$1.94 billion in 2025** — largely because the process is manual.

Meanwhile, MSPs are under pressure to offer compliance services. **84% of MSP clients now expect cybersecurity management** as part of the core offering, up from 65% a year earlier. Most MSPs don't have a tool that scales.

## The Solution

Zuko Cyber-Shield closes the gap between what a document says and what's actually happening on the network.

**Compliance side (NIST SP 800-171 Rev 2):**
- Full 110-control catalog with official DoD Assessment Methodology weights
- SPRS score computed exactly per the methodology, including partial-credit rules for MFA (3.5.3) and FIPS cryptography (3.13.11)
- All **324 sub-objectives from NIST SP 800-171A** — the individual assessment items a real assessor uses
- Evidence upload, implementation narratives, POA&M with owners and target dates
- SSP and POA&M PDF generation — the documents DoD requires
- Immutable audit log of every change

**Detection side (Wazuh integration):**
- Endpoint monitoring via Wazuh agents
- Alert ingestion with severity classification and MITRE ATT&CK mapping
- Alert triage workflow with state tracking
- Response actions: isolate host, block IP, disable account, restart agent
- Full audit trail of every action taken

**The differentiator — continuous controls monitoring:**

When a control marked "Met" is found to be failing on live endpoints, the platform flags it as **drift**. The `ControlDrift` model connects Wazuh's Security Configuration Assessment (SCA) findings back to the compliance assessment, so a client's compliance position is verified by evidence, not by assumption.

This is what makes Zuko different from every other NIST 800-171 tool on the market.

---

## Who It's For

**Managed Service Providers (MSPs)** serving clients in regulated industries:

- Defense contractors and DIB suppliers
- Civilian federal contractors (GSA, NASA, DoE, DoJ, HHS)
- Universities and research institutions with federal funding
- Healthcare organizations with government ties
- Manufacturers with federal contracts
- Aerospace and aviation companies
- Financial institutions serving government agencies
- Law firms handling government matters
- Any organization in a federal supply chain that touches CUI

The platform's multi-tenant architecture lets one MSP manage many client organizations from a single dashboard. Permissions cascade automatically — an MSP Admin is Admin of every client org. Wazuh agents route to the correct client by group name.

---

## Screenshots

### MSP client dashboard

Manage all client organizations from one place. Each row shows live endpoint status, alert counts, and current compliance score.

![MSP client dashboard showing all managed clients, endpoint counts, alert counts, and live compliance scores](docs/screenshots/msp-clients.png)

### Continuous controls monitoring — drift detection

The differentiator: a control marked "Met" in the assessment is checked against live Wazuh SCA findings. When endpoints contradict the document, drift is surfaced with the exact failing checks and their remediation steps.

![A control marked Met in the assessment, with a red panel listing failing Wazuh SCA checks detected on live endpoints](docs/screenshots/drift-detection.png)

### Alert triage

Alerts from all monitored endpoints, classified by severity, tagged with MITRE ATT&CK techniques, filterable by state.

![Alert list with severity filter, triage state, and MITRE ATT&CK tags](docs/screenshots/alerts-list.png)

### Alert detail and response actions

Full log context, triage workflow, and one-click response actions — isolate host, block IP, disable account. Every action is recorded with the outcome.

![Alert detail page showing isolate host, block IP, and disable account actions, plus a history of past attempts](docs/screenshots/alert-detail.png)

### System Security Plan generation

The SSP PDF is generated from assessment data, with each control's narrative, sub-objective results, and evidence references.

![Generated SSP PDF listing NIST 800-171 controls with implementation narratives and evidence](docs/screenshots/ssp-pdf.png)

---

## Tech Stack

- **Backend:** Django 5.x, PostgreSQL
- **Frontend:** Django templates, Tailwind CSS (via CDN)
- **Detection engine:** Wazuh 4.x (manager, indexer, dashboard)
- **PDF generation:** WeasyPrint (HTML → PDF)
- **Charts:** Chart.js (via CDN)
- **AI drafting:** Groq API (free tier, OpenAI-compatible)
- **Config:** `django-environ` for environment-based settings
- **Auth hardening:** `django-axes` for login rate limiting
- **Error tracking:** Sentry (optional, opt-in via `SENTRY_DSN`)

---

## Setup (Local Development)

### Prerequisites

- Python 3.12+
- PostgreSQL 15+
- Wazuh manager 4.x (for the SOC features)
- Redis is not required

### Install

```bash
git clone git@github.com:agabadouglas308/zuko_cyber_shield.git
cd zuko_cyber_shield

python -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt