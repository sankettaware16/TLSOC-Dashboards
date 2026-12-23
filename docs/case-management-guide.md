# TLSOC Case Management Guide

## Overview

Cases in TLSOC let you track security incidents from detection through resolution.
A case groups related alerts, evidence, and analyst notes into a single investigation thread.

## Creating a Case

1. Navigate to **SOC** → **Cases**
2. Click **Create Case**
3. Fill in:
   - **Title**: brief summary of the incident
   - **Severity**: Low / Medium / High / Critical
   - **Description**: what happened and what's known so far
   - **Assigned to**: the analyst responsible
4. Click **Create**

## Working a Case

- **Add alerts**: link fired alerts to this case from the Alerts page
- **Add notes**: document your investigation steps, findings, and decisions
- **Change status**: Open → In Progress → Resolved → Closed
- **Attach evidence**: reference specific log entries, screenshots, or external reports

## Case Workflow

```
Alert fired → Triage → Create/link case → Investigate → Document findings → Resolve → Close
```

## User Directory

The **User Directory** (**SOC** → **User Directory**) manages your SOC team members.
Add analysts here so they can be assigned to cases and appear in audit trails.
