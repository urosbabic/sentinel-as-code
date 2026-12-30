# Microsoft Sentinel-as-a-Code (CI/CD Pipeline)

[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft%20Sentinel-Cloud%20Native%20SIEM-blue?logo=azure-devops)](https://azure.microsoft.com/services/microsoft-sentinel/)
[![GitHub Actions](https://img.shields.io/badge/CI%2FCD-GitHub%20Actions-2088FF?logo=github-actions)](https://github.com/features/actions)
[![Security](https://img.shields.io/badge/Auth-OIDC%20Federated%20Identity-green)](https://learn.microsoft.com/azure/active-directory/develop/workload-identity-federation)
[![License](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

Automated **Detection-as-Code** and Content Deployment pipeline for **Microsoft Sentinel** using **GitHub Actions** and **OIDC (Workload Identity Federation)**.

---

## Solutions Analyzer dashboard

The [dashboard snapshot](dashboard/index.html) is based on Microsoft
[Solutions Analyzer](https://github.com/Azure/Azure-Sentinel/tree/master/Tools/Solutions%20Analyzer)
and was generated from repository commit `b742592` on December 24, 2026.
Once GitHub Pages is enabled with **GitHub Actions** as the source, it is
published at <https://urosbabic.github.io/sentinel-as-code/>.

This is a static snapshot, not an automatically refreshed analysis. It covers
the `MicrosoftSentinel/Detections` YAML files (excluding the template), its
workbooks, the UniFi workbook, and one custom detection exported from Microsoft
Graph. The UniFi directories are treated as
solutions for this experiment; connectors, parsers, and other repository
content are not comprehensively analyzed. The table inventory also includes
Microsoft reference data. Marketplace availability was not checked.

The Content view also indexes a small, explicitly labeled Microsoft sample:
two source files each for hunting queries, playbooks, parsers, watchlists, and
automation rules, eight data connector definitions, two analytic rules, one XDR
custom detection, and one XDR workbook. These entries link to the pinned
[Azure-Sentinel snapshot](https://github.com/Azure/Azure-Sentinel/tree/828b3d9288baf165d211b9d0518b93369cc24a32)
and are not deployed. The two analytic rules, XDR detection, and XDR workbook
are parsed and their queries inspected;
the other samples are inventory-only. An automation-rule file may contain multiple
rules. Connector and parser samples are also listed in their respective tabs and
are not included in the table dependency data. Microsoft source is distributed under its
[MIT license](https://github.com/Azure/Azure-Sentinel/blob/828b3d9288baf165d211b9d0518b93369cc24a32/LICENSE).

The ASIM tab contains a sample of five Microsoft schemas, with five selected
fields and two parser source links per schema. This is not a complete or live
ASIM inventory; refer to the linked Microsoft documentation for current schemas.
Samples are not deployed or validated against a workspace.
Summary cards count the items listed in each tab, including Microsoft samples;
they are not counts of deployed or live resources.

The Content view supports filtering by repository, content type, scope, analysis
mode, and exact table name, and searching names and source paths. It labels table
evidence as detected, inferred from literal function arguments, or declared;
dynamic values can remain unresolved and extraction is heuristic. The Microsoft
entries are only a small sample, not the complete upstream repository. Scope is
the repository source directory; analysis means the source was parsed and
queries inspected, not executed or validated against a workspace.

The Content view has **ISOC Custom Detections** and **ISOC Workbooks** filters.
They show the personal Graph export and selected Microsoft XDR examples; they
are not a complete inventory or evidence of ISOC deployment.

The **MITRE ATT&CK** tab displays declared tactics, technique identifiers, and
required data connectors from analyzed analytic rules and ISOC custom
detections in the two pinned snapshots. Filter by repository, required
connector, tactic, or technique and open a rule's pinned source. Connector
declarations do not establish that a connector is configured or its tables
have data. Counts are rule entries, not deployed detections or validated
coverage.
Technique identifiers are checked for format only, not against the MITRE catalog;
unrecognized formats are shown separately. Tactics and techniques on the same
rule are not assumed to be linked. Unanalyzed content is not included.

The linked Solutions Analyzer documentation and table pages are older static
reports; they do not include the newer table-evidence corrections or Microsoft
samples. Use the Content view's table filter for the updated relationships.

Other tabs have search and filters for their available fields. ASIM schema
buttons filter both the fields and parser views; the parser view also filters
by parser type, product, and listed table. Connector and parser samples remain
inventory-only, and unverified values are labeled accordingly.

Rebuild the metadata locally with Python, PyYAML, Git, and a local Azure-Sentinel
repository containing both the Solutions Analyzer and the pinned Microsoft commit:

```shell
python scripts\generate_dashboard_content_metadata.py --analyzer-dir "<path-to-Solutions-Analyzer>" --microsoft-repo "<path-to-Azure-Sentinel>"
```

The script reads the commits pinned in the dashboard's source links, blocks
network access during analysis, and does not embed queries in the metadata.

The analyzer is provided by Microsoft under the
[MIT License](dashboard/MICROSOFT-LICENSE.txt).

---

## 🎯 Project Overview

This repository implements a production-grade **Detection-as-Code** operating model for Microsoft Sentinel. Instead of manually authoring, tuning, and deploying detection rules directly in the Azure / Defender portal, all security content is treated as code:

- **Version Controlled:** Track rule versions, modifications, and tuning history with Git.
- **Peer-Reviewed & Governed:** Enforce review via Pull Requests before pushing detections to production.
- **Automated Deployment:** Continuous deployment to Microsoft Sentinel workspaces through GitHub Actions workflows.
- **Zero Secrets / Keyless Auth:** Authenticates directly to Microsoft Entra ID and Azure Resource Manager using OpenID Connect (OIDC) federated credentials—no expiring client secrets or certificates stored in GitHub.

---

## 🏗️ Architecture & Deployment Flow

<img width="726" height="868" alt="image" src="https://github.com/user-attachments/assets/e80c0fdb-3442-4fa4-87f6-a5ab7d73ee8e" />



## 📂 Repository Structure

```text
sentinel-as-code/
├── .github/
│   └── workflows/
│       └── sentinel-deploy.yml          # CI/CD deployment workflow
├── Detections/                          # Analytic Rules (KQL definitions)
│   ├── AzureActiveDirectory/            # Microsoft Entra ID detections (Identity & Access)
│   ├── Office365/                       # Exchange, Teams, SharePoint & OneDrive detections
│   ├── MicrosoftDefender/               # Defender XDR & Cloud alert integrations
│   ├── SecurityEvents/                  # Windows & Linux security event rules
│   └── AzureActivity/                   # Suspicious management & resource operations
├── Hunting Queries/                     # Proactive threat hunting KQL queries
├── Parsers/                             # ASIM Schema Parsers & KQL Workspace Functions
├── Workbooks/                           # Visual Dashboards & Security Monitoring (JSON)
└── Playbooks/                           # SOAR Automation Logic Apps (ARM / Bicep)
```

---

## 🚀 How It Works

1. **Detection Authoring:** Security engineers create or modify KQL Analytic Rules in YAML or JSON format under the `Detections/` folder.
2. **Validation:** GitHub Actions validates syntax, required fields, and rule configurations.
3. **Passwordless Authentication:** The workflow exchanges GitHub's OIDC token for an Azure Entra ID access token with scoped RBAC permissions.
4. **Idempotent Deployment:** Rules are published or updated in the target Microsoft Sentinel workspace (`sentinel-law`) without downtime or duplicates.

---

## 🔐 Authentication & Prerequisites

### 1. Azure RBAC Permissions
The App Registration configured for GitHub Actions requires:
- **Microsoft Sentinel Contributor** on the target Resource Group / Workspace.
- **Logic Apps Contributor** *(if deploying Playbooks)*.

### 2. Federated Identity Credential
Configured on the Microsoft Entra App Registration:
- **Issuer:** `https://token.actions.githubusercontent.com`
- **Subject:** `repo:<github-organization>/<repository-name>:ref:refs/heads/main`
- **Audience:** `api://AzureADTokenExchange`

### 3. GitHub Secrets
Configure the following secrets in **Settings > Secrets and variables > Actions**:

| Secret Name | Description |
| :--- | :--- |
| `AZURE_CLIENT_ID` | Application (Client) ID of the Entra App Registration |
| `AZURE_TENANT_ID` | Microsoft Entra Directory (Tenant) ID |
| `AZURE_SUBSCRIPTION_ID` | Azure Subscription ID hosting Sentinel |
| `AZURE_RESOURCE_GROUP` | Target Azure Resource Group name |
| `AZURE_WORKSPACE_NAME` | Target Microsoft Sentinel / Log Analytics Workspace name |

---

## 📖 Best Practices

- **Branch Protection:** Protect the `main` branch with mandatory Pull Request reviews.
- **Rule Tuning:** Always document suppression criteria, severity changes, and false-positive notes in commit messages and PR descriptions.
- **Testing:** Verify KQL query performance in Log Analytics before committing rules.
