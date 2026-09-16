---
title: Sentinel-as-Code Custom Agents
description: Repository-specific Copilot agents for Microsoft Sentinel validation and release review
author: Uros Babic
ms.date: 2026-09-16
ms.topic: guide
---

## Purpose

This repository adopts the HVE Core custom-agent pattern for Sentinel-as-Code work.
The agents below are intentionally review-only. They can inspect files and run local
validation, but they must not deploy to Azure or modify live Sentinel resources.

## Available Agents

### Sentinel Asset Reviewer

Use `Sentinel Asset Reviewer` for changes to detections, KQL, ARM/Bicep templates,
playbooks, parsers, workbooks, or deployment scripts.

It checks asset structure, required fields, duplicate identifiers, suspicious references,
PowerShell syntax, JSON validity, and the repository validation script.

### Sentinel Security Reviewer

Use `Sentinel Security Reviewer` for GitHub Actions, OIDC, permissions, secrets,
workflow changes, deployment boundaries, and supply-chain risks.

It reviews the change without deploying or modifying files and reports findings by severity.

## Local Validation

The shared validation entry point is:

```powershell
./scripts/Test-SentinelAssets.ps1
```

The corresponding CI gate is [sentinel-pr-validation.yml](workflows/sentinel-pr-validation.yml).