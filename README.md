# RemMap AI Security — Elastic / ELK Fleet Integration

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Standards-compliant **Elastic Fleet Integration (`remmap_ai_security` v0.1.0)** that brings unified AI, MCP, and agent supply-chain security into **Elasticsearch and Kibana** at **$0**:

- **Live RemMap Threat Intelligence (`threat_feed`):** Polls `https://remmap.com/threats.json` via Elastic Agent `httpjson` and maps advisories into Elastic Common Schema (ECS) `threat.*` and `vulnerability.*` fields.
- **Unified SARIF 2.1.0 Findings (`sarif_findings`):** Ingests SARIF 2.1.0 reports from **RemMap scanners** (`remmap-skill-scan`, `remmap-ci-audit`, `remmap-mcp-scan`, `remmap-a2a-audit`, `remmap-k8s-iac-audit`) **and NVIDIA SkillSpector** side-by-side into unified ECS `vulnerability.*`, `rule.*`, and `event.*` fields.
- **Pre-built Kibana Dashboard:** Includes `remmap-ai-security-overview.json` comparing scanner findings, severity breakdown, and live threat advisories.

## Quick Start

### 1. Install the Fleet Integration `.zip`

Download `remmap_ai_security-0.1.0.zip` from [GitHub Releases](https://github.com/remmapai/remmap-elastic-integration/releases/tag/v0.1.0) or build locally:

```bash
python3 scripts/build_package.py
```

Upload via **Kibana -> Fleet -> Integrations -> Upload integration package** or install with `elastic-package`:

```bash
elastic-package install --zip dist/remmap_ai_security-0.1.0.zip
```

### 2. Normalize RemMap & NVIDIA SkillSpector SARIF 2.1.0 to ECS NDJSON

```bash
python3 scripts/sarif_to_ndjson.py remmap-skill-scan.sarif skillspector.sarif -o /var/log/remmap/sarif-findings.ndjson
```

## Contact & License

- Maintainer: RemMap (`contact@remmap.com`)
- Homepage: https://remmap.com/tools
- License: MIT
