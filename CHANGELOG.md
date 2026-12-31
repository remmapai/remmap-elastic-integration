# Changelog

## Unreleased - 2026-12-31

### Added

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added five ARTEX EQL detections for the self-declared assessment User-Agent, run markers in browser User-Agents, Docker-related User-Agents, Docker API port requests, and task working directories in process events. Included positive and negative tests. Detection rules: 23 → 28.

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. Detection rules: 16 → 23.
- Added a high-severity case-insensitive EQL detection for ARTEX, AntiFox, and ScopeWeaver User-Agents. Detection rules: 15 → 16. Added an ARTEX burst hint to the existing multi-tool HTTP burst rule.
