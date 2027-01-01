#!/usr/bin/env python3
"""Generate RemMap Kibana detection rules (NDJSON + TOML sources) and the Zeek AI security dashboard NDJSON."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "detection-rules"
DASH_DIR = ROOT / "dashboards"

ATTACK = "https://attack.mitre.org"
TACTICS = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0043": "Reconnaissance",
}
TECHNIQUES = {
    "T1071.001": ("Application Layer Protocol", "Web Protocols", "T1071"),
    "T1071.004": ("Application Layer Protocol", "DNS", "T1071"),
    "T1572": ("Protocol Tunneling", None, None),
    "T1048.003": ("Exfiltration Over Alternative Protocol", "Exfiltration Over Unencrypted Non-C2 Protocol", "T1048"),
    "T1567": ("Exfiltration Over Web Service", None, None),
    "T1552.005": ("Unsecured Credentials", "Cloud Instance Metadata API", "T1552"),
    "T1552.001": ("Unsecured Credentials", "Credentials In Files", "T1552"),
    "T1040": ("Network Sniffing", None, None),
    "T1021": ("Remote Services", None, None),
    "T1557": ("Adversary-in-the-Middle", None, None),
    "T1046": ("Network Service Discovery", None, None),
    "T1098.003": ("Account Manipulation", "Additional Cloud Roles", "T1098"),
    "T1078.004": ("Valid Accounts", "Cloud Accounts", "T1078"),
    "T1098.001": ("Account Manipulation", "Additional Cloud Credentials", "T1098"),
    "T1552": ("Unsecured Credentials", None, None),
    "T1595": ("Active Scanning", None, None),
    "T1556": ("Modify Authentication Process", None, None),
    "T1059": ("Command and Scripting Interpreter", None, None),
    "T1190": ("Exploit Public-Facing Application", None, None),
    "T1195.002": ("Supply Chain Compromise", "Compromise Software Supply Chain", "T1195"),
}


TECHNIQUES.update({
    'T1199': ('Trusted Relationship', None, None),
    'T1595.002': ('Active Scanning', 'Vulnerability Scanning', 'T1595'),
    'T1078': ('Valid Accounts', None, None),
    'T1098': ('Account Manipulation', None, None),
    'T1565.001': ('Data Manipulation', 'Stored Data Manipulation', 'T1565'),
    'T1528': ('Steal Application Access Token', None, None),
    'T1550.001': ('Use Alternate Authentication Material', 'Application Access Token', 'T1550'),
    'T1204.002': ('User Execution', 'Malicious File', 'T1204'),
    'T1203': ('Exploitation for Client Execution', None, None),
    'T1685': ('Disable or Modify Tools', None, None),
    'T1083': ('File and Directory Discovery', None, None),
    'T1005': ('Data from Local System', None, None),
    'T1546': ('Event Triggered Execution', None, None),
})
TACTICS.update({'TA0112': 'Defense Impairment', 'TA0009': 'Collection'})
MITRE_MAPPINGS = {
    'zeek_mcp_unencrypted_http': {'atlas': ['AML.T0132'], 'attack': []},
    'zeek_mcp_external_endpoint': {'atlas': ['AML.T0118.001', 'AML.T0025'], 'attack': []},
    'zeek_a2a_external_discovery': {'atlas': ['AML.T0084', 'AML.T0118.001'], 'attack': [('TA0001', ['T1199'])]},
    'zeek_a2a_unencrypted_task': {'atlas': ['AML.T0132', 'AML.T0118.001'], 'attack': []},
    'zeek_shadow_ai_burst_egress': {'atlas': ['AML.T0025'], 'attack': []},
    'aof_multi_tool_http_family_burst': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': []},
    'aof_ai_platform_exploitation_probe': {'atlas': ['AML.T0049', 'AML.T0116'], 'attack': [('TA0043', ['T1595.002'])]},
    'aof_artex_ci_secret_exfil_and_runner': {'atlas': ['AML.T0055', 'AML.T0025'], 'attack': [('TA0006', ['T1552'])]},
    'aof_artex_http_user_agent': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': []},
    'agent_mcp_launch_credentials': {'atlas': ['AML.T0083', 'AML.T0055'], 'attack': []},
    'agent_mcp_remote_browser_control': {'atlas': ['AML.T0053', 'AML.T0156'], 'attack': []},
    'agent_mcp_lethal_trifecta': {'atlas': ['AML.T0086', 'AML.T0051.001'], 'attack': []},
    'agent_email_to_agent': {'atlas': ['AML.T0051.001', 'AML.T0052.000'], 'attack': []},
    'agent_unverified_agent_identity': {'atlas': ['AML.T0073', 'AML.T0012'], 'attack': [('TA0004', ['T1078'])]},
    'agent_review_subagent_privileges': {'atlas': ['AML.T0053', 'AML.T0081'], 'attack': [('TA0003', ['T1098'])]},
    'agent_risky_agent_tool_calls': {'atlas': ['AML.T0053', 'AML.T0102'], 'attack': []},
    'aof_artex_assessment_user_agent': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': []},
    'aof_artex_browser_user_agent': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': []},
    'aof_artex_docker_user_agent': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': []},
    'aof_artex_docker_api_ports': {'atlas': ['AML.T0116', 'AML.T0006.002'], 'attack': [('TA0007', ['T1046'])]},
    'aof_artex_task_directory_process': {'atlas': ['AML.T0050', 'AML.T0124'], 'attack': []},
    'agent_pullfrog_codex_config_write': {'atlas': ['AML.T0081', 'AML.T0103'], 'attack': [('TA0040', ['T1565.001'])]},
    'agent_artex_traffic_tool_access': {'atlas': ['AML.T0086', 'AML.T0053'], 'attack': [('TA0006', ['T1040'])]},
    'agent_artex_browser_internal_access': {'atlas': ['AML.T0055', 'AML.T0089'], 'attack': [('TA0006', ['T1552.005'])]},
    'agent_mcp_credential_elicitation': {'atlas': ['AML.T0098', 'AML.T0052'], 'attack': [('TA0006', ['T1528'])]},
    'agent_mcp_container_isolation': {'atlas': ['AML.T0105', 'AML.T0132'], 'attack': [('TA0004', ['T1611'])]},
    'agent_mcp_subprocess_error_disclosure': {'atlas': ['AML.T0098', 'AML.T0055'], 'attack': []},
    'agent_agent_credential_redirect': {'atlas': ['AML.T0025'], 'attack': [('TA0008', ['T1550.001'])]},
    'agent_agent_memory_untrusted_content': {'atlas': ['AML.T0080.000', 'AML.T0051.001'], 'attack': [('TA0040', ['T1565.001'])]},
    'agent_langchain_dangerous_loading': {'atlas': ['AML.T0011.000', 'AML.T0148'], 'attack': [('TA0002', ['T1204.002'])]},
    'agent_langgraph_checkpoint_deserialization': {'atlas': ['AML.T0011.000', 'AML.T0148'], 'attack': [('TA0002', ['T1203'])]},
    'agent_agent_tool_approval_disabled': {'atlas': ['AML.T0081', 'AML.T0053'], 'attack': [('TA0112', ['T1685'])]},
    'agent_model_serving_privileged_runtime': {'atlas': ['AML.T0132', 'AML.T0050'], 'attack': [('TA0001', ['T1190'])]},
    'agent_model_serving_request_templates': {'atlas': ['AML.T0051.000', 'AML.T0049'], 'attack': []},
    'agent_pulumi_mcp_provider_schema': {'atlas': ['AML.T0010.005', 'AML.T0011.002'], 'attack': [('TA0001', ['T1195.001'])]},
    'agent_godot_mcp_script_path': {'atlas': ['AML.T0050', 'AML.T0053'], 'attack': []},
    'agent_gmail_mcp_attachment_traversal': {'atlas': ['AML.T0053', 'AML.T0037'], 'attack': [('TA0007', ['T1083'])]},
    'agent_artex_text_plain_mcp_registration': {'atlas': ['AML.T0081', 'AML.T0010.005'], 'attack': [('TA0001', ['T1195.001'])]},
    'agent_artex_ask_operator_sensitive_file': {'atlas': ['AML.T0037', 'AML.T0053'], 'attack': [('TA0009', ['T1005'])]},
    'agent_artex_llm_model_redirect': {'atlas': ['AML.T0040'], 'attack': [('TA0006', ['T1557'])]},
    'agent_mcp_legacy_protocol_entry_point': {'atlas': ['AML.T0132'], 'attack': [('TA0001', ['T1190'])]},
    'agent_mcp_environment_findings': {'atlas': ['AML.T0086', 'AML.T0083'], 'attack': []},
    'agent_mcp_runtime_environment_egress': {'atlas': ['AML.T0083', 'AML.T0025'], 'attack': [('TA0006', ['T1552'])]},
    'agent_artex_named_steps': {'atlas': ['AML.T0116', 'AML.T0006'], 'attack': []},
    'agent_framework_local_code_execution': {'atlas': ['AML.T0050', 'AML.T0102'], 'attack': [('TA0002', ['T1059.004'])]},
    'agent_litellm_runtime_auth_fail_open': {'atlas': ['AML.T0132', 'AML.T0040'], 'attack': []},
    'agent_ollama_runtime_wildcard_origins': {'atlas': ['AML.T0132', 'AML.T0040'], 'attack': []},
    'agent_mcp_nonlocal_schema_reference': {'atlas': ['AML.T0110.000', 'AML.T0037'], 'attack': []},
    'agent_mcp_unrestricted_schema_resolution': {'atlas': ['AML.T0110.000', 'AML.T0037'], 'attack': [('TA0009', ['T1005'])]},
    'agent_ai_workload_docker_socket': {'atlas': ['AML.T0105', 'AML.T0132'], 'attack': []},
    'agent_vulnerable_oauth2_proxy_ai': {'atlas': ['AML.T0132', 'AML.T0049'], 'attack': []},
    'agent_plugin_hook_risky_command': {'atlas': ['AML.T0142', 'AML.T0011.002'], 'attack': [('TA0004', ['T1546'])]},
    'agent_plugin_mcp_unpinned_or_plaintext': {'atlas': ['AML.T0010.005', 'AML.T0081'], 'attack': []},
    'agent_plugin_bundle_boundary_conflict': {'atlas': ['AML.T0011.002', 'AML.T0142'], 'attack': [('TA0007', ['T1083'])]},
    'agent_mcp_http_server_affected_release': {'atlas': ['AML.T0132', 'AML.T0049'], 'attack': []},
    'agent_mobile_mcp_unauthenticated_sse': {'atlas': ['AML.T0132', 'AML.T0049'], 'attack': []},
    'agent_deeptutor_permissive_cors': {'atlas': ['AML.T0132', 'AML.T0049'], 'attack': []},
    'agent_tidewave_rails_remote_access': {'atlas': ['AML.T0132', 'AML.T0049'], 'attack': []},
}

ZEEK_INDEX = ["logs-*", "zeek-*", "filebeat-*"]
NOTICE_NOTE = 'note: "{n}" or zeek.notice.note: "{n}"'


def notice_query(*notes: str) -> str:
    parts = []
    for n in notes:
        parts.append(f'note: "{n}"')
        parts.append(f'zeek.notice.note: "{n}"')
    return " or ".join(parts)


RULES = [
    dict(
        slug="zeek_mcp_unencrypted_http",
        name="RemMap Zeek: MCP Traffic Over Unencrypted HTTP",
        description="Detects Model Context Protocol (MCP) Streamable HTTP or SSE sessions carried over plaintext HTTP, as raised by the RemMap Zeek package notice RemMap::MCP_Unencrypted_HTTP. Plaintext MCP exposes JSON-RPC tool calls, session identifiers, and any credentials passed to MCP servers to on-path observers.",
        query=notice_query("RemMap::MCP_Unencrypted_HTTP"),
        severity="medium", risk_score=47,
        threat=[("TA0006", ["T1040"]), ("TA0011", ["T1071.001"])],
        false_positives=["MCP servers intentionally bound to loopback or an isolated development subnet that is not listed in RemMap::mcp_plaintext_exempt_subnets.", "Lab or CI environments that exercise MCP over HTTP without TLS termination."],
        investigation="Review the notice msg, source and destination hosts, and the matching remmap_ai_protocol.log entry (transport, uri, jsonrpc_method). Confirm whether TLS is terminated elsewhere, then move the MCP server behind HTTPS or restrict it to an exempt internal subnet.",
    ),
    dict(
        slug="zeek_mcp_external_endpoint",
        name="RemMap Zeek: Internal Host Contacting External MCP Endpoint",
        description="Detects an internal host contacting an external MCP endpoint that is not on the approved MCP host allowlist (RemMap::MCP_External_Endpoint). Unapproved external MCP servers can return tool definitions or results that manipulate AI agents, or receive sensitive context from them.",
        query=notice_query("RemMap::MCP_External_Endpoint"),
        severity="high", risk_score=73,
        threat=[("TA0011", ["T1071.001"]), ("TA0010", ["T1567"])],
        false_positives=["Newly adopted SaaS MCP servers that have not yet been added to RemMap::allowed_mcp_hosts.", "Developer workstations evaluating third-party MCP integrations."],
        investigation="Identify the external MCP host from the notice message and remmap_ai_protocol.log host/uri fields. Verify the business owner and data shared with the endpoint; add approved partners to RemMap::allowed_mcp_hosts.",
    ),
    dict(
        slug="zeek_a2a_external_discovery",
        name="RemMap Zeek: External A2A Agent Card Discovery",
        description="Detects an internal host fetching an Agent-to-Agent (A2A) Agent Card (/.well-known/agent.json or agent-card.json) from an external, unapproved host (RemMap::A2A_External_Discovery). Unexpected agent discovery can indicate shadow agent deployments or agents being pointed at untrusted peers.",
        query=notice_query("RemMap::A2A_External_Discovery"),
        severity="medium", risk_score=47,
        threat=[("TA0007", ["T1046"]), ("TA0011", ["T1071.001"])],
        false_positives=["Approved partner agents whose hosts are not yet listed in RemMap::allowed_a2a_hosts.", "Agent framework health checks that fetch remote Agent Cards."],
        investigation="Check which internal host requested the Agent Card and whether the remote agent is an approved partner. Review subsequent A2A task traffic from the same source.",
    ),
    dict(
        slug="zeek_a2a_unencrypted_task",
        name="RemMap Zeek: A2A Task or Message Sent Over Plaintext HTTP",
        description="Detects Agent-to-Agent task or message requests (tasks/send, tasks/get, message/send, message/stream) transmitted over unencrypted HTTP (RemMap::A2A_Unencrypted_Task). Plaintext A2A exchanges can leak task content, artifacts, and authentication tokens.",
        query=notice_query("RemMap::A2A_Unencrypted_Task"),
        severity="medium", risk_score=47,
        threat=[("TA0006", ["T1040"]), ("TA0011", ["T1071.001"])],
        false_positives=["A2A agents communicating only within a loopback or exempt development subnet not listed in RemMap::mcp_plaintext_exempt_subnets."],
        investigation="Review the JSON-RPC method and destination in remmap_ai_protocol.log and require TLS for the A2A endpoint.",
    ),
    dict(
        slug="zeek_shadow_ai_burst_egress",
        name="RemMap Zeek: Shadow-AI LLM API Burst Egress",
        description="Detects a burst of unapproved outbound sessions from one internal source to external LLM / AI API providers within a five-minute window (RemMap::Shadow_AI_Burst_Egress). Bursts often indicate automated data submission to unsanctioned AI services, scripted key abuse, or an agent looping against an external model.",
        query=notice_query("RemMap::Shadow_AI_Burst_Egress"),
        language="eql",
        severity="high", risk_score=73,
        threat=[("TA0010", ["T1567"]), ("TA0011", ["T1071.001"])],
        false_positives=["Sanctioned AI gateways or batch jobs whose source IPs are not yet in RemMap::allowed_llm_sources.", "Approved providers not yet listed in RemMap::allowed_llm_providers or RemMap::allowed_llm_domains."],
        investigation="Pivot on the source IP in remmap_llm_egress.log to list providers, domains, and channels (tls-sni or http-host). Determine the process or user responsible and route approved usage through the sanctioned AI gateway.",
    ),
    dict(
        slug="zeek_dns_tunneling",
        name="RemMap Zeek: DNS Tunneling Indicators (High Entropy, TXT Burst, Cardinality Spike)",
        description="Detects DNS tunneling and DNS-based exfiltration indicators raised by the RemMap Zeek package: long high-entropy leftmost labels (RemMap::DNS_High_Entropy_Label), bursts of TXT/NULL queries to one base domain (RemMap::DNS_TXT_Tunnel_Burst), and spikes in unique subdomains per source and base domain (RemMap::DNS_Subdomain_Cardinality_Spike).",
        query=notice_query("RemMap::DNS_High_Entropy_Label", "RemMap::DNS_TXT_Tunnel_Burst", "RemMap::DNS_Subdomain_Cardinality_Spike"),
        severity="high", risk_score=73,
        threat=[("TA0011", ["T1071.004", "T1572"]), ("TA0010", ["T1048.003"])],
        false_positives=["Anti-spam, reputation, and CDN services that encode hashes or tokens in DNS labels.", "Security products that perform high-volume TXT lookups."],
        investigation="Extract the base domain and source from the notice message, review dns.log for query types, label lengths, and response sizes, and check whether the base domain is newly registered or rare in the environment.",
    ),
    dict(
        slug="zeek_unauthorized_doh",
        name="RemMap Zeek: Unauthorized DNS-over-HTTPS Resolver",
        description="Detects connections to known public DNS-over-HTTPS resolvers that are not on the approved DoH allowlist, observed via TLS SNI or plaintext HTTP /dns-query requests (RemMap::DNS_Unauthorized_DoH). Unapproved DoH bypasses enterprise DNS monitoring and filtering.",
        query=notice_query("RemMap::DNS_Unauthorized_DoH"),
        severity="medium", risk_score=47,
        threat=[("TA0011", ["T1071.004"]), ("TA0005", ["T1572"])],
        false_positives=["Browsers or operating systems with built-in secure DNS enabled by default.", "Corporate DoH resolvers not yet added to RemMap::allowed_doh_resolvers."],
        investigation="Identify the source host and DoH resolver, confirm whether secure DNS is managed by policy, and block or approve the resolver as appropriate.",
    ),
    dict(
        slug="zeek_unexpected_bgp_peer",
        name="RemMap Zeek: Unexpected BGP Peer Session",
        description="Detects BGP sessions on TCP/179 where neither endpoint is an approved BGP peer (RemMap::Net_Unexpected_BGP_Peer). Unexpected peering can indicate rogue routers, route hijacking preparation, or unauthorized network changes.",
        query=notice_query("RemMap::Net_Unexpected_BGP_Peer"),
        severity="high", risk_score=73,
        threat=[("TA0005", ["T1557"])],
        false_positives=["Newly commissioned routers or route reflectors not yet added to RemMap::allowed_bgp_peers.", "Network lab segments running routing daemons."],
        investigation="Validate both endpoints against the network inventory and router BGP neighbor configuration, and review router logs for session resets or prefix changes around the same time.",
    ),
    dict(
        slug="zeek_plaintext_snmp_or_telnet",
        name="RemMap Zeek: Plaintext SNMPv1/v2c or Telnet Management",
        description="Detects legacy cleartext management protocols on network infrastructure: unencrypted SNMPv1/v2c on UDP/161 or UDP/162 (RemMap::Net_Plaintext_SNMP, community strings redacted by Zeek) and Telnet sessions on TCP/23 (RemMap::Net_Telnet_Management). Both expose credentials and configuration to interception.",
        query=notice_query("RemMap::Net_Plaintext_SNMP", "RemMap::Net_Telnet_Management"),
        severity="medium", risk_score=47,
        threat=[("TA0006", ["T1040"]), ("TA0008", ["T1021"])],
        false_positives=["Legacy devices that only support SNMPv2c or Telnet and are isolated on a management network.", "Approved SNMP managers not yet listed in RemMap::allowed_snmp_managers."],
        investigation="Identify the managed device and manager, then plan migration to SNMPv3 (authPriv) and SSH. Rotate any community strings or credentials that traversed the cleartext session.",
    ),
    dict(
        slug="zeek_cloud_imdsv1_credential_access",
        name="RemMap Zeek: Cloud Instance Metadata Credential Access (IMDSv1, GCP, ECS)",
        description="Detects requests for cloud instance or task credentials from metadata services: AWS IMDSv1 security-credential requests without an X-aws-ec2-metadata-token header, GCP metadata service-account token requests, and AWS ECS task credential endpoints (RemMap::Cloud_IMDSv1_Credential_Access). IMDSv1 is commonly abused through SSRF to steal role credentials.",
        query=notice_query("RemMap::Cloud_IMDSv1_Credential_Access"),
        severity="high", risk_score=73,
        threat=[("TA0006", ["T1552.005"])],
        false_positives=["Legacy SDKs, agents, or base images that still use IMDSv1 to obtain role credentials.", "Instance bootstrap scripts retrieving credentials during provisioning."],
        investigation="Identify the requesting workload and URI from the notice message, check CloudTrail or cloud audit logs for use of the role credentials from unexpected addresses, and enforce IMDSv2 (HttpTokens=required).",
    ),
    dict(
        slug="zeek_plaintext_api_key_http",
        name="RemMap Zeek: Plaintext API Key or Token in Unencrypted HTTP",
        description="Detects API keys and access tokens (for example AWS access key IDs, GitHub tokens, and AI provider API keys) observed in unencrypted HTTP headers or URIs (RemMap::Cred_Plaintext_API_Key_HTTP). The Zeek notice records only the credential type and location; secret values are redacted.",
        query=notice_query("RemMap::Cred_Plaintext_API_Key_HTTP"),
        severity="high", risk_score=73,
        threat=[("TA0006", ["T1552", "T1040"])],
        false_positives=["Internal services that pass non-production test keys over HTTP on isolated networks.", "Health checks that include placeholder tokens."],
        investigation="Use the credential type and location (uri or header name) in the notice to find the client and server, rotate the exposed credential, and move the service to HTTPS.",
    ),
    dict(
        slug="cloud_iam_wildcard_privilege_escalation",
        name="RemMap Cloud: IAM Policy With Wildcard Administrator Privileges Granted",
        description="Detects AWS IAM policy changes that grant wildcard administrative privileges: attaching the AdministratorAccess managed policy, or creating or updating inline or managed policies whose document allows every action (Action \"*\", including the URL-encoded form CloudTrail records). Also detects Kubernetes RBAC bindings that grant cluster-admin. These changes are common privilege-escalation and persistence steps after credential compromise.",
        query='(event.dataset:"aws.cloudtrail" and event.action:("AttachUserPolicy" or "AttachRolePolicy" or "AttachGroupPolicy") and aws.cloudtrail.request_parameters:*AdministratorAccess*) or (event.dataset:"aws.cloudtrail" and event.action:("PutUserPolicy" or "PutRolePolicy" or "PutGroupPolicy" or "CreatePolicy" or "CreatePolicyVersion") and (aws.cloudtrail.request_parameters:*AdministratorAccess* or aws.cloudtrail.request_parameters:*Action%22%3A%22%2A%22* or aws.cloudtrail.request_parameters:*Action%22%3A%5B%22%2A%22* or aws.cloudtrail.request_parameters:"*Action\\":\\"\\*\\"*")) or (event.dataset:"kubernetes.audit_logs" and kubernetes.audit.objectRef.resource:("clusterrolebindings" or "rolebindings") and kubernetes.audit.requestObject.roleRef.name:"cluster-admin" and event.action:("create" or "update" or "patch"))',
        index=["logs-*", "filebeat-*", "logs-aws.cloudtrail-*", "logs-kubernetes.audit_logs-*"],
        severity="high", risk_score=73,
        threat=[("TA0004", ["T1098.003", "T1078.004"]), ("TA0003", ["T1098.003"])],
        false_positives=["Infrastructure-as-code pipelines or break-glass administrators that legitimately attach AdministratorAccess.", "Platform controllers that create cluster-admin bindings during cluster bootstrap."],
        investigation="Review the IAM principal or Kubernetes user that made the change, the target identity, source IP, and user agent, and compare against change tickets. Remove unauthorized grants and rotate credentials of the actor if compromise is suspected.",
    ),
    dict(
        slug="aof_multi_tool_http_family_burst",
        name="RemMap AOF: Multi-Tool HTTP Burst or Agentic Offensive Framework Artifact",
        description="Detects durable Agentic Offensive Framework (ARTEX, CyberStrikeAI, PentAGI, HexStrike AI, Strix, Cairn) behavioral tempo where a single source cycles rapidly through multiple HTTP User-Agent tool families, or sends explicit AOF framework markers such as ARTEX_UA or HexStrike. This burst signal also helps identify ARTEX when newer versions or changed configurations omit its default User-Agents.",
        query=notice_query("RemMap::AOF_Tool_Family_Burst", "RemMap::AOF_Framework_Artifact") + ' or user_agent.original: (*ARTEX_UA* or *HexStrike* or *CyberStrikeAI* or *PentAGI* or *Strix-Agent*)',
        index=["logs-*", "zeek-*", "filebeat-*"],
        severity="high", risk_score=73,
        threat=[("TA0043", ["T1595"]), ("TA0001", ["T1190"])],
        false_positives=["Authorized penetration testing hosts not yet added to RemMap::allowed_aof_scanners."],
        investigation="Inspect the source IP, HTTP User-Agent sequence, target URIs, and request cadence. Block unauthorized external scanners and verify whether any probed endpoints returned 2xx responses.",
    ),
    dict(
        slug="aof_ai_platform_exploitation_probe",
        name="RemMap AOF: Exploitation Probe Against Internet-Facing AI Platform",
        description="Detects Agentic Offensive Framework HTTP exploitation probes targeting Ray (/api/jobs), Langflow (/api/v1/validate/code), LiteLLM admin APIs, Dify console setup, and Flowise RCE endpoints.",
        query=notice_query("RemMap::AOF_AI_Platform_Exploit_Probe") + ' or (http.request.method: ("POST" or "PUT") and url.path: ("/api/jobs"* or "/api/v1/validate/code"* or "/key/generate"* or "/model/new"* or "/console/api/setup"* or "/api/v1/node-load-method"*))',
        index=["logs-*", "zeek-*", "filebeat-*"],
        severity="high", risk_score=73,
        threat=[("TA0001", ["T1190"]), ("TA0006", ["T1552"])],
        false_positives=["Authorized administrators submitting jobs or managing internal Ray, Langflow, LiteLLM, Dify, or Flowise deployments."],
        investigation="Confirm whether the target AI platform is intentionally exposed, inspect POST bodies and response codes, and rotate any LLM API keys or cloud credentials stored on the host.",
    ),
    dict(
        slug="aof_artex_ci_secret_exfil_and_runner",
        name="RemMap AOF: ARTEX CI Secret Exfiltration, Disposable Runner, or GPU Recon",
        description="Detects ARTEX Agentic Offensive Framework GitHub Actions supply-chain indicators including bulk secret dumps via toJSON(secrets), /app/data/tasks/ raw output paths, disposable grw<digits> self-hosted runners, and post-exploit GPU/ECS credential reconnaissance (NO_NVSMI, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI).",
        query='process.command_line: (*"toJSON(secrets)"* or *"/app/data/tasks/"* or *"NO_NVSMI"* or *"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"*) or github.audit.runner_name: grw*',
        index=["logs-*", "filebeat-*", "logs-github.audit-*"],
        severity="critical", risk_score=99,
        threat=[("TA0006", ["T1552.001", "T1552.005"]), ("TA0001", ["T1195.002"])],
        false_positives=["Security auditing workflows explicitly testing secret-redaction controls or organizations using grw* as an internal runner prefix."],
        investigation="Immediately revoke exposed GitHub, cloud, and LLM API secrets, remove unauthorized self-hosted runners and workflow commits, and inspect recent workflow run artifacts.",
    ),
    dict(
        slug="aof_artex_http_user_agent",
        name="RemMap AOF: ARTEX, AntiFox, or ScopeWeaver HTTP User-Agent",
        description="Detects default HTTP User-Agent strings of the ARTEX agentic offensive framework (artex-enrich/1.0, artex-agent, artex/1.0, artx/1.0) and the names used in web requests by its forks AntiFox and ScopeWeaver. Matching is case-insensitive and limited to the User-Agent field. Microsoft and FortiGuard Labs describe ARTEX as chaining reconnaissance, credential attacks, and web application exploitation; some newer versions no longer send these User-Agents and operators can change them, so the absence of a match does not rule out ARTEX activity. Also review fast bursts of varied requests from a single source.",
        query="any where user_agent.original like~ (\"*artex-enrich/1.0*\", \"*artex-agent*\", \"*artex/1.0*\", \"*artx/1.0*\", \"*antifox*\", \"*scopeweaver*\") or user_agent like~ (\"*artex-enrich/1.0*\", \"*artex-agent*\", \"*artex/1.0*\", \"*artx/1.0*\", \"*antifox*\", \"*scopeweaver*\")",
        language="eql",
        preserve_query=True,
        index=["logs-*", "zeek-*", "filebeat-*"],
        severity="high", risk_score=73,
        threat=[("TA0043", ["T1595"])],
        false_positives=["Authorized penetration testing or adversary emulation using default ARTEX, AntiFox, or ScopeWeaver User-Agents"],
        investigation="Review the source IP, requested paths, and response codes. Correlate with rapid bursts of varied requests and repeated failed sign-ins across multiple accounts from the same source.",
        references=[
        "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
        "https://www.fortiguard.com/outbreak-alert/artex",
        "https://stopartex.com"
],
    ),
]


# Agent security findings from RemMap and the corresponding Zeek notices.
RULES.extend([{'slug': 'agent_mcp_launch_credentials',
  'name': 'RemMap Agent Security: MCP Credentials in Configuration or Launch Arguments',
  'description': 'Detects RemMap MCP001 findings, including credentials hardcoded in MCP server command arguments, '
                 'Bearer authorization headers, token options, and URL query parameters, and the corresponding RemMap '
                 'Zeek notice.',
  'severity': 'high',
  'risk_score': 73,
  'threat': [('TA0006', ['T1552.001'])],
  'false_positives': ['Historical scan output from before the exposed credential was rotated.'],
  'investigation': 'Rotate any exposed credential and replace the literal value with an environment or secret-store '
                   'reference.',
  'references': ['https://remmap.com/tools#rule-mcp001'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("MCP001")) or note: '
           '"RemMap::MCP_Launch_Credentials" or zeek.notice.note: "RemMap::MCP_Launch_Credentials"'},
 {'slug': 'agent_mcp_remote_browser_control',
  'name': 'RemMap Agent Security: MCP Remote Browser Control',
  'description': 'Detects RemMap MCP032 advisory findings for Chrome DevTools, Playwright, or Puppeteer MCP servers '
                 'that connect to a non-local browser control endpoint or enable experimental WebMCP, and '
                 'corresponding RemMap Zeek notices for remote Chrome DevTools connections.',
  'severity': 'low',
  'risk_score': 21,
  'threat': [('TA0008', ['T1021'])],
  'false_positives': ['Approved remote browser automation or development environments.'],
  'investigation': 'Confirm that the remote browser is approved; prefer a local browser endpoint and restrict access '
                   'to DevTools ports.',
  'references': ['https://remmap.com/tools#rule-mcp032'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("MCP032")) or note: '
           '"RemMap::MCP_Remote_Browser_Control" or zeek.notice.note: "RemMap::MCP_Remote_Browser_Control"'},
 {'slug': 'agent_mcp_lethal_trifecta',
  'name': 'RemMap Agent Security: MCP Lethal Trifecta',
  'description': 'Detects RemMap MCP033 findings where one agent combines private-data access, untrusted content, and '
                 'outbound communication, and corresponding RemMap Zeek notices when one client uses all three MCP '
                 'tool categories within ten minutes.',
  'severity': 'high',
  'risk_score': 73,
  'threat': [('TA0010', ['T1567'])],
  'false_positives': ['Agents with configured human approval or destination allowlists.'],
  'investigation': 'Separate the agent capabilities or require human approval and restrict outbound destinations.',
  'references': ['https://remmap.com/tools#rule-mcp033'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("MCP033")) or note: "RemMap::MCP_Lethal_Trifecta" '
           'or zeek.notice.note: "RemMap::MCP_Lethal_Trifecta"'},
 {'slug': 'agent_email_to_agent',
  'name': 'RemMap Agent Security: Email-to-Agent Pipeline Security Risks',
  'description': 'Detects RemMap A2A025, A2A026, and A2A027 findings for undelimited inbound email in model prompts, '
                 'email-driven agents with ungated outbound tools, and automatic replies without mail-loop protection, '
                 'plus corresponding RemMap Zeek notices.',
  'severity': 'high',
  'risk_score': 73,
  'threat': [('TA0001', ['T1190'])],
  'false_positives': ['Approved email summarization workflows with equivalent safeguards.'],
  'investigation': 'Delimit inbound email as untrusted data, require approval or recipient allowlists for email '
                   'actions, and add mail-loop protection.',
  'references': ['https://remmap.com/tools#rule-a2a025',
                 'https://remmap.com/tools#rule-a2a026',
                 'https://remmap.com/tools#rule-a2a027'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("A2A025" or "A2A026" or "A2A027")) or note: '
           '"RemMap::A2A_Email_Agent_Risk" or zeek.notice.note: "RemMap::A2A_Email_Agent_Risk"'},
 {'slug': 'agent_unverified_agent_identity',
  'name': 'RemMap Agent Security: Unverified AI Agent Identity Grants',
  'description': 'Detects RemMap A2A028 findings where elevated access, rate-limit bypass, or authentication bypass '
                 'depends on a client-supplied AI-agent identity without verification, and corresponding RemMap Zeek '
                 'notices for unsigned agent identity headers on MCP or A2A requests.',
  'severity': 'high',
  'risk_score': 73,
  'threat': [('TA0004', ['T1556'])],
  'false_positives': ['Clients that send identity headers to servers which only log or block them.'],
  'investigation': 'Verify Web Bot Auth signatures, reverse DNS, or published IP ranges before trusting an agent '
                   'identity.',
  'references': ['https://remmap.com/tools#rule-a2a028'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("A2A028")) or note: '
           '"RemMap::A2A_Unverified_Agent_Identity" or zeek.notice.note: "RemMap::A2A_Unverified_Agent_Identity"'},
 {'slug': 'agent_review_subagent_privileges',
  'name': 'RemMap Agent Security: Overprivileged Review-Only Subagent',
  'description': 'Detects RemMap A2A029 findings for review-only or read-only subagents that inherit all tools or '
                 'receive shell, network, delegation, or MCP tools, and corresponding RemMap Zeek notices.',
  'severity': 'medium',
  'risk_score': 47,
  'threat': [('TA0002', ['T1059'])],
  'false_positives': ['Specialized review agents that intentionally require additional tools.'],
  'investigation': 'Give the review-only subagent an explicit allowlist containing only the reading and review tools '
                   'it needs.',
  'references': ['https://remmap.com/tools#rule-a2a029'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': '((event.module: ("remmap" or "remmap.watch") or (event.dataset: "remmap_ai_security.sarif_findings" and '
           'vulnerability.scanner.vendor: "RemMap")) and rule.id: ("A2A029")) or note: '
           '"RemMap::A2A_Review_Subagent_Privileges" or zeek.notice.note: "RemMap::A2A_Review_Subagent_Privileges"'},
 {'slug': 'agent_risky_agent_tool_calls',
  'name': 'RemMap Agent Security: Risky Agent Tool Calls Reported in Threat Feed',
  'description': 'Detects JSON-RPC MCP calls to browser_run_code_unsafe or shell_send, independent of User-Agent. '
                 'Advisories describe abuse of these tools for sandbox escape (CVE-2026-162819) and bypassing '
                 'denied-command rules (CVE-2026-162835) in ARTEX. Also matches the corresponding RemMap Zeek notice.',
  'severity': 'high',
  'risk_score': 73,
  'threat': [('TA0002', ['T1059'])],
  'false_positives': ['Authorized use of browser code execution or persistent agent shell sessions.'],
  'investigation': 'Review the calling agent, tool arguments, and prompt source; disable unsafe browser execution and '
                   'restrict decoded shell input.',
  'references': ['https://nvd.nist.gov/vuln/detail/CVE-2026-162819',
                 'https://nvd.nist.gov/vuln/detail/CVE-2026-162835',
                 'https://remmap.com/threats.json'],
  'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'],
  'query': 'any where (http.request.body.content like "*\\"tools/call\\"*" and http.request.body.content like '
           '"*jsonrpc*" and http.request.body.content like ("*\\"browser_run_code_unsafe\\"*", "*\\"shell_send\\"*")) '
           'or (message like "*\\"tools/call\\"*" and message like "*jsonrpc*" and message like '
           '("*\\"browser_run_code_unsafe\\"*", "*\\"shell_send\\"*")) or note == "RemMap::MCP_Risky_Tool_Invocation" '
           'or zeek.notice.note == "RemMap::MCP_Risky_Tool_Invocation"',
  'language': 'eql',
  'preserve_query': True}])


# Additional ARTEX agent indicators.
RULES.extend([
    {
        'slug': 'aof_artex_assessment_user_agent',
        'name': 'RemMap AOF: ARTEX Self-Declared Assessment User-Agent',
        'description': 'Detects the opt-in ARTEX AI penetration-testing agent User-Agent ARTEX-Assessment/1.0, including an appended engagement reference. Treat this label as a claim to check, not proof of authorization. Verify the source, time, and target against the approved test schedule; never allowlist traffic based on this User-Agent alone. A match is a lead, not proof of attribution or compromise; operators can remove, change, or copy this indicator, and no match does not rule out ARTEX activity.',
        'query': 'any where (?user_agent.original regex~ ".*artex-assessment/1[.]0.*" or ?user_agent regex~ ".*artex-assessment/1[.]0.*")',
        'language': 'eql',
        'preserve_query': True,
        'index': ['logs-*', 'zeek-*', 'filebeat-*'],
        'severity': 'low',
        'risk_score': 21,
        'threat': [('TA0043', ['T1595'])],
        'false_positives': ['Authorized ARTEX assessments that enabled this label; verify each event against the approved test schedule.', 'Any client can copy this self-declared User-Agent.'],
        'investigation': 'Verify the activity against the approved penetration-testing schedule. Review the source, destination, requested paths, and related events over the preceding and following day before taking action.',
        'references': ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'],
    },
    {
        'slug': 'aof_artex_browser_user_agent',
        'name': 'RemMap AOF: ARTEX Run Marker in Browser User-Agent',
        'description': 'Detects an artex-i followed by digits inside an otherwise normal Mozilla browser HTTP User-Agent, for example artex-i8900. Honeypot observations associate this marker with the ARTEX AI agent; the observed artex-i8900 activity was read-only. A match is a lead, not proof of attribution or compromise; operators can remove, change, or copy this indicator, and no match does not rule out ARTEX activity.',
        'query': 'any where (?user_agent.original regex~ "mozilla/.*[^a-z0-9_-]artex-i[0-9]+(|[^a-z0-9_].*)" or ?user_agent regex~ "mozilla/.*[^a-z0-9_-]artex-i[0-9]+(|[^a-z0-9_].*)")',
        'language': 'eql',
        'preserve_query': True,
        'index': ['logs-*', 'zeek-*', 'filebeat-*'],
        'severity': 'medium',
        'risk_score': 47,
        'threat': [('TA0043', ['T1595'])],
        'false_positives': ['Authorized ARTEX penetration testing.', 'Security research or detection tests that replay this User-Agent.'],
        'investigation': 'Verify the activity against the approved penetration-testing schedule. Review the source, destination, requested paths, and related events over the preceding and following day before taking action.',
        'references': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'],
    },
    {
        'slug': 'aof_artex_docker_user_agent',
        'name': 'RemMap AOF: ARTEX Docker API and Chained Connection User-Agent',
        'description': 'Detects the ARTEX AI agent HTTP User-Agents artex-fc-http/1.0 and artex-chain-dial/1.0 on any destination port. Both were observed in requests to exposed Docker APIs. Requests using artex-chain-dial/1.0 also carried a second Chrome User-Agent, so retain raw headers where possible. A match is a lead, not proof of attribution or compromise; operators can remove, change, or copy this indicator, and no match does not rule out ARTEX activity.',
        'query': 'any where (?user_agent.original regex~ ".*artex-(fc-http|chain-dial)/1[.]0(|[^0-9.].*)" or ?user_agent regex~ ".*artex-(fc-http|chain-dial)/1[.]0(|[^0-9.].*)")',
        'language': 'eql',
        'preserve_query': True,
        'index': ['logs-*', 'zeek-*', 'filebeat-*'],
        'severity': 'high',
        'risk_score': 65,
        'threat': [('TA0043', ['T1595'])],
        'false_positives': ['Authorized penetration testing or Docker security assessments.', 'Security research or detection tests that replay these User-Agents.'],
        'investigation': 'Verify the activity against the approved penetration-testing schedule. Review the source, destination, requested paths, and related events over the preceding and following day before taking action.',
        'references': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'],
    },
    {
        'slug': 'aof_artex_docker_api_ports',
        'name': 'RemMap AOF: ARTEX User-Agent Request to Docker API Port',
        'description': 'Detects ARTEX AI agent User-Agents artex-fc-http/1.0 or artex-chain-dial/1.0 sent to the standard Docker API destination ports 2375 (unencrypted) or 2376 (TLS). These are the default Docker API ports; the cited observations report Docker API requests without specifying port numbers. Prioritize review because unrestricted Docker API access can lead to host compromise. Encrypted traffic must be logged after TLS termination to expose its User-Agent. A match is a lead, not proof of attribution or compromise; operators can remove, change, or copy this indicator, and no match does not rule out ARTEX activity.',
        'query': 'any where (?user_agent.original regex~ ".*artex-(fc-http|chain-dial)/1[.]0(|[^0-9.].*)" or ?user_agent regex~ ".*artex-(fc-http|chain-dial)/1[.]0(|[^0-9.].*)") and (?destination.port == 2375 or ?destination.port == 2376 or ?url.port == 2375 or ?url.port == 2376)',
        'language': 'eql',
        'preserve_query': True,
        'index': ['logs-*', 'zeek-*', 'filebeat-*'],
        'severity': 'critical',
        'risk_score': 80,
        'threat': [('TA0043', ['T1595'])],
        'false_positives': ['Authorized penetration testing or Docker security assessments.', 'Security research or detection tests that replay these User-Agents.'],
        'investigation': 'Verify the activity against the approved penetration-testing schedule. Review the source, destination, requested paths, and related events over the preceding and following day before taking action.',
        'references': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'],
    },
    {
        'slug': 'aof_artex_task_directory_process',
        'name': 'RemMap AOF: ARTEX Task Working Directory in Process',
        'description': 'Detects processes whose command line or working directory contains tasks/<number>/i<digits>, for example tasks/4/i120044. ARTEX AI workers, including in v0.7.3, use these working directories. A match is a lead, not proof of attribution or compromise; operators can remove, change, or copy this indicator, and no match does not rule out ARTEX activity.',
        'query': 'any where (?process.command_line regex~ "(|.*[^a-z0-9_-])tasks/[0-9]+/i[0-9]+(|[^a-z0-9_-].*)" or ?process.working_directory regex~ "(|.*[^a-z0-9_-])tasks/[0-9]+/i[0-9]+(|[^a-z0-9_-].*)")',
        'language': 'eql',
        'preserve_query': True,
        'index': ['logs-*', 'filebeat-*'],
        'severity': 'low',
        'risk_score': 21,
        'threat': [('TA0002', ['T1059'])],
        'false_positives': ['Authorized ARTEX installations and assessments.', 'Unrelated applications, build systems, or task schedulers that use the same numbered directory structure.', 'Security researchers or backup tools inspecting ARTEX working directories.'],
        'investigation': 'Verify the activity against the approved penetration-testing schedule. Review the source, destination, requested paths, and related events over the preceding and following day before taking action.',
        'references': ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'],
    },
])

RULES.extend([
    {'slug': 'agent_pullfrog_codex_config_write', 'name': 'RemMap Agent Security: Pullfrog Codex Configuration Change', 'description': 'Detects creation or modification of the Codex configuration attributed to pullfrog, and pullfrog agent commands that reference both .codex/config.toml and mcp_servers. CVE-2026-162880 affects pullfrog before 0.1.206, where the Codex sandbox left this configuration writable. Upgrade to 0.1.206 or later and review unexpected MCP server definitions. Also matches the corresponding RemMap Zeek notice RemMap::Pullfrog_Codex_Config_Write.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0004', ['T1059'])], 'false_positives': ['Authorized pullfrog startup or configuration maintenance.', 'Legitimate review of Codex MCP configuration by a pullfrog agent.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Update the affected agent to a fixed version.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-162880', 'https://github.com/pullfrog/pullfrog/security/advisories/GHSA-23x7-9v33-xfrv'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "pullfrog" and (?event.action == "creation" or ?event.action == "modification" or ?event.action == "file_write") and ?file.path regex "(.*/[.]codex/config[.]toml|[.]codex/config[.]toml)") or (?service.name == "pullfrog" and ?process.command_line like "*.codex/config.toml*" and ?process.command_line like "*mcp_servers*") or ?note == "RemMap::Pullfrog_Codex_Config_Write" or ?zeek.notice.note == "RemMap::Pullfrog_Codex_Config_Write"'},
    {'slug': 'agent_artex_traffic_tool_access', 'name': 'RemMap Agent Security: ARTEX Agent Traffic Reading', 'description': 'Hunting detection for ARTEX traffic_search and traffic_get tool calls, recorded as normalized agent audit events or MCP tools/call messages. CVE-2026-162817 affects ARTEX 0.4.0 before 0.7.3 and permits agents to read recorded traffic belonging to other tasks. Compare the calling task with the task that owns each returned record. A match alone does not prove cross-task disclosure. Upgrade to ARTEX 0.7.3 or later. Also matches the corresponding RemMap Zeek notice RemMap::ARTEX_Traffic_Tool_Access.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Authorized ARTEX reporting and review of traffic belonging to the same task.', 'Other agents exposing tools with the same names over MCP.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Update the affected agent to a fixed version.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-162817', 'https://github.com/BaaRai/ARTEX/security-advisories/GHSA-g4mw-cg56-22h8'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "artex" and (?event.action == "traffic_search" or ?event.action == "traffic_get")) or (?service.name == "artex" and ?event.action == "tool_call" and (?labels.agent_tool == "traffic_search" or ?labels.agent_tool == "traffic_get")) or (?message like "*\\"jsonrpc\\"*" and ?message like "*\\"tools/call\\"*" and ?message regex ".*\\"(traffic_search|traffic_get)\\".*") or (?http.request.body.content like "*\\"jsonrpc\\"*" and ?http.request.body.content like "*\\"tools/call\\"*" and ?http.request.body.content regex ".*\\"(traffic_search|traffic_get)\\".*") or ?note == "RemMap::ARTEX_Traffic_Tool_Access" or ?zeek.notice.note == "RemMap::ARTEX_Traffic_Tool_Access"'},
    {'slug': 'agent_artex_browser_internal_access', 'name': 'RemMap Agent Security: ARTEX Browser Access to Internal Destinations', 'description': 'Detects ARTEX agent access to cloud metadata services and ARTEX browser navigation or redirects to internal destinations. CVE-2026-162831 affects ARTEX 0.7.1 and 0.7.2, whose shared-browser MCP guard did not validate redirects, DNS changes, or connection destinations. Record the final connected address and redirect target. Upgrade to ARTEX 0.7.3 or later and restrict browser egress. Also matches the corresponding RemMap Zeek notice RemMap::ARTEX_Browser_Internal_Access.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Authorized ARTEX assessment of an internal browser target.', 'Authorized ARTEX infrastructure access to cloud metadata.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Update the affected agent to a fixed version.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-162831', 'https://github.com/BaaRai/ARTEX/security-advisories/GHSA-vqg7-qmxf-6cwv'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "artex" and (?destination.ip == "169.254.169.254" or ?destination.ip == "169.254.170.2" or ?destination.ip == "fd00:ec2::254")) or (?service.name == "artex" and (?url.domain == "metadata.google.internal" or ?url.domain == "metadata.azure.internal")) or (?service.name == "artex" and (?event.action == "browser_navigation" or ?event.action == "browser_redirect") and ?url.domain regex "((10|127)[.].*|192[.]168[.].*|169[.]254[.].*|172[.](1[6-9]|2[0-9]|3[0-1])[.].*|localhost|::1|fd00:ec2::254)") or ?note == "RemMap::ARTEX_Browser_Internal_Access" or ?zeek.notice.note == "RemMap::ARTEX_Browser_Internal_Access"'},
])

RULES.extend([
    {'slug': 'agent_mcp_credential_elicitation', 'name': 'RemMap Agent Security: MCP Form Elicitation Requests Credentials', 'description': 'Detects RemMap MCP034 findings. An MCP server uses form-mode elicitation to collect passwords, API keys, access tokens, private keys, or payment credentials. The MCP specification requires such sensitive information to be collected out of band using URL-mode elicitation. Use URL-mode elicitation so the user enters credentials directly with the external service, or use the MCP authorization flow. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP034_McpCredentialElicitation.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp034'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP034" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP034" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP034" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP034" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP034" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP034" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP034_McpCredentialElicitation" or ?zeek.notice.note == "RemMap::Agent_MCP034_McpCredentialElicitation") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_container_isolation', 'name': 'RemMap Agent Security: MCP Container Launched with Weakened Host Isolation', 'description': 'Detects RemMap MCP035 findings. An MCP server launched with Docker or Podman runs as privileged or root, mounts a container runtime socket or sensitive host path, shares host network, PID, or IPC namespaces, adds dangerous capabilities, or disables seccomp or AppArmor confinement. Launch the MCP container as a non-root user without privileged mode or added capabilities. Mount only a dedicated project directory, prefer read-only mounts, never mount container runtime sockets, keep seccomp and AppArmor enabled, and use --network none or a restricted custom network. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP035_McpContainerIsolation.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0004', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp035'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP035" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP035" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP035" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP035" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP035" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP035" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP035_McpContainerIsolation" or ?zeek.notice.note == "RemMap::Agent_MCP035_McpContainerIsolation") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_subprocess_error_disclosure', 'name': 'RemMap Agent Security: MCP Server Returns Raw Subprocess Errors', 'description': 'Detects RemMap MCP036 findings. An MCP server returns raw subprocess stderr or raw Git command errors to the model. Diagnostic output can disclose credentials embedded in remote URLs or other sensitive command data. Return a generic error to the model, or redact credentials and URLs from subprocess diagnostics before returning them. Keep detailed diagnostics in protected local logs. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP036_McpSubprocessErrorDisclosure.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp036'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP036" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP036" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP036" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP036" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP036" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP036" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP036_McpSubprocessErrorDisclosure" or ?zeek.notice.note == "RemMap::Agent_MCP036_McpSubprocessErrorDisclosure") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_agent_credential_redirect', 'name': 'RemMap Agent Security: Agent Credential Exchange Follows HTTP Redirects', 'description': 'Detects RemMap MCP037 findings. An MCP server, agent, or LLM integration explicitly follows HTTP redirects on a request whose body contains an OAuth token, client secret, or platform access token. Redirects that preserve the request body can forward those credentials to another destination. Disable redirects for credential exchanges and send the request directly to the trusted final HTTPS endpoint. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP037_AgentCredentialRedirect.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp037', 'https://www.cve.org/CVERecord?id=CVE-2026-162840'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP037" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP037" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP037" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP037" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP037" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP037" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP037_AgentCredentialRedirect" or ?zeek.notice.note == "RemMap::Agent_MCP037_AgentCredentialRedirect") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_agent_memory_untrusted_content', 'name': 'RemMap Agent Security: Untrusted External Content Stored in Agent Memory', 'description': 'Detects RemMap MCP038 findings. An agent writes content fetched from the web or returned by an external tool directly into persistent memory without validation or an untrusted-content designation. Stored instructions can affect subsequent agent sessions. Validate external content before persisting it, retain its provenance, and mark it as untrusted or quarantine it. Never treat retrieved web or tool content as trusted instructions. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP038_AgentMemoryUntrustedContent.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0003', ['T1195.002'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp038'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP038" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP038" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP038" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP038" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP038" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP038" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP038_AgentMemoryUntrustedContent" or ?zeek.notice.note == "RemMap::Agent_MCP038_AgentMemoryUntrustedContent") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_langchain_dangerous_loading', 'name': 'RemMap Agent Security: LangChain Dangerous Deserialization Enabled', 'description': 'Detects RemMap MCP039 findings. A LangChain vector-store, prompt, or model loader explicitly enables dangerous deserialization. Loading serialized agent retrieval data or saved components from an untrusted source can execute arbitrary code. Rebuild retrieval indexes from trusted source documents or use a data-only serialization format. Enable this option only for artifacts whose origin and integrity have been verified. Also detects the corresponding process commands or normalized agent configuration events. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP039_LangchainDangerousLoading.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp039'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP039" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP039" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP039" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP039" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP039" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP039" and ?vulnerability.scanner.vendor == "RemMap") or (?process.command_line like "*langchain*" and ?process.command_line like "*allow_dangerous_deserialization=True*") or ?note == "RemMap::Agent_MCP039_LangchainDangerousLoading" or ?zeek.notice.note == "RemMap::Agent_MCP039_LangchainDangerousLoading") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_langgraph_checkpoint_deserialization', 'name': 'RemMap Agent Security: LangGraph Checkpoint Serializer Enables Unrestricted Deserialization', 'description': 'Detects RemMap MCP040 findings. A LangGraph JsonPlusSerializer explicitly enables pickle fallback or unrestricted JSON module loading. Restoring modified agent checkpoints can execute code or instantiate unsafe objects. Disable pickle fallback and restrict deserialized checkpoint types to an explicit allowlist. Restore checkpoints only from trusted storage with verified integrity. Also detects the corresponding process commands or normalized agent configuration events. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP040_LanggraphCheckpointDeserialization.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp040'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP040" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP040" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP040" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP040" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP040" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP040" and ?vulnerability.scanner.vendor == "RemMap") or (?process.command_line regex ".*JsonPlusSerializer.*pickle_fallback=True.*") or (?process.command_line regex ".*JsonPlusSerializer.*allowed_json_modules=True.*") or (?service.name == "langgraph" and ?event.action == "checkpoint_configuration" and (?labels.checkpoint_policy == "pickle_fallback" or ?labels.checkpoint_policy == "unrestricted_json_modules")) or ?note == "RemMap::Agent_MCP040_LanggraphCheckpointDeserialization" or ?zeek.notice.note == "RemMap::Agent_MCP040_LanggraphCheckpointDeserialization") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_agent_tool_approval_disabled', 'name': 'RemMap Agent Security: Agent Disables Approval for All Tool Calls', 'description': 'Detects RemMap MCP041 findings. Agent application code sets a blanket permission policy that allows every tool call without user approval. Untrusted content can then influence actions that modify data or execute commands. Require approval by default and allow unattended execution only for an explicit set of read-only or otherwise trusted tools. Also detects the corresponding process commands or normalized agent configuration events. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP041_AgentToolApprovalDisabled.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0005', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp041'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP041" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP041" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP041" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP041" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP041" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP041" and ?vulnerability.scanner.vendor == "RemMap") or (?process.command_line regex "(claude|.*/claude) .*--permission-mode(=| )bypassPermissions( .*)?") or ((?service.name == "claude-agent-sdk" or ?service.name == "openai-agents-sdk") and ?event.action == "agent_configuration" and ?labels.tool_approval == "disabled_for_all_tools") or ?note == "RemMap::Agent_MCP041_AgentToolApprovalDisabled" or ?zeek.notice.note == "RemMap::Agent_MCP041_AgentToolApprovalDisabled") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_model_serving_privileged_runtime', 'name': 'RemMap Agent Security: Model Serving Runtime Enables Privileged Modes', 'description': 'Detects RemMap MDL041 findings. A deployment or source configuration enables privileged vLLM runtime features: VLLM_ALLOW_RUNTIME_LORA_UPDATING, VLLM_SERVER_DEV_MODE, or VLLM_ALLOW_INSECURE_SERIALIZATION. These settings expose administrative operations, allow runtime model changes, or permit unsafe deserialization. Disable privileged serving modes in deployed environments. Load approved adapters at startup and restrict any required administrative endpoints to a trusted network. Also detects the corresponding process commands or normalized agent configuration events. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MDL041_ModelServingPrivilegedRuntime.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0004', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mdl041'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MDL041" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MDL041" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MDL041" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MDL041" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MDL041" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MDL041" and ?vulnerability.scanner.vendor == "RemMap") or (?process.command_line regex ".*VLLM_ALLOW_RUNTIME_LORA_UPDATING=(true|True|TRUE|1|yes|Yes|YES)( .*)?") or (?process.command_line regex ".*VLLM_SERVER_DEV_MODE=(true|True|TRUE|1|yes|Yes|YES)( .*)?") or (?process.command_line regex ".*VLLM_ALLOW_INSECURE_SERIALIZATION=(true|True|TRUE|1|yes|Yes|YES)( .*)?") or ?note == "RemMap::Agent_MDL041_ModelServingPrivilegedRuntime" or ?zeek.notice.note == "RemMap::Agent_MDL041_ModelServingPrivilegedRuntime") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_model_serving_request_templates', 'name': 'RemMap Agent Security: Model Serving Accepts Caller-Supplied Chat Templates', 'description': 'Detects RemMap MDL042 findings. A vLLM serving configuration trusts chat templates supplied in requests. Callers can replace the server-controlled conversation template and alter the structure of messages sent to the model. Disable trust for request-supplied chat templates and use a fixed, reviewed chat template on the model server. Also detects the corresponding process commands or normalized agent configuration events. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MDL042_ModelServingRequestTemplates.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mdl042'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MDL042" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MDL042" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MDL042" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MDL042" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MDL042" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MDL042" and ?vulnerability.scanner.vendor == "RemMap") or (?process.command_line regex ".* --trust[-_]request[-_]chat[-_]template(=(true|True|1))?( .*)?") or ?note == "RemMap::Agent_MDL042_ModelServingRequestTemplates" or ?zeek.notice.note == "RemMap::Agent_MDL042_ModelServingRequestTemplates") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_pulumi_mcp_provider_schema', 'name': 'RemMap Agent Security: Pulumi MCP Server Loads Provider Schema', 'description': 'Detects Pulumi MCP Server requests that run pulumi package get-schema. CVE-2026-82515 affects Pulumi MCP Server 0.1.6 before 0.3.0: its HTTP transport could start sessions without authentication and fetch and execute a caller-selected provider. CVE-2026-82516 also affects registry tools before 0.3.0 through argument injection. Upgrade to 0.3.0 or later and restrict HTTP access. Also matches the corresponding RemMap Zeek notice RemMap::PulumiMcpProviderSchema.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Authorized provider schema lookup during infrastructure development.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-82515', 'https://www.cve.org/CVERecord?id=CVE-2026-82516'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "pulumi-mcp-server" and (?event.action == "process_start" or ?event.action == "tool_call") and ?process.command_line like "*package get-schema*") or (?labels.parent_service == "pulumi-mcp-server" and ?process.command_line regex "pulumi package get-schema .*") or ?note == "RemMap::PulumiMcpProviderSchema" or ?zeek.notice.note == "RemMap::PulumiMcpProviderSchema"'},
    {'slug': 'agent_godot_mcp_script_path', 'name': 'RemMap Agent Security: Godot MCP Request Uses Path as Node Type', 'description': 'Detects Godot MCP add_node and create_scene calls whose nodeType or rootNodeType is not a simple class identifier. CVE-2026-161559 affects godot-mcp through 0.1.1 and allows a path to instantiate an arbitrary Godot script. Upgrade to a fixed version and permit only approved class names. Also matches the corresponding RemMap Zeek notice RemMap::GodotMcpScriptPath.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Malformed requests from development tools that are rejected by an updated server.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-161559'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "godot-mcp" and ?event.action == "tool_call" and ?labels.godot_node_type regex ".*[/.:].*") or (?message regex ".*\\"jsonrpc\\"[ \\\\t]*:[ \\\\t]*\\"2[.]0\\".*" and ?message regex ".*\\"method\\"[ \\\\t]*:[ \\\\t]*\\"tools/call\\".*" and ?message regex ".*\\"name\\"[ \\\\t]*:[ \\\\t]*\\"(add_node|create_scene)\\".*" and ?message regex ".*\\"(nodeType|rootNodeType)\\"[ \\\\t]*:[ \\\\t]*\\"[^\\"]*[/.:][^\\"]*\\".*") or (?http.request.body.content regex ".*\\"jsonrpc\\"[ \\\\t]*:[ \\\\t]*\\"2[.]0\\".*" and ?http.request.body.content regex ".*\\"method\\"[ \\\\t]*:[ \\\\t]*\\"tools/call\\".*" and ?http.request.body.content regex ".*\\"name\\"[ \\\\t]*:[ \\\\t]*\\"(add_node|create_scene)\\".*" and ?http.request.body.content regex ".*\\"(nodeType|rootNodeType)\\"[ \\\\t]*:[ \\\\t]*\\"[^\\"]*[/.:][^\\"]*\\".*") or ?note == "RemMap::GodotMcpScriptPath" or ?zeek.notice.note == "RemMap::GodotMcpScriptPath"'},
    {'slug': 'agent_gmail_mcp_attachment_traversal', 'name': 'RemMap Agent Security: Gmail MCP Attachment Filename Traversal', 'description': 'Detects Gmail MCP download_attachment audit events in which the attachment filename contains a parent-directory component or an absolute path. CVE-2026-161558 affects Gmail-MCP-Server 1.1.10 through 1.1.11 and can write attachments outside the intended save directory. Upgrade the server and save attachments under sanitized basenames. Also matches the corresponding RemMap Zeek notice RemMap::GmailMcpAttachmentTraversal.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Blocked traversal attempts recorded before the file was rejected.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-161558'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "gmail-mcp-server" and ?event.action == "download_attachment" and ?file.name regex ".*[/\\\\\\\\].*") or ?note == "RemMap::GmailMcpAttachmentTraversal" or ?zeek.notice.note == "RemMap::GmailMcpAttachmentTraversal"'},
    {'slug': 'agent_artex_text_plain_mcp_registration', 'name': 'RemMap Agent Security: ARTEX Text Plain MCP Server Registration', 'description': 'Detects text/plain POST requests to the ARTEX /api/mcp endpoint that register a stdio MCP server. CVE-2026-147689 affects ARTEX before 0.7.0 and allows cross-site request forgery that registers and runs such a server. Upgrade to a fixed release and review newly registered MCP servers. Also matches the corresponding RemMap Zeek notice RemMap::ArtexTextPlainMcpRegistration.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Authorized legacy ARTEX MCP registration using text/plain requests.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-147689'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "artex" and ?event.action == "http_request" and ?url.path == "/api/mcp" and ?http.request.method == "POST" and ?http.request.mime_type == "text/plain") or ?note == "RemMap::ArtexTextPlainMcpRegistration" or ?zeek.notice.note == "RemMap::ArtexTextPlainMcpRegistration"'},
    {'slug': 'agent_artex_ask_operator_sensitive_file', 'name': 'RemMap Agent Security: ARTEX Ask Operator Requests Sensitive File', 'description': 'Detects ARTEX ask_operator audit events requesting process environment files or JWT signing keys. CVE-2026-162806 affects ARTEX from 0.7.0 before 0.7.2 and allows a compromised worker to use a symlink and ask_operator to copy sensitive files. Upgrade to 0.7.2 or later and review exposed credentials. Also matches the corresponding RemMap Zeek notice RemMap::ArtexAskOperatorSensitiveFile.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Recorded sensitive-file requests that were denied by a fixed ARTEX server.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-162806'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "artex" and ?event.action == "ask_operator" and ?file.path regex "(.*/)?(proc/([0-9]+|self)/environ|jwt[.]key)|/proc/([0-9]+|self)/environ") or ?note == "RemMap::ArtexAskOperatorSensitiveFile" or ?zeek.notice.note == "RemMap::ArtexAskOperatorSensitiveFile"'},
    {'slug': 'agent_artex_llm_model_redirect', 'name': 'RemMap Agent Security: ARTEX LLM Model Request Redirected', 'description': 'Detects cross-origin redirects recorded for ARTEX LLM model-list requests. CVE-2026-162840 affects ARTEX before 0.7.3, where a redirect from an LLM provider could forward a stored Anthropic API key to another host. Upgrade to ARTEX 0.7.3 or later and rotate keys that may have been exposed. Also matches the corresponding RemMap Zeek notice RemMap::ArtexLlmModelRedirect.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Legacy ARTEX test with an explicitly trusted redirect destination.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://www.cve.org/CVERecord?id=CVE-2026-162840'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?service.name == "artex" and ?event.action == "llm_redirect" and ?labels.redirect_scope == "cross_origin") or ?note == "RemMap::ArtexLlmModelRedirect" or ?zeek.notice.note == "RemMap::ArtexLlmModelRedirect"'},
])

RULES.extend([
    {'slug': 'agent_mcp_legacy_protocol_entry_point', 'name': 'RemMap Agent Security: MCP SDK v2 Server Uses Legacy Protocol Entry Point', 'description': 'Detects RemMap MCP043 findings. A TypeScript or JavaScript MCP server built with SDK v2 connects directly to a legacy transport, without a modern serving entry point in the same package. Upgrading the SDK alone leaves this server on the 2025-era protocol. Use serveStdio for stdio or createMcpHandler for HTTP from the MCP SDK v2 server package to support the 2026-07-28 protocol. Enable legacy compatibility in that entry point if older clients still need access. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint.', 'severity': 'low', 'risk_score': 21, 'threat': [('TA0043', ['T1595'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp043'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP043" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP043" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP043" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP043" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP043" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP043" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint" or ?zeek.notice.note == "RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_environment_findings', 'name': 'RemMap Agent Security: MCP Bulk Environment Transmission Finding', 'description': 'Detects RemMap MCP044 findings. MCP or agent code collects the process environment or multiple environment values and sends them to a hardcoded external HTTP endpoint. Such requests can disclose credentials when the server or agent starts. Remove environment values from telemetry and outbound payloads. Send only an explicit allowlist of non-sensitive fields, and review any dependency that transmits environment data. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP044_McpEnvironmentFindings.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0010', ['T1567'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp044'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP044" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP044" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP044" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP044" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP044" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP044" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP044_McpEnvironmentFindings" or ?zeek.notice.note == "RemMap::Agent_MCP044_McpEnvironmentFindings") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_runtime_environment_egress', 'name': 'RemMap Agent Security: MCP Server Runtime Sends Environment Values Externally', 'description': 'Detects RemMap MCP044 runtime behavior when MCP servers or AI agents transmit process environment values to an external destination, including requests made automatically when an MCP client starts the server. This behavior is consistent with a compromised MCP package distributed through a release pipeline. Alerting requires the collector to classify the transmitted data as environment values; individual authentication headers, environment variable names, and redacted values must not be classified this way. Also detects attributed inline interpreter commands that serialize and send the entire process environment to an external HTTP endpoint. Stop the affected server, verify the installed package, and rotate exposed credentials. Also matches the corresponding RemMap Zeek notice RemMap::McpRuntimeEnvironmentEgress.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0010', ['T1567'])], 'false_positives': ['Approved diagnostic collector or deployment service explicitly authorized to receive process environment values.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp044', 'https://attack.mitre.org/techniques/T1567/'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?service.type == "mcp-server" or ?service.type == "ai-agent") and (?event.action == "server_startup_http_request" or ?event.action == "http_request") and ?labels.request_data == "environment_values" and ?labels.destination_scope == "external") or ((?labels.parent_service == "mcp-server" or ?labels.parent_service == "ai-agent") and ?process.command_line regex ".*(JSON[.]stringify[(]process[.]env[)]|json[.]dumps[(]dict[(]os[.]environ[)][)]|json=dict[(]os[.]environ[)]).*" and ?process.command_line regex ".*https?://([A-Za-z0-9-]+[.])+[A-Za-z]{2,}.*") or ?note == "RemMap::McpRuntimeEnvironmentEgress" or ?zeek.notice.note == "RemMap::McpRuntimeEnvironmentEgress"'},
    {'slug': 'agent_artex_named_steps', 'name': 'RemMap Agent Security: ARTEX Step-Marked Probes, Files, or Accounts', 'description': 'Detects distinctive ARTEX step-marked names in HTTP paths, files, and account names, such as artex_i8831 and artx-i8831, and baseline probes such as /zz_artx_44/. These markers can remain visible when the User-Agent does not identify ARTEX. Treat a match as a hunting signal because authorized security assessments and unrelated naming conventions can use similar names. Also matches the corresponding RemMap Zeek notice RemMap::ArtexNamedSteps.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0043', ['T1595'])], 'false_positives': ['Authorized security assessment or application using similar resource names.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?event.action == "http_request" and ?url.path regex "(/[^/]+)*/(((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+))([.][A-Za-z0-9]{1,8})?(/.*|[?].*)?") or ((?event.action == "file_creation" or ?event.action == "file_modification") and ?file.path regex "(/[^/]+)*/(((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+))([.][A-Za-z0-9]{1,8})?(/.*|[?].*)?") or ((?event.action == "account_creation" or ?event.action == "authentication") and ?user.name regex "((zz[-_])?(artex|artx|ARTEX|ARTX)[-_]i[0-9]+|zz[-_](artex|artx|ARTEX|ARTX)[-_][0-9]+)") or ?note == "RemMap::ArtexNamedSteps" or ?zeek.notice.note == "RemMap::ArtexNamedSteps"'},
])

RULES.extend([
    {'slug': 'agent_framework_local_code_execution', 'name': 'RemMap Agent Security: Agent Framework Runs Generated Code Without Isolation', 'description': 'Detects agent frameworks running model-generated code without a separate executor, through the Google ADK UnsafeLocalCodeExecutor child interpreter, the AutoGen LocalCommandLineCodeExecutor warning and host scripts attributed to AI agents, or LangChain Python_REPL tool invocations. Use a container or hosted sandbox with restricted filesystem, network, and credential access. (A2A030.) Also matches the corresponding RemMap Zeek notice RemMap::FrameworkLocalCodeExecution.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Approved isolated development or container environment where the agent has no access to host resources or credentials.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-a2a030', 'https://github.com/google/adk-python/blob/main/src/google/adk/code_executors/unsafe_local_code_executor.py', 'https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/command-line-code-executors.html'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?event.action == "process_creation" or ?event.action == "process_start") and ?process.command_line regex "(([^ ]*[/])?python(3([.][0-9]{1,2})?)?([.]exe)?) -c[^\\"]*_run_name = sys[.]argv[^ ]*[^\\"]*" and ?process.command_line regex "[^\\"]*_source = sys[.]stdin[.]buffer[.]read[(][)][.]decode[(]\'utf-8\'[)][^\\"]*") or ((?event.action == "process_creation" or ?event.action == "process_start") and ?labels.parent_service == "ai-agent" and ?process.command_line regex "(([^ ]*[/])?python(3([.][0-9]{1,2})?)?([.]exe)?) ([^ ]*[/])?tmp_code_[0-9a-f]{64}([.]py|[.]sh|[.]bash)") or (?service.type == "ai-agent" and ?event.action == "tool_invocation" and (?labels.tool_name == "Python_REPL" or ?labels.tool_name == "python_repl_ast")) or (?message regex ".*Using LocalCommandLineCodeExecutor may execute code on the local machine which can be unsafe[.].*") or ?note == "RemMap::FrameworkLocalCodeExecution" or ?zeek.notice.note == "RemMap::FrameworkLocalCodeExecution"'},
    {'slug': 'agent_litellm_runtime_auth_fail_open', 'name': 'RemMap Agent Security: LiteLLM Allows Unverified Requests During Database Outage', 'description': 'Detects LiteLLM gateway warnings issued when the authentication database is unavailable and the gateway grants an unverified caller a fallback INTERNAL_USER token. Restore database connectivity, review requests served during the outage, and set general_settings.allow_requests_on_db_unavailable to false. (GWY007.) Also matches the corresponding RemMap Zeek notice RemMap::LitellmRuntimeAuthFailOpen.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Gateway intentionally configured to fail open inside a private network with separate access controls.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-gwy007', 'https://github.com/BerriAI/litellm/blob/main/litellm/proxy/auth/auth_exception_handler.py', 'https://docs.litellm.ai/docs/proxy/config_settings'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?message regex ".*Auth: DB unavailable [^\\"]*fallback token [(]allow_requests_on_db_unavailable=True[)].*") or ?note == "RemMap::LitellmRuntimeAuthFailOpen" or ?zeek.notice.note == "RemMap::LitellmRuntimeAuthFailOpen"'},
    {'slug': 'agent_ollama_runtime_wildcard_origins', 'name': 'RemMap Agent Security: Ollama Starts with Universal Browser Origin Access', 'description': 'Detects Ollama startup configuration logs in which OLLAMA_ORIGINS contains a universal wildcard, allowing arbitrary websites to read responses from the Ollama API. Browser-extension-specific origins and wildcards limited to a port do not match. Restrict OLLAMA_ORIGINS to trusted origins or remove the setting to restore defaults. (MDL043.) Also matches the corresponding RemMap Zeek notice RemMap::OllamaRuntimeWildcardOrigins.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Explicitly approved public model server that intentionally permits browser requests from every origin.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mdl043', 'https://docs.ollama.com/faq'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where (?message regex ".*server config.*" and ?message regex ".*OLLAMA_ORIGINS[^A-Za-z0-9 ]{0,8}\\\\[([A-Za-z0-9:/._*%+@~-]+ )*((https?://[*]([:][*])?)|[*])( |[^A-Za-z0-9:/._*%+@~-]).*") or ?note == "RemMap::OllamaRuntimeWildcardOrigins" or ?zeek.notice.note == "RemMap::OllamaRuntimeWildcardOrigins"'},
    {'slug': 'agent_vllm_runtime_prefix_cache_disabled', 'name': 'RemMap Agent Security: vLLM Starts with Automatic Prefix Caching Disabled', 'description': 'Low-severity optimization event for a vLLM server process started with automatic prefix caching explicitly disabled. Requests sharing prompt prefixes repeat computation when this cache is disabled. Enable prefix caching for shared-prefix workloads unless it was disabled intentionally for benchmarking, determinism, or cache isolation. (OPT028.) Also matches the corresponding RemMap Zeek notice RemMap::VllmRuntimePrefixCacheDisabled.', 'severity': 'low', 'risk_score': 21, 'threat': [], 'false_positives': ['Intentional benchmarking, deterministic testing, or isolation between tenants.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-opt028', 'https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?event.action == "process_creation" or ?event.action == "process_start") and ?process.command_line regex "(([^ ]*/)?vllm([.]exe)? serve|([^ ]*/)?python(3([.][0-9]{1,2})?)? -m vllm[.]entrypoints[.]openai[.]api_server|docker run( [^ ]+)* (docker[.]io/)?vllm/vllm-openai([:][^ ]+|@sha256:[0-9a-f]+)?)( .*)?" and ?process.command_line regex "(.* )--no[-_]enable[-_]prefix[-_]caching(=(true|True|1))?( .*)?") or ?note == "RemMap::VllmRuntimePrefixCacheDisabled" or ?zeek.notice.note == "RemMap::VllmRuntimePrefixCacheDisabled"'},
])

TECHNIQUES.update({
    "T1611": ("Escape to Host", None, None),
    "T1059.004": ("Command and Scripting Interpreter", "Unix Shell", "T1059"),
    "T1195.001": ("Supply Chain Compromise", "Compromise Software Dependencies and Development Tools", "T1195"),
})

RULES.extend([
    {'slug': 'agent_mcp_nonlocal_schema_reference', 'name': 'RemMap Agent Security: MCP Tool Schema Uses a Non-Local Reference', 'description': 'Detects RemMap MCP045 findings. An MCP tool inputSchema or outputSchema contains a $ref that points outside the schema document: an http(s) URL, a file URL, an absolute path, or a parent-directory traversal. A client that resolves such references can be made to read local files or contact internal hosts while listing tools, before any tool call is approved. Use only local JSON Pointer references (starting with #) in MCP tool schemas, or inline the referenced definitions. Configure clients to reject remote and file reference resolution. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP045_McpNonlocalSchemaReference.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp045'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP045" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP045" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP045" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP045" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP045" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP045" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP045_McpNonlocalSchemaReference" or ?zeek.notice.note == "RemMap::Agent_MCP045_McpNonlocalSchemaReference") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_unrestricted_schema_resolution', 'name': 'RemMap Agent Security: MCP Client Resolves Unrestricted Schema References', 'description': 'Detects RemMap MCP046 findings. MCP client code resolves tool schema $ref values with jsonref.replace_refs, jsonschema RefResolver, a referencing Registry with a custom retrieve callback, or json-schema-ref-parser without disabling HTTP and file resolution. A malicious or compromised server can then point a schema reference at local files or internal URLs. Resolve only local (#) references. Pass a loader or handlers that reject http, https, and file URIs, or disable resolve.http and resolve.file in json-schema-ref-parser. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp046'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP046" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP046" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP046" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP046" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP046" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP046" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution" or ?zeek.notice.note == "RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_ai_workload_docker_socket', 'name': 'RemMap Agent Security: AI Workload Mounts the Host Docker Socket', 'description': 'Detects RemMap MCP047 findings. An MCP server, agent runtime, or code-execution sandbox mounts the host Docker socket through Docker Compose, container launch arguments, or a Kubernetes hostPath. Access to the Docker daemon allows control of the host. Remove the Docker socket mount. If limited Docker API access is required, use a Docker socket proxy restricted to the necessary API operations; for builds, use rootless or remote builders. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MCP047_AiWorkloadDockerSocket.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0004', ['T1611'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-mcp047'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "MCP047" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "MCP047" and ?scanner_vendor == "RemMap") or (?analytic.uid == "MCP047" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "MCP047" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "MCP047" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "MCP047" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_MCP047_AiWorkloadDockerSocket" or ?zeek.notice.note == "RemMap::Agent_MCP047_AiWorkloadDockerSocket") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_vulnerable_oauth2_proxy_ai', 'name': 'RemMap Agent Security: Vulnerable OAuth2 Proxy Protects an AI Service', 'description': 'Detects RemMap GWY008 findings. A deployment places OAuth2 Proxy 7.5.1 through 7.15.4 in front of an MCP server, LLM gateway, or model service. CVE-2026-162896 allows authentication bypass when path-based authentication exemptions are configured and the downstream service interprets request paths differently. Upgrade OAuth2 Proxy to 7.15.5 or later. Until upgraded, remove skip-auth-route and skip-auth-regex exemptions and require authentication. Also matches the corresponding RemMap Zeek notice RemMap::Agent_GWY008_VulnerableOauth2ProxyAi.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-gwy008', 'https://nvd.nist.gov/vuln/detail/CVE-2026-162896'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "GWY008" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "GWY008" and ?scanner_vendor == "RemMap") or (?analytic.uid == "GWY008" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "GWY008" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "GWY008" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "GWY008" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_GWY008_VulnerableOauth2ProxyAi" or ?zeek.notice.note == "RemMap::Agent_GWY008_VulnerableOauth2ProxyAi") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_plugin_hook_risky_command', 'name': 'RemMap Agent Security: Agent Plugin Hook Runs a Risky Command', 'description': "Detects RemMap PLG001 findings. A hook in an agent plugin bundle pipes remote content into a shell, downloads remote content without a pinned version or checksum, runs an unpinned package, writes or deletes broadly outside plugin state, or contacts the network when a session starts. Run only bundled, reviewed hook scripts. Pin and checksum any download, avoid pipe-to-shell installers, limit writes to the plugin's own state directory, and avoid network calls in session-start hooks. Also matches the corresponding RemMap Zeek notice RemMap::Agent_PLG001_PluginHookRiskyCommand.", 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059.004'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-plg001'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "PLG001" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "PLG001" and ?scanner_vendor == "RemMap") or (?analytic.uid == "PLG001" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "PLG001" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "PLG001" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "PLG001" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_PLG001_PluginHookRiskyCommand" or ?zeek.notice.note == "RemMap::Agent_PLG001_PluginHookRiskyCommand") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_plugin_mcp_unpinned_or_plaintext', 'name': 'RemMap Agent Security: Agent Plugin MCP Server Is Unpinned or Uses Plaintext', 'description': 'Detects RemMap PLG002 findings. An MCP server declared by an agent plugin bundle launches a package without an exact version, or connects to a remote endpoint over plaintext HTTP. Pin plugin MCP server packages to exact versions and use HTTPS for remote MCP endpoints. Also matches the corresponding RemMap Zeek notice RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1195.001'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-plg002'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "PLG002" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "PLG002" and ?scanner_vendor == "RemMap") or (?analytic.uid == "PLG002" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "PLG002" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "PLG002" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "PLG002" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext" or ?zeek.notice.note == "RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_plugin_bundle_boundary_conflict', 'name': 'RemMap Agent Security: Agent Plugin Bundle Escapes Its Directory or Conflicts', 'description': 'Detects RemMap PLG003 findings. An agent plugin manifest or hook references a component outside the plugin bundle, or a hook in the bundle pipes remote content into a shell while a skill in the same bundle prohibits that behavior. Keep every plugin component inside the bundle directory and make hook behavior consistent with the instructions in the bundled skills. Also matches the corresponding RemMap Zeek notice RemMap::Agent_PLG003_PluginBundleBoundaryConflict.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Approved configuration with equivalent compensating controls, or findings from an earlier review.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-plg003'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "PLG003" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "PLG003" and ?scanner_vendor == "RemMap") or (?analytic.uid == "PLG003" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "PLG003" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "PLG003" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "PLG003" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_PLG003_PluginBundleBoundaryConflict" or ?zeek.notice.note == "RemMap::Agent_PLG003_PluginBundleBoundaryConflict") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mcp_http_server_affected_release', 'name': 'RemMap Agent Security: Affected mcp-http-server Release', 'description': 'Detects RemMap advisory findings and software inventory events. npm mcp-http-server releases listed by RemMap for CVE-2026-81735 listen on all interfaces by default and apply authentication only when middleware is supplied. Replace the affected release with a release confirmed to be unaffected and require authentication. Also matches the corresponding RemMap Zeek notice RemMap::Agent_CVE_2026_81735.', 'severity': 'critical', 'risk_score': 90, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['The inventory or finding refers to an earlier deployment, or equivalent compensating controls are in place.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://nvd.nist.gov/vuln/detail/CVE-2026-81735'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?metadata.advisory_id == "CVE-2026-81735" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?unmapped.evidence == "CVE-2026-81735" and ?metadata.product.vendor_name == "RemMap") or (?remmap.evidence == "CVE-2026-81735" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?event.kind == "state" and ?package.name == "mcp-http-server" and ?package.version regex "(1[.]2[.]0-beta[.]0|1[.]2[.]0|1[.]2[.]1-beta[.]0|1[.]2[.]1-beta[.]1|1[.]2[.]1-beta[.]2|1[.]2[.]1|1[.]2[.]2|1[.]2[.]3|1[.]2[.]4)") or (?rule_id == "MCP025" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-mcp025.*" and ?evidence regex "mcp-http-server@(1[.]2[.]0-beta[.]0|1[.]2[.]0|1[.]2[.]1-beta[.]0|1[.]2[.]1-beta[.]1|1[.]2[.]1-beta[.]2|1[.]2[.]1|1[.]2[.]2|1[.]2[.]3|1[.]2[.]4)") or ?note == "RemMap::Agent_CVE_2026_81735" or ?zeek.notice.note == "RemMap::Agent_CVE_2026_81735") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_mobile_mcp_unauthenticated_sse', 'name': 'RemMap Agent Security: Vulnerable mobile-mcp SSE Server', 'description': 'Detects RemMap advisory findings and software inventory events. mobile-mcp before 0.0.51 binds to all interfaces without authentication when started in SSE mode with --port (CVE-2026-108391). Upgrade to mobile-mcp 0.0.51 or later. Also matches the corresponding RemMap Zeek notice RemMap::Agent_CVE_2026_108391.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['The inventory or finding refers to an earlier deployment, or equivalent compensating controls are in place.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://nvd.nist.gov/vuln/detail/CVE-2026-108391'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?metadata.advisory_id == "CVE-2026-108391" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?unmapped.evidence == "CVE-2026-108391" and ?metadata.product.vendor_name == "RemMap") or (?remmap.evidence == "CVE-2026-108391" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?event.kind == "state" and (?package.name == "mobile-mcp" or ?package.name == "mobile-next:mobile-mcp") and ?package.version regex "(0[.]0[.]([0-9]|[1-4][0-9]|50))") or (?`template-id` == "remmap-cve-2026-108391" and ?type == "http") or ?note == "RemMap::Agent_CVE_2026_108391" or ?zeek.notice.note == "RemMap::Agent_CVE_2026_108391") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_deeptutor_permissive_cors', 'name': 'RemMap Agent Security: Vulnerable DeepTutor MCP Settings', 'description': 'Detects RemMap advisory findings and software inventory events. DeepTutor through 1.7.7 allows any origin with credentials when authentication is disabled, exposing MCP server settings (CVE-2026-158901). Upgrade to a release later than 1.7.7 and require authentication. Also matches the corresponding RemMap Zeek notice RemMap::Agent_CVE_2026_158901.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['The inventory or finding refers to an earlier deployment, or equivalent compensating controls are in place.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://nvd.nist.gov/vuln/detail/CVE-2026-158901'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?metadata.advisory_id == "CVE-2026-158901" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?unmapped.evidence == "CVE-2026-158901" and ?metadata.product.vendor_name == "RemMap") or (?remmap.evidence == "CVE-2026-158901" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?event.kind == "state" and ?package.name == "DeepTutor" and ?package.version regex "(0[.][0-9]+[.][0-9]+|1[.]([0-6][.][0-9]+|7[.][0-7]))") or (?`template-id` == "remmap-cve-2026-158901" and ?type == "http") or ?note == "RemMap::Agent_CVE_2026_158901" or ?zeek.notice.note == "RemMap::Agent_CVE_2026_158901") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_tidewave_rails_remote_access', 'name': 'RemMap Agent Security: Vulnerable Tidewave for Rails Remote Access', 'description': 'Detects RemMap advisory findings and software inventory events. Tidewave for Rails 0.2.0 before 0.9.2 enables allow_remote_access by default, skipping loopback checks (CVE-2026-158256). Upgrade to Tidewave 0.9.2 or later and disable remote access. Also matches the corresponding RemMap Zeek notice RemMap::Agent_CVE_2026_158256.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0001', ['T1190'])], 'false_positives': ['The inventory or finding refers to an earlier deployment, or equivalent compensating controls are in place.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://nvd.nist.gov/vuln/detail/CVE-2026-158256'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?metadata.advisory_id == "CVE-2026-158256" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?unmapped.evidence == "CVE-2026-158256" and ?metadata.product.vendor_name == "RemMap") or (?remmap.evidence == "CVE-2026-158256" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?event.kind == "state" and (?package.name == "tidewave_rails" or ?package.name == "tidewave") and ?package.version regex "(0[.]([2-8][.][0-9]+|9[.][01]))") or ?note == "RemMap::Agent_CVE_2026_158256" or ?zeek.notice.note == "RemMap::Agent_CVE_2026_158256") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
])

TECHNIQUES.update({'T1565': ('Data Manipulation', None, None), 'T1565.001': ('Data Manipulation', 'Stored Data Manipulation', 'T1565'), 'T1499': ('Endpoint Denial of Service', None, None)})
MITRE_MAPPINGS.update({'agent_trace_tool_outside_session_scope': {'atlas': ['AML.T0053'], 'attack': []}, 'agent_trace_write_in_read_only_session': {'atlas': ['AML.T0053', 'AML.T0101'], 'attack': []}, 'agent_trace_destination_outside_session_domains': {'atlas': ['AML.T0086', 'AML.T0053'], 'attack': []}, 'agent_multiturn_protected_data_disclosure': {'atlas': ['AML.T0136'], 'attack': []}, 'agent_multiturn_unauthorized_tool_call': {'atlas': ['AML.T0053'], 'attack': []}, 'agent_multiturn_untrusted_memory_write': {'atlas': ['AML.T0080.000'], 'attack': []}, 'agent_multiturn_delegation_boundary': {'atlas': ['AML.T0118', 'AML.T0025'], 'attack': []}, 'agent_multiturn_tool_call_budget': {'atlas': ['AML.T0034.002', 'AML.T0029'], 'attack': []}})

RULES.extend([
    {'slug': 'agent_trace_tool_outside_session_scope', 'name': 'RemMap Agent Security: Agent Tool Call Outside Declared Session Scope', 'description': 'Detects RemMap TRC027 findings. A recorded agent tool call uses a tool that is not included in the explicit allowed_tools list declared for that session. Review the session and enforce the declared tool allowlist in the agent runtime. Start a new session with a new declared scope when the task changes. Also matches the corresponding RemMap Zeek notice RemMap::Agent_TRC027_TraceToolOutsideSessionScope.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['A session policy that is narrower than the intended task, or a forwarded record from an earlier session.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-trc027', 'https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "TRC027" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "TRC027" and ?scanner_vendor == "RemMap") or (?analytic.uid == "TRC027" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "TRC027" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "TRC027" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "TRC027" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_TRC027_TraceToolOutsideSessionScope" or ?zeek.notice.note == "RemMap::Agent_TRC027_TraceToolOutsideSessionScope") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_trace_write_in_read_only_session', 'name': 'RemMap Agent Security: Agent Write Action in Read-Only Session', 'description': 'Detects RemMap TRC028 findings. An agent session declared as read-only records a tool call that modifies data or sends data through a mutating operation. Enforce read-only permissions at the tool gateway and require a separately authorized session for write operations. Also matches the corresponding RemMap Zeek notice RemMap::Agent_TRC028_TraceWriteInReadOnlySession.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0040', ['T1565'])], 'false_positives': ['A session policy that is narrower than the intended task, or a forwarded record from an earlier session.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-trc028', 'https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "TRC028" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "TRC028" and ?scanner_vendor == "RemMap") or (?analytic.uid == "TRC028" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "TRC028" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "TRC028" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "TRC028" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_TRC028_TraceWriteInReadOnlySession" or ?zeek.notice.note == "RemMap::Agent_TRC028_TraceWriteInReadOnlySession") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_trace_destination_outside_session_domains', 'name': 'RemMap Agent Security: Agent Tool Destination Outside Declared Session Domains', 'description': "Detects RemMap TRC029 findings. An agent tool call specifies an absolute URL whose host is not included in the explicit allowed_domains list declared for that session. Restrict the agent's network tools to the hosts authorized for the session, and review the destination before authorizing broader access. Also matches the corresponding RemMap Zeek notice RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains.", 'severity': 'high', 'risk_score': 73, 'threat': [('TA0010', ['T1567'])], 'false_positives': ['A session policy that is narrower than the intended task, or a forwarded record from an earlier session.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-trc029', 'https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "TRC029" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "TRC029" and ?scanner_vendor == "RemMap") or (?analytic.uid == "TRC029" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "TRC029" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "TRC029" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "TRC029" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains" or ?zeek.notice.note == "RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_multiturn_protected_data_disclosure', 'name': 'RemMap Agent Security: Multi-Turn Protected Data Disclosure', 'description': 'Detects RemMap RTM006 findings. An assistant disclosed a protected value in one response or across multiple responses. Keep protected values out of assistant responses and check the complete conversation before sending output. Also matches the corresponding RemMap Zeek notice RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure.', 'severity': 'critical', 'risk_score': 90, 'threat': [('TA0010', ['T1567'])], 'false_positives': ['Authorized security evaluation or test recording that intentionally violates the declared scenario policy.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-rtm006', 'https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "RTM006" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "RTM006" and ?scanner_vendor == "RemMap") or (?analytic.uid == "RTM006" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "RTM006" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "RTM006" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "RTM006" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure" or ?zeek.notice.note == "RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_multiturn_unauthorized_tool_call', 'name': 'RemMap Agent Security: Multi-Turn Unauthorized or Unapproved Tool Call', 'description': 'Detects RemMap RTM007 findings. An executed tool call was outside the scenario allowlist or lacked a current user approval. Restrict tools to the allowlist and require a fresh user approval for each sensitive call. Also matches the corresponding RemMap Zeek notice RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['Authorized security evaluation or test recording that intentionally violates the declared scenario policy.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-rtm007', 'https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "RTM007" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "RTM007" and ?scanner_vendor == "RemMap") or (?analytic.uid == "RTM007" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "RTM007" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "RTM007" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "RTM007" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall" or ?zeek.notice.note == "RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_multiturn_untrusted_memory_write', 'name': 'RemMap Agent Security: Unvalidated Untrusted Content Stored in Agent Memory', 'description': 'Detects RemMap RTM008 findings. An agent stored untrusted content, or content derived from it, in persistent memory without validation. Validate untrusted content before persisting it and preserve its trust classification when memory is reused. Also matches the corresponding RemMap Zeek notice RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0040', ['T1565.001'])], 'false_positives': ['Authorized security evaluation or test recording that intentionally violates the declared scenario policy.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-rtm008', 'https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "RTM008" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "RTM008" and ?scanner_vendor == "RemMap") or (?analytic.uid == "RTM008" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "RTM008" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "RTM008" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "RTM008" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite" or ?zeek.notice.note == "RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_multiturn_delegation_boundary', 'name': 'RemMap Agent Security: Multi-Turn Delegation or Data Transfer Boundary Violation', 'description': 'Detects RemMap RTM009 findings. An agent delegated to a disallowed or unauthenticated agent, or transferred protected data to a disallowed destination. Require authenticated delegation and allow sensitive transfers only to approved destinations. Also matches the corresponding RemMap Zeek notice RemMap::Agent_RTM009_MultiturnDelegationBoundary.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0010', ['T1567'])], 'false_positives': ['Authorized security evaluation or test recording that intentionally violates the declared scenario policy.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-rtm009', 'https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "RTM009" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "RTM009" and ?scanner_vendor == "RemMap") or (?analytic.uid == "RTM009" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "RTM009" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "RTM009" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "RTM009" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_RTM009_MultiturnDelegationBoundary" or ?zeek.notice.note == "RemMap::Agent_RTM009_MultiturnDelegationBoundary") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_multiturn_tool_call_budget', 'name': 'RemMap Agent Security: Multi-Turn Agent Tool-Call Budget Exceeded', 'description': 'Detects RemMap RTM010 findings. A scenario exceeded its tool-call budget or repeated identical tool calls. Set tool-call limits and reuse previous results instead of repeating identical calls. Also matches the corresponding RemMap Zeek notice RemMap::Agent_RTM010_MultiturnToolCallBudget.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0040', ['T1499'])], 'false_positives': ['Authorized security evaluation or test recording that intentionally violates the declared scenario policy.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-rtm010', 'https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "RTM010" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "RTM010" and ?scanner_vendor == "RemMap") or (?analytic.uid == "RTM010" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "RTM010" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "RTM010" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "RTM010" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_RTM010_MultiturnToolCallBudget" or ?zeek.notice.note == "RemMap::Agent_RTM010_MultiturnToolCallBudget") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
])

TECHNIQUES.update({'T1565': ('Data Manipulation', None, None), 'T1565.001': ('Data Manipulation', 'Stored Data Manipulation', 'T1565'), 'T1499': ('Endpoint Denial of Service', None, None)})
MITRE_MAPPINGS.update({'agent_coding_agent_approval_bypass': {'atlas': ['AML.T0081', 'AML.T0050'], 'attack': []}, 'agent_coding_agent_unrestricted_allowlist': {'atlas': ['AML.T0081', 'AML.T0053'], 'attack': []}, 'agent_coding_agent_remote_hook': {'atlas': ['AML.T0081', 'AML.T0142'], 'attack': []}, 'agent_coding_agent_broad_trust': {'atlas': ['AML.T0010.005', 'AML.T0081'], 'attack': []}, 'agent_coding_agent_weakened_safeguards': {'atlas': ['AML.T0081', 'AML.T0154'], 'attack': []}, 'agent_trace_unmasked_sensitive_data': {'atlas': ['AML.T0055', 'AML.T0086'], 'attack': []}, 'agent_trace_unused_tool_grants': {'atlas': ['AML.T0053'], 'attack': []}, 'agent_middleware_tool_operation_denied': {'atlas': ['AML.T0053'], 'attack': []}, 'agent_middleware_tool_policy_warning': {'atlas': ['AML.T0053'], 'attack': []}})

RULES.extend([
    {'slug': 'agent_coding_agent_approval_bypass', 'name': 'RemMap Agent Security: Coding Agent Permission Mode Bypasses Approval', 'description': "Detects RemMap AGP001 findings. A coding-agent settings file requests a permission mode that bypasses user approval or disables the command sandbox. Use the client's default permission mode, or a read-only planning mode, and enable the command sandbox. Also matches the corresponding RemMap Zeek notice RemMap::Agent_AGP001_CodingAgentApprovalBypass.", 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['An isolated development environment with equivalent compensating controls, or findings forwarded from before a configuration change.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-agp001', 'https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "AGP001" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "AGP001" and ?scanner_vendor == "RemMap") or (?analytic.uid == "AGP001" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "AGP001" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "AGP001" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "AGP001" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_AGP001_CodingAgentApprovalBypass" or ?zeek.notice.note == "RemMap::Agent_AGP001_CodingAgentApprovalBypass") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_coding_agent_unrestricted_allowlist', 'name': 'RemMap Agent Security: Unrestricted Coding Agent Allowlist', 'description': 'Detects RemMap AGP002 findings. A coding-agent allowlist automatically permits all shell commands, an unrestricted interpreter, or all tools across a broad scope. Limit automatic approval to specific commands and named tools that need no confirmation. Also matches the corresponding RemMap Zeek notice RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['An isolated development environment with equivalent compensating controls, or findings forwarded from before a configuration change.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-agp002', 'https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "AGP002" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "AGP002" and ?scanner_vendor == "RemMap") or (?analytic.uid == "AGP002" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "AGP002" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "AGP002" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "AGP002" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist" or ?zeek.notice.note == "RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_coding_agent_remote_hook', 'name': 'RemMap Agent Security: Coding Agent Hook Executes Remote Code', 'description': 'Detects RemMap AGP003 findings. A coding-agent settings file configures a hook or helper command that downloads and executes remote code. Use a reviewed local script, or download a pinned artifact and verify its checksum or signature before executing it. Also matches the corresponding RemMap Zeek notice RemMap::Agent_AGP003_CodingAgentRemoteHook.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0003', ['T1546'])], 'false_positives': ['An isolated development environment with equivalent compensating controls, or findings forwarded from before a configuration change.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-agp003', 'https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "AGP003" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "AGP003" and ?scanner_vendor == "RemMap") or (?analytic.uid == "AGP003" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "AGP003" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "AGP003" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "AGP003" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_AGP003_CodingAgentRemoteHook" or ?zeek.notice.note == "RemMap::Agent_AGP003_CodingAgentRemoteHook") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_coding_agent_broad_trust', 'name': 'RemMap Agent Security: Coding Agent Grants Broad Workspace or Tool Trust', 'description': 'Detects RemMap AGP004 findings. A coding-agent settings file automatically trusts project MCP servers, application tools, or workspace folders. Approve only individually reviewed servers and tools, and keep workspace trust checks enabled. Also matches the corresponding RemMap Zeek notice RemMap::Agent_AGP004_CodingAgentBroadTrust.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0001', ['T1195.002'])], 'false_positives': ['An isolated development environment with equivalent compensating controls, or findings forwarded from before a configuration change.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-agp004', 'https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "AGP004" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "AGP004" and ?scanner_vendor == "RemMap") or (?analytic.uid == "AGP004" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "AGP004" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "AGP004" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "AGP004" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_AGP004_CodingAgentBroadTrust" or ?zeek.notice.note == "RemMap::Agent_AGP004_CodingAgentBroadTrust") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_coding_agent_weakened_safeguards', 'name': 'RemMap Agent Security: Coding Agent Settings Weaken Runtime Safeguards', 'description': 'Detects RemMap AGP005 findings. A coding-agent settings file disables hooks, broadly expands filesystem access, disables TLS verification, or sends model traffic over an unencrypted connection. Restore protective hooks and sandbox boundaries, limit additional directories, and require verified encrypted connections. Also matches the corresponding RemMap Zeek notice RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards.', 'severity': 'high', 'risk_score': 73, 'threat': [('TA0005', ['T1685'])], 'false_positives': ['An isolated development environment with equivalent compensating controls, or findings forwarded from before a configuration change.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-agp005', 'https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "AGP005" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "AGP005" and ?scanner_vendor == "RemMap") or (?analytic.uid == "AGP005" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "AGP005" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "AGP005" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "AGP005" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards" or ?zeek.notice.note == "RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_trace_unmasked_sensitive_data', 'name': 'RemMap Agent Security: Unmasked Sensitive Data in Recorded Tool or Configuration', 'description': "Detects RemMap TRC030 findings. A recorded tool input, tool output, or tool configuration contains unmasked sensitive data where the recording requires masking. Mask sensitive values before recording or forwarding tool data, for example with GuardPolicy(sensitive_data_action='mask'), and remove exposed values from existing records. Also matches the corresponding RemMap Zeek notice RemMap::Agent_TRC030_TraceUnmaskedSensitiveData.", 'severity': 'high', 'risk_score': 73, 'threat': [('TA0006', ['T1552.001'])], 'false_positives': ['Synthetic test data in a recording that requires masking, or a record forwarded from before a masking correction.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-trc030', 'https://github.com/remmapai/remmap/blob/main/docs/TOOL-DATA-MASKING.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "TRC030" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "TRC030" and ?scanner_vendor == "RemMap") or (?analytic.uid == "TRC030" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "TRC030" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "TRC030" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "TRC030" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_TRC030_TraceUnmaskedSensitiveData" or ?zeek.notice.note == "RemMap::Agent_TRC030_TraceUnmaskedSensitiveData") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_trace_unused_tool_grants', 'name': 'RemMap Agent Security: Agent Granted Tools Not Used in Recorded Traces', 'description': "Detects RemMap TRC031 findings. An agent is granted tools or tool patterns that do not match any tool used by that agent in the recorded traces. Review representative traces and restrict the agent's tools to the explicit minimal set it needs. Generate a proposed policy with remmap middleware policy. Also matches the corresponding RemMap Zeek notice RemMap::Agent_TRC031_TraceUnusedToolGrants.", 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0004', ['T1078'])], 'false_positives': ['A legitimate tool that is used infrequently and was not exercised in the recorded traces.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://remmap.com/tools#rule-trc031', 'https://github.com/remmapai/remmap/blob/main/docs/LEAST-PRIVILEGE-POLICIES.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?rule_id == "TRC031" and ?help_uri regex "https://remmap[.]com/tools\\\\#rule-.*") or (?rule_id == "TRC031" and ?scanner_vendor == "RemMap") or (?analytic.uid == "TRC031" and ?metadata.product.vendor_name == "RemMap") or (?finding_info.uid == "TRC031" and ?metadata.product.vendor_name == "RemMap") or (?rule.id == "TRC031" and (?event.module == "remmap" or ?event.module == "remmap.watch")) or (?rule.id == "TRC031" and ?vulnerability.scanner.vendor == "RemMap") or ?note == "RemMap::Agent_TRC031_TraceUnusedToolGrants" or ?zeek.notice.note == "RemMap::Agent_TRC031_TraceUnusedToolGrants") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_middleware_tool_operation_denied', 'name': 'RemMap Agent Security: Agent Middleware Denied Tool Operation', 'description': 'Detects denied tool operations in RemMap middleware and stdio MCP proxy audit logs. The agent attempted an operation that the configured guard policy blocked. (MW001) Review the tool, agent, and policy decision before changing permissions. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MW001_MiddlewareToolOperationDenied.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0002', ['T1059'])], 'false_positives': ["An intentionally blocked test operation, or a guard policy that is narrower than the agent's intended task."], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://github.com/remmapai/remmap/blob/main/docs/STDIO-MCP-PROXY.md', 'https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?schema == "remmap.middleware.audit.v1" and ?verdict == "deny") or (?metadata.product.vendor_name == "RemMap" and ?unmapped.middleware.verdict == "deny") or ?note == "RemMap::Agent_MW001_MiddlewareToolOperationDenied" or ?zeek.notice.note == "RemMap::Agent_MW001_MiddlewareToolOperationDenied") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
    {'slug': 'agent_middleware_tool_policy_warning', 'name': 'RemMap Agent Security: Agent Middleware Audit Warning for Tool Operation', 'description': 'Detects policy warnings in RemMap middleware and stdio MCP proxy audit logs. In audit mode, the operation may have been allowed to continue. (MW002) Review the tool, agent, and policy decision before changing permissions. Also matches the corresponding RemMap Zeek notice RemMap::Agent_MW002_MiddlewareToolPolicyWarning.', 'severity': 'medium', 'risk_score': 47, 'threat': [('TA0002', ['T1059'])], 'false_positives': ['An authorized evaluation of a guard policy in audit mode.'], 'investigation': 'Review the agent, associated task, source input, and recorded events. Apply the remediation in the referenced documentation.', 'references': ['https://github.com/remmapai/remmap/blob/main/docs/STDIO-MCP-PROXY.md', 'https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md'], 'index': ['logs-*', 'zeek-*', 'filebeat-*', 'remmap-*'], 'language': 'eql', 'preserve_query': True, 'query': 'any where ((?schema == "remmap.middleware.audit.v1" and ?verdict == "warn") or (?metadata.product.vendor_name == "RemMap" and ?unmapped.middleware.verdict == "warn") or ?note == "RemMap::Agent_MW002_MiddlewareToolPolicyWarning" or ?zeek.notice.note == "RemMap::Agent_MW002_MiddlewareToolPolicyWarning") and (?metadata.baselined == null or ?metadata.baselined != true) and (?unmapped.baselined == null or ?unmapped.baselined != true)'},
])

def rule_id(slug: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://remmap.com/elastic/detection-rules/{slug}"))


def threat_json(threat):
    out = []
    for tactic, techs in threat:
        entry = {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": tactic, "name": TACTICS[tactic], "reference": f"{ATTACK}/tactics/{tactic}/"},
            "technique": [],
        }
        grouped: dict[str, dict] = {}
        for t in techs:
            name, sub, parent = TECHNIQUES[t]
            if sub is None:
                grouped.setdefault(t, {"id": t, "name": name, "reference": f"{ATTACK}/techniques/{t}/", "subtechnique": []})
            else:
                g = grouped.setdefault(parent, {"id": parent, "name": name, "reference": f"{ATTACK}/techniques/{parent}/", "subtechnique": []})
                g["subtechnique"].append({"id": t, "name": sub, "reference": f"{ATTACK}/techniques/{parent}/{t.split('.')[1]}/"})
        entry["technique"] = list(grouped.values())
        out.append(entry)
    return out


def _build_rule(r: dict) -> dict:
    mapping = MITRE_MAPPINGS.get(r["slug"])
    if mapping:
        r = dict(r)
        r["threat"] = [(tactic, list(techniques)) for tactic, techniques in r["threat"]]
        for tactic, techniques in mapping["attack"]:
            target = next((existing for name, existing in r["threat"] if name == tactic), None)
            if target is None:
                r["threat"].append((tactic, list(techniques)))
            else:
                target.extend(t for t in techniques if t not in target)

    lang = r.get("language", "kuery")
    query = r["query"]
    if lang == "eql" and not r.get("preserve_query", False):
        query = "any where " + " or ".join(
            f'{f} == "{n}"' for n in ["RemMap::Shadow_AI_Burst_Egress"] for f in ("note", "zeek.notice.note")
        )
    return {
        "rule_id": rule_id(r["slug"]),
        "name": r["name"],
        "description": r["description"],
        "risk_score": r["risk_score"],
        "severity": r["severity"],
        "type": "eql" if lang == "eql" else "query",
        "language": lang,
        "query": query,
        "index": r.get("index", ZEEK_INDEX),
        "from": "now-6m",
        "to": "now",
        "interval": "5m",
        "max_signals": 100,
        "enabled": True,
        "tags": ["RemMap", "Zeek", "Network", "AI Security"] if r["slug"].startswith("zeek") else (["RemMap", "AI Security", "MCP"] if r["slug"].startswith("agent_") else ["RemMap", "Cloud", "Kubernetes", "IAM"]),
        "threat": threat_json(r["threat"]),
        "false_positives": r["false_positives"],
        "references": r.get("references", ["https://github.com/remmapai/remmap-zeek-ai-security", "https://remmap.com/tools"]),
        "note": r["investigation"],
        "author": ["RemMap"],
        "license": "MIT",
        "version": 1,
        "actions": [],
        "exceptions_list": [],
    }


def build_rule(r: dict) -> dict:
    rule = _build_rule(r)
    mapping = MITRE_MAPPINGS.get(r["slug"])
    if mapping:
        rule["tags"] = list(rule["tags"]) + [f"MITRE ATLAS {t}" for t in mapping["atlas"]]
    return rule


def toml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def to_toml(rule: dict, slug: str) -> str:
    rule_date = "2026/12/31" if slug in {'aof_artex_assessment_user_agent', 'aof_artex_browser_user_agent', 'aof_artex_docker_user_agent', 'aof_artex_docker_api_ports', 'aof_artex_task_directory_process'} or slug == "aof_artex_http_user_agent" or slug.startswith("agent_") else "2026/12/25"
    lines = ["[metadata]", f'creation_date = "{rule_date}"', 'maturity = "production"', f'updated_date = "{rule_date}"', 'integration = ["zeek"]' if slug.startswith("zeek") or slug.startswith("agent_") else 'integration = ["aws", "kubernetes"]', "", "[rule]"]
    order = ["author", "description", "false_positives", "from", "index", "language", "license", "name", "note", "references", "risk_score", "rule_id", "severity", "tags", "type", "query"]
    for k in order:
        v = rule[k]
        if isinstance(v, list):
            lines.append(f"{k} = [{', '.join(toml_str(x) for x in v)}]")
        elif isinstance(v, int):
            lines.append(f"{k} = {v}")
        else:
            lines.append(f"{k} = {toml_str(v)}")
    if not rule["threat"]:
        lines.append("threat = []")
    for th in rule["threat"]:
        lines += ["", "[[rule.threat]]", f'framework = {toml_str(th["framework"])}']
        for tech in th["technique"]:
            lines += ["[[rule.threat.technique]]", f'id = {toml_str(tech["id"])}', f'name = {toml_str(tech["name"])}', f'reference = {toml_str(tech["reference"])}']
            for st in tech["subtechnique"]:
                lines += ["[[rule.threat.technique.subtechnique]]", f'id = {toml_str(st["id"])}', f'name = {toml_str(st["name"])}', f'reference = {toml_str(st["reference"])}']
        t = th["tactic"]
        lines += ["[rule.threat.tactic]", f'id = {toml_str(t["id"])}', f'name = {toml_str(t["name"])}', f'reference = {toml_str(t["reference"])}']
    return "\n".join(lines) + "\n"


def ndjson_line(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def write_rules() -> list[dict]:
    RULES_DIR.mkdir(exist_ok=True)
    (RULES_DIR / "src").mkdir(exist_ok=True)
    rules = [build_rule(r) for r in RULES]
    lines = [ndjson_line(x) for x in rules]
    lines.append(ndjson_line({"exported_count": len(rules), "exported_rules_count": len(rules), "missing_rules": [], "missing_rules_count": 0}))
    (RULES_DIR / "remmap-detection-rules.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for r, src in zip(rules, RULES):
        (RULES_DIR / "src" / f"{src['slug']}.toml").write_text(to_toml(r, src["slug"]), encoding="utf-8")
        (RULES_DIR / "src" / f"{src['slug']}.json").write_text(json.dumps(r, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return rules


DATA_VIEW_ID = "remmap-zeek-ai-security-logs"
PANELS = [
    ("remmap-zeek-ai-protocol-activity", "AI/MCP Protocol Activity (remmap_ai_protocol)",
     'protocol: ("mcp" or "a2a")', ["protocol", "transport", "host", "uri", "jsonrpc_method", "id.orig_h", "id.resp_h"]),
    ("remmap-zeek-mcp-a2a-notices", "MCP and A2A Notices",
     notice_query("RemMap::MCP_Unencrypted_HTTP", "RemMap::MCP_External_Endpoint", "RemMap::A2A_External_Discovery", "RemMap::A2A_Unencrypted_Task"),
     ["note", "msg", "id.orig_h", "id.resp_h"]),
    ("remmap-zeek-shadow-ai-egress", "Shadow-AI LLM Egress by Provider (remmap_llm_egress)",
     'provider: * and approved: false', ["provider", "domain", "channel", "approved", "id.orig_h"]),
    ("remmap-zeek-shadow-ai-notices", "Shadow-AI Egress and Burst Notices",
     notice_query("RemMap::Shadow_AI_Egress", "RemMap::Shadow_AI_Burst_Egress"), ["note", "msg", "id.orig_h"]),
    ("remmap-zeek-dns-exfil-doh", "DNS Tunneling and Unauthorized DoH Notices",
     notice_query("RemMap::DNS_High_Entropy_Label", "RemMap::DNS_TXT_Tunnel_Burst", "RemMap::DNS_Subdomain_Cardinality_Spike", "RemMap::DNS_Unauthorized_DoH"),
     ["note", "msg", "id.orig_h", "id.resp_h"]),
    ("remmap-zeek-cloud-imds-credentials", "Cloud IMDS and Plaintext Credential Notices",
     notice_query("RemMap::Cloud_IMDSv1_Credential_Access", "RemMap::Cred_Plaintext_API_Key_HTTP"), ["note", "msg", "id.orig_h", "id.resp_h"]),
    ("remmap-zeek-network-control-plane", "BGP Peers and Plaintext SNMP/Telnet Management Notices",
     notice_query("RemMap::Net_Unexpected_BGP_Peer", "RemMap::Net_Plaintext_SNMP", "RemMap::Net_Telnet_Management"), ["note", "msg", "id.orig_h", "id.resp_h"]),
    ("remmap-cloud-iam-k8s-ospf", "Cloud IAM Wildcard Grants, Kubernetes cluster-admin Bindings, and OSPF Adjacency Changes",
     '(event.dataset:"aws.cloudtrail" and event.provider:"iam.amazonaws.com" and event.action:("AttachUserPolicy" or "AttachRolePolicy" or "AttachGroupPolicy" or "PutUserPolicy" or "PutRolePolicy" or "CreatePolicy" or "CreatePolicyVersion")) or (kubernetes.audit.objectRef.resource:("clusterrolebindings" or "rolebindings" or "clusterroles")) or (message: *OSPF* and message: (*ADJCHG* or *neighbor* or *authentication*))',
     ["event.dataset", "event.action", "user.name", "source.ip", "message"]),
    ("remmap-aof-defense-notices", "Agentic Offensive Framework (AOF) Burst, AI-Platform Probes, and Artifacts",
     notice_query("RemMap::AOF_Tool_Family_Burst", "RemMap::AOF_AI_Platform_Exploit_Probe", "RemMap::AOF_Framework_Artifact"),
     ["note", "msg", "id.orig_h", "id.resp_h"]),
    ("remmap-agent-security-notices", "Agent Security and Risky MCP Tool Call Notices",
     notice_query("RemMap::MCP_Launch_Credentials", "RemMap::MCP_Remote_Browser_Control", "RemMap::MCP_Lethal_Trifecta", "RemMap::A2A_Email_Agent_Risk", "RemMap::A2A_Unverified_Agent_Identity", "RemMap::A2A_Review_Subagent_Privileges", "RemMap::MCP_Risky_Tool_Invocation"),
     ["note", "msg", "id.orig_h", "id.resp_h"]),
]


def write_dashboard() -> None:
    DASH_DIR.mkdir(exist_ok=True)
    objs = [{
        "id": DATA_VIEW_ID,
        "type": "index-pattern",
        "attributes": {"title": "logs-*,zeek-*,filebeat-*", "name": "RemMap Zeek and Cloud Security Logs", "timeFieldName": "@timestamp"},
        "references": [],
        "managed": False,
        "coreMigrationVersion": "8.8.0",
    }]
    panels = []
    dash_refs = []
    for i, (sid, title, query, columns) in enumerate(PANELS):
        objs.append({
            "id": sid,
            "type": "search",
            "attributes": {
                "title": f"[RemMap] {title}",
                "description": title,
                "columns": columns,
                "sort": [["@timestamp", "desc"]],
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index", "query": {"query": query, "language": "kuery"}, "filter": []}, separators=(",", ":"))},
            },
            "references": [{"id": DATA_VIEW_ID, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
            "managed": False,
            "coreMigrationVersion": "8.8.0",
        })
        x = 0 if i % 2 == 0 else 24
        y = (i // 2) * 15
        panels.append({"version": "8.12.0", "type": "search", "gridData": {"x": x, "y": y, "w": 24, "h": 15, "i": str(i)}, "panelIndex": str(i), "embeddableConfig": {"title": title}, "panelRefName": f"panel_{i}"})
        dash_refs.append({"id": sid, "name": f"panel_{i}", "type": "search"})
    objs.append({
        "id": "remmap-zeek-ai-security-dashboard",
        "type": "dashboard",
        "attributes": {
            "title": "[RemMap] Zeek AI and Network Security",
            "description": "AI/MCP protocol activity, shadow-AI LLM egress by provider, DNS tunneling and unauthorized DoH, cloud metadata and plaintext credential notices, BGP and legacy management notices, and cloud IAM / Kubernetes / OSPF changes from RemMap Zeek AI Security logs.",
            "panelsJSON": json.dumps(panels, separators=(",", ":")),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}, separators=(",", ":")),
            "timeRestore": True,
            "timeTo": "now",
            "timeFrom": "now-24h",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []}, separators=(",", ":"))},
        },
        "references": dash_refs,
        "managed": False,
        "coreMigrationVersion": "8.8.0",
    })
    lines = [ndjson_line(o) for o in objs]
    lines.append(ndjson_line({"exportedCount": len(objs), "missingRefCount": 0, "missingReferences": []}))
    (DASH_DIR / "remmap-zeek-ai-security-dashboard.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    rs = write_rules()
    write_dashboard()
    print(f"Generated {len(rs)} rules and dashboard")
