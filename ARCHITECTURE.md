# sift-mcp Architecture Notes

The architecture of the Valhuntir platform is documented on the Valhuntir site:
[Architecture](https://appliedir.github.io/Valhuntir/architecture/), with a page for each component under
[Components](https://appliedir.github.io/Valhuntir/components/gateway/). Those pages cover the platform's structure,
deployment topologies, case directory layout, examiner identity and client configuration.

This file keeps only what is specific to developing this repository.

## Packages in this repository

| Package | What it is |
|---------|------------|
| `sift-gateway` | The gateway: one HTTP service in front of the SIFT backends |
| `forensic-mcp` | Findings, timeline, IOCs, TODOs and the investigation discipline |
| `case-mcp` | Case management for the AI client |
| `report-mcp` | Report generation |
| `sift-mcp` | Forensic tool execution on the SIFT workstation |
| `forensic-rag` | Knowledge search (`rag_mcp`) |
| `windows-triage` | Windows baseline checks |
| `opencti` | Threat intelligence, served as threatintel-mcp (`opencti_mcp`) |
| `case-dashboard` | The Examiner Portal, mounted by the gateway at `/portal/` |
| `forensic-knowledge` | The curated knowledge data and its loader |
| `sift-common` | Shared internal code, including the audit writer, operational logging, server instructions, the CSV, JSON and text output parsers, provenance, host identity (`host_identity`, `host_gate`, `host_guard`, `host_proposal`), file identity and placement (`file_identity`, `file_place`), approvals, defanging, IOC types and content hashing |

opensearch-mcp, wintools-mcp and the vhir CLI are in their own repositories:
[opensearch-mcp](https://github.com/AppliedIR/opensearch-mcp), [wintools-mcp](https://github.com/AppliedIR/wintools-mcp)
and [Valhuntir](https://github.com/AppliedIR/Valhuntir).

## Implementation notes

- The gateway uses the low-level MCP `Server` class, not FastMCP, because its tools are discovered from the backends at runtime.
- Authentication on the MCP endpoints is an ASGI-level wrapper, not Starlette `BaseHTTPMiddleware`, because that middleware buffers responses and breaks SSE streaming.
- With the gateway, the workstation's backends run as stdio subprocesses of it, and a remote backend, such as a joined wintools-mcp, is reached over HTTP (`type: http`); clients reach them all through the gateway over MCP Streamable HTTP. Valhuntir Lite starts the servers it uses over stdio, without a gateway.
