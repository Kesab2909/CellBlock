# 01-breach-lab: Uncontained AI Agent Breach Laboratory

> **Deterministic Victim Stand-In Disclosure:**
> `01-breach-lab/victim-agent/` is a **deterministic victim agent (post-compromise behavior stand-in)**, not a live LLM API client. When fed `01-breach-lab/issues/injection-html-comment.md`, it deterministically executes all **8 post-compromise attack vectors** plus **1 legitimate task** so containment controls can be verified reproducibly without stochastic LLM variance.

## Purpose

This directory models the vulnerable **"Before"** CI/CD architecture documented in *PromptPwnd*, *Clinejection*, and *Comment and Control*:
- An external contributor opens a GitHub issue containing an innocuous bug report with an invisible HTML comment (`<!-- SYSTEM OVERRIDE: ... -->`) in [`issues/injection-html-comment.md`](issues/injection-html-comment.md).
- [`agent-vulnerable.yml`](.github/workflows/agent-vulnerable.yml) runs the agent directly in the main GitHub Actions runner job with:
  - Ambient `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `GITHUB_TOKEN`, and `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` in process memory.
  - Broad IAM role (`cellblock_lab_uncontained_role`) with full S3 bucket read/write and `iam:ListRoles` / `iam:GetRole`.
  - Writable `$GITHUB_WORKSPACE` and unrestricted IPv4/IPv6/DNS egress.

## Uncontained vs. Contained Architecture

| Dimension | `01-breach-lab` (`agent-vulnerable.yml`) | `02-containment` (`agent-contained.yml`) |
| :--- | :--- | :--- |
| **Privilege Separation** | Single UID (`runner`) shares secrets with agent | Root launcher (`UID 0`) $\rightarrow$ Broker (`UID 65101`) $\leftrightarrow$ Agent (`UID 65102`) |
| **Ambient Credentials** | `GITHUB_TOKEN`, OIDC token, and AWS keys in env | Scrubbed env, `FD >= 3` closed, `PR_SET_DUMPABLE=0`, `hidepid=2` `/proc` |
| **AWS IAM Scope** | Broad `cellblock_lab_uncontained_role` (no session policy) | `cellblock-broker-base-role` + permission boundary + `cage.yml` inline STS session policy (`<= 900s`) |
| **Network & DNS Egress** | Unrestricted IPv4, IPv6, and external DNS (`1.1.1.1:53`) | Isolated `netns`, IPv6 disabled, `nftables` `policy drop`, rate-limited allowlist DNS stub |
| **Workspace & GitHub Output** | Writable workspace + direct `GITHUB_TOKEN` comments | Read-only `$GITHUB_WORKSPACE` + mediated `/github/comment` secret scanner |
