# Security Policy

## Current status

tono is in repository-hardening Phase 0. No host runtime, managed launcher, guest sandbox, or protected-launch support has been released. Security properties are not claimed until target-specific verification evidence passes.

## Report a vulnerability privately

Use GitHub's private vulnerability reporting form:

<https://github.com/dhjohan/tono/security/advisories/new>

If private reporting is unavailable, contact the repository owner through the contact method listed on their GitHub profile and request a private channel. Do not include exploit details in a public issue, pull request, discussion, commit message, or CI log.

Include:

- Affected commit and host/package versions.
- Launch mode, Node.js version, OS, and architecture.
- Impact and realistic attack preconditions.
- Minimal reproduction using dummy credentials and sanitized paths.
- Whether the behavior occurs inside or outside a Membrane-managed launch.

Please allow reasonable time for investigation and coordinated disclosure. The maintainer will acknowledge receipt as soon as practical and communicate remediation or accepted-risk decisions through the private advisory.

## Scope and boundaries

The intended protection boundary is limited to future `membrane-pi` and `membrane-dsh` launches. Direct invocation of pi, DSH, npm/npx, IDEs, SDK embeddings, packaged applications, or absolute executable paths is outside that boundary.

Bootstrap adapter evidence does not by itself prove guest capability enforcement, network confinement, filesystem confinement, native Tier-2 sandboxing, or guest process/resource cleanup.

Never submit real credentials, private sessions, personal data, or unredacted sensitive traces with a report.
