# Implementation plan pre-flight review

## Overall assessment

The plan has the correct security ordering: establish repository controls, pin hosts, prove adapter-before-guests bootstrap, and only then build capability enforcement. Its explicit direct-launch exclusion, negative controls, and refusal to count skipped tests as passes are necessary and should remain unchanged.

Phase 0 adds the minimal vertical slice required before feature work: locked Node tooling, exact-version CI, strict formatting/lint/type checks, one executing ESM test, dependency auditing, and secret scanning. It does not start host bootstrap implementation.

## Verified assumptions

- All four exact host package/version pins exist on the official npm registry.
- pi `1.8.0` declares Node `>=22.19.0`; DSH `0.2.2-rc.5` declares Node `>=24.9.0` in queried registry metadata.
- The pinned packages declare MIT licensing, compatible with this repository's MIT license.
- Exact Node.js versions can be installed by the pinned `actions/setup-node` CI step; CI results are still required.

## Assumptions that remain unproven

1. **pi CLI surface:** Every proposed flag, command rejection, built-in name, package-install behavior, trust prepass, context discovery rule, RPC command, and lifecycle command must be checked against the exact `1.8.0` distribution. Do not implement from the plan's flag list alone.
2. **DSH composition surface:** `DSH_HOME`, `DSH_AGENTS_HOME`, profile manifests, patch files, dump flags, HMR controls, Plugin Manager behavior, and headless lifecycle semantics require exact-source and runtime reconnaissance. Missing or unsafe controls mean DSH exclusion, not improvisation with private APIs.
3. **Built-in inventory:** The four listed pi built-ins and their authority are hypotheses until the pinned package is inventoried. Default-deny remains appropriate regardless.
4. **Offline behavior:** `--offline` must not be described as a network sandbox. Tests must separately observe startup side effects and intended controlled model operation.
5. **Interactive support:** Headless/RPC evidence cannot support pi TUI, DSH Web, or an unshipped DSH TUI claim.
6. **Windows and macOS filesystem behavior:** Canonicalization, aliases, junctions, case behavior, and path namespaces need real-filesystem tests on each claimed OS. Linux CI cannot establish Windows or macOS support.

## Security boundaries to make more explicit

1. **Trace-channel separation:** Harness-owned `host_spawn` and trusted readiness evidence should not depend solely on a marker file writable by every canary. Record wrapper events on a harness-only channel and bind adapter readiness to launch ID, adapter digest, and process identity. Treat fixture trace records as evidence, not authentication.
2. **TOCTOU:** Digest verification followed by later path-based loading leaves a replacement window. Stage 2 must define file identity/revalidation and ownership permissions across each supported OS; a pre-spawn hash alone does not prove the loaded bytes.
3. **Environment scrubbing:** Use an explicit environment allowlist where feasible, not only removal of listed variables. Include Windows case-insensitive variable names and loader/debug/proxy variables in the analysis.
4. **Argument termination:** Define handling for `--`, repeated flags, combined short flags, values beginning with dashes, Unicode lookalikes, response files, and shell metacharacters. Spawn without a shell and pass an argument array.
5. **Executable identity:** Verify the resolved host package and executable within the lockfile-controlled fixture, including symlink/junction resolution. An adapter digest alone does not establish host executable identity.
6. **Timeout and evidence cleanup:** Harness termination needs a proven process-tree strategy per OS, while reports must continue to distinguish harness/no-op cleanup from guest resource cleanup.
7. **Secret handling in traces:** Trace schemas should reject arbitrary service values and environment dumps. Golden configs need deterministic redaction and absolute-path normalization before commit.
8. **Review independence:** Sole-maintainer approval and CODEOWNERS do not provide independent security review; formal review status must say so.

## Required PR split

The existing stages are too broad to map one stage to one reviewable PR. Recommended sequence:

1. Phase 0 repository hardening, governance, toolchain, CI, and this audit.
2. Stage 1 pi source/CLI discovery map with reproducible installation only.
3. Stage 1 DSH composition reconnaissance and explicit proceed/exclude decision.
4. Stage 2 bootstrap ADR, launch policies, and verification contract; split pi and DSH policy documents if review exceeds a focused diff.
5. Shared trace schema/harness plus harness self-tests.
6. pi canaries and direct-launch baselines.
7. pi no-op adapter and proof wrapper.
8. pi protected startup/rejection tests and curated evidence.
9. pi lifecycle/discovery/tool/context/offline matrix, split further by behavior when needed.
10. DSH canaries, isolated composition, adapter/wrapper, and evidence—only if reconnaissance passes.
11. Extended threat model and mitigation mapping.
12. Final support declarations and formal review.

No Phase 1 capability-policy work should be mixed into these PRs.

## Step 1 readiness

Proceed only after Phase 0 is approved and GitHub's mechanical protections are enabled/read back. The first host-facing PR should be the narrow pinned-installation/source-investigation slice, not wrappers, canaries, ADRs, and threat modeling together. Its done condition is reproducible documentation with source citations and explicit unknowns—not a support claim.
