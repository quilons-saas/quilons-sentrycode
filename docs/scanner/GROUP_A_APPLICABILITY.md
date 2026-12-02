# S02 Group A automatic applicability (SC-F01 / SC-F06)

Automatic selection is a per-scan operation of the existing scan engine. It does not install a scanner, change the governed runner, choose a new version, or execute repository configuration/build hooks.

## Managed configuration

The existing runner must be enabled and provisioned with the exact accepted profiles (`gitleaks`, `bandit`, `gosec`, `eslint`, `trivy`) and authenticated tenant/project scope. The default configuration enables `execution.runner.autoSelectGroupA`; automatic discovery is also the default when an existing JSON configuration omits `execution.runner.profiles`. Existing explicitly enumerated profile maps without the new flag retain their manual behavior. To migrate one, add `"autoSelectGroupA": true` under `execution.runner` and retain any unrelated profile mappings, including Syft/Grype and authorized Kingfisher mappings. Nonempty explicit Group A mappings remain forced (and subject to the existing exact-identity checks); remove their keys to use automatic selection. Empty mappings cannot suppress applicable mandatory snapshot/language/configuration profiles. To explicitly disable configured history only, set `"gitleaks-history": ""` in the profile map; a policy or consumer requirement for history remains independently enforceable. Manual mode (`autoSelectGroupA: false`) and disabled-runner behavior are unchanged.

## Selection and evidence

| Profile | Full selected snapshot applicability |
| --- | --- |
| Gitleaks snapshot | Mandatory, including an empty snapshot (the existing worker rejects incomplete/empty coverage). |
| Gitleaks history | Configured bounded history (`secrets.historyMaxCommits`); explicit history disable as above. |
| Bandit | Selected `.py` files. |
| gosec | Selected `.go` files; missing ancestor `go.mod` does not suppress selection. The plan records selected module counts and files lacking module context. The worker establishes supported build context. |
| ESLint | Selected `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts` files. Existing controlled parser only. |
| Trivy | Existing controlled input classifier: Dockerfile/Containerfile variants, `.tf`, `.tf.json`, `.yaml`, `.yml`, `.json`. YAML/JSON candidates are intentionally conservative; unrelated or unrecognized configurations can return incomplete coverage under the qualified adapter. No new content classifier is claimed. |

Manifest-only Go projects do not claim Go code analysis; Gitleaks still inspects the selected manifests. Unsupported syntax or missing prerequisites remain incomplete. The inventory uses the existing include/exclude rules, snapshot byte limits, Git revision checks and nonregular-input protections; incremental changed-file hints cannot narrow this managed full-snapshot selection. The selected snapshot digest is checked by every selected adapter and again after scan execution. Failed inventory or a changed snapshot cannot lead to a clean assessment. Policy documents cannot suppress or downgrade a discovered mandatory profile failure to a warning/ignored result. Explicit policy/consumer required scanners and unrelated profiles are retained.

The existing `policy.eval` evidence contains `groupAApplicabilityVersion`, `groupAApplicability`, `groupAApplicabilityInputDigest`, `groupAApplicabilityStable`, `groupAGoModuleCount`, `groupAGoFilesWithoutModule`, and `groupAApplicabilityError`. The history applicability count describes the snapshot portion; actual historical objects and commit bounds remain in the existing Gitleaks history evidence. Per-profile identity, coverage, findings and failures use the existing scanner evidence contract. `policy-validate` remains static configuration validation; run `scan` or `policy evaluate` for repository-specific selection.

This change does not establish final shipped/installer provisioning (S10), broader Group B coverage (S03), or new UI scan initiation. The existing CLI, managed runner and report consumers retain their contracts.
