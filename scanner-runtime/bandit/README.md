# Controlled Bandit 1.9.4

Opt-in managed scanner, profile `bandit`. Configure execution.runner.profiles.bandit = "bandit" with the existing authenticated runner and explicit tenant/project. Copy the exact profile.json into the installation profile directory bandit/. Do not alter the profile or substitute a tag.

This profile scans selected regular `.py` files, not Python stubs or all possible encodings. Partial or empty selection fails closed; Python input is parsed, not executed. Native severity, confidence and CWE are retained; excerpts and arbitrary native text are excluded. Existing default resources were used in worker qualification.

Reconstruction uses the separately archived seven SHA-256-locked wheel archives and the pinned administrative Python image; retain the exact qualification package and source notices. The scratch worker is not the administrative image. The exact build scripts and lock are retained here; they expect the original qualification directory layout, including wheels and evidence notices. No pip or OS distribution is included in the worker.

Controlled integration eligibility is not commercial release qualification. Full runtime source attribution, security review and production private-artifact access are retained S10 obligations.
