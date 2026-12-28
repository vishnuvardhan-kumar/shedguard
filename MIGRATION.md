# Moving from Alacrity to ShedGuard

The local branch changes the distribution, Python module and CLI to `shedguard`. It does not replace existing installations. The 1.x wizard remains available as `shedguard my_package`. Projects created by the wizard do not need to be renamed.

## Existing 2.0 development projects

1. In the original verifier environment, run `alacrity hooks uninstall` in each project where the managed hooks were installed. Preserve custom hooks.
2. Install this checkout in a separate environment with `python -m pip install -e ".[scan]"`. Verify `shedguard --version`. Gitleaks remains a separate executable.
3. Rename `alacrity.toml` to `shedguard.toml` and, if present, `.alacrity-baseline.json` to `.shedguard-baseline.json`. Preserve contents. If both old and new files exist, compare them first. Do not regenerate a baseline just to make a check green.
4. Replace old command and import names in scripts. Existing CI needs the new wheel filename, trusted URL, SHA-256 and `shedguard verify` command. SARIF now identifies the tool as shedguard.
5. Run `shedguard scan --offline` and `shedguard verify`. Review findings and stage the filename changes together. Run `shedguard hooks install` if desired. Each worktree sharing the same Git hooks directory will use the same verifier environment.

## Release checklist

- Recheck the GitHub namespace and PyPI project name immediately before release. A missing registry listing does not guarantee registration.
- After owner approval, rename the existing GitHub repository in place to retain its history. Update origin, links, badges and workflow references after the new URL resolves. Avoid reusing the old GitHub name.
- Build in a clean checkout, install the wheel in a fresh environment, and verify the command, hooks and reports. Configure publishing separately for the new distribution. Keep the old PyPI project intact and point users to the migration instructions.
