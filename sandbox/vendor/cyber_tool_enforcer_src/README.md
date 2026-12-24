# Cybersecurity Tool Enforcer

A local [Model Context Protocol](https://modelcontextprotocol.io) server that
acts as the tool-selection authority for security work. Instead of guessing a
tool or assembling an ad-hoc shell pipeline, an agent asks this server which
tool fits the task, checks whether it is installed, gets an install plan for the
current machine, installs it, and verifies the result.

The catalogue is seeded from
[awesome-cybersecurity-tools](https://github.com/eudk/awesome-cybersecurity-tools#recon--asset-discovery)
and enriched with purpose, capabilities, use cases, requirements, install
methods and verification for the recon/core and other high-value tools.

## Tools

| Tool | Purpose |
| --- | --- |
| `environment_info` | OS, distro, package managers, runtimes, root/sudo availability |
| `list_categories` | Browse the catalogue categories |
| `list_tools` / `search_tools` | Keyword search across the catalogue |
| `recommend_tool` | Pick the best tool for a natural-language security task |
| `get_tool` | Full record plus environment fit |
| `compare_tools` | Side-by-side comparison |
| `check_installed` / `verify_install` | Binary and version-probe verification |
| `install_plan` | Environment-specific command or guide (no execution) |
| `install_tool` | Dry-run by default; executes argv without a shell when asked |
| `catalogue_stats` | Size, category counts and provenance |

## Install

```bash
uv tool install /home/godfather/godfather_cyb3r/cybersecurity-tool-enforcer
```

Register it in `~/.config/opencode/opencode.jsonc`:

```jsonc
{
  "mcp": {
    "servers": {
      "cybersecurity-tool-enforcer": {
        "type": "local",
        "command": ["/home/godfather/.local/bin/cyber-tool-enforcer-mcp"],
        "enabled": true
      }
    }
  }
}
```

Then restart the OpenCode service so the config is reloaded:

```bash
opencode service restart
opencode mcp list
```

## CLI

```bash
cyber-tool-enforcer env
cyber-tool-enforcer recommend "enumerate subdomains for a domain"
cyber-tool-enforcer check subfinder
cyber-tool-enforcer plan subfinder
cyber-tool-enforcer install subfinder            # dry run
cyber-tool-enforcer install subfinder --execute  # actually install
```

## Self-test

The reproducible end-to-end check spawns the installed server over stdio and
walks recommend → check → plan → dry-run install → verify, plus compare and
search:

```bash
~/.local/share/uv/tools/cyber-tool-enforcer/bin/python scripts/self_test.py
# Also perform a real install (choose a tool with a runnable method):
~/.local/share/uv/tools/cyber-tool-enforcer/bin/python scripts/self_test.py --install httpie
```

It exits non-zero on any failed assertion and prints a JSON summary on success.
The `--install` mode asserts `executed`, `ok` and `verification.verified` for a
genuine, non-dry-run install.
Unit tests:

```bash
uv run --python 3.12 --extra dev pytest
```

## Safety

- `install_tool` defaults to `dry_run=true`.
- Commands are executed as argv, never through a shell.
- Verification accepts an exit-code-0 probe plus optional `contains` or `regex`
  matching, so a version string like `3.2.4` can be validated without a brittle
  literal match.
- Privileged methods need `allow_root=true` and passwordless `sudo`; otherwise
  the exact manual command is returned for the operator to run.
- Only use these tools on systems you own or are explicitly authorized to test.

## Regenerate the catalogue

```bash
python3 scripts/build_catalogue.py
```

This rewrites `src/cyber_tool_enforcer/data/tools.json` (the packaged runtime
source of truth) and `data/tools.json` (provenance copy).
