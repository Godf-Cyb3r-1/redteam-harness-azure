# ProofFrame MCP v0.2.0 — original-first PoC evidence

A local, Python-only MCP server for OpenCode and other stdio MCP clients. Original image pixels and byte-exact source artifacts are **mandatory** for strict PoC packaging. The earlier log-to-image rendering feature remains available for reference/illustration but **cannot be included in a strict PoC package**. No third-party screenshot or annotation MCP is used.

## Important: what counts as original evidence?

| Input | Actual screenshot? | Default PoC eligible? | How it works |
|---|---|---|---|
| Existing visible, non-minimized Windows HWND (may be covered) | **Yes, when Win32 PrintWindow succeeds** | Yes | `capture_poc(target_type="window")` or `capture_window` |
| Existing Chromium/Edge browser CDP tab | **Yes** | Yes | `capture_poc(target_type="browser")` or `capture_browser_tab` |
| Headless mitmdump `flows.jsonl` | **No window screenshot exists** | **Yes, as byte-exact original source evidence** | `capture_poc(target_type="mitmproxy_record")`, `extract_original_flow_record`, or `snapshot_original_source` |
| Existing HTTP/HAR/terminal source bytes | **No** | **Yes, as byte-exact original source evidence** | `snapshot_original_source` |
| Existing exported Burp/mitmweb screenshot | Already a PNG but not captured by this tool | Only by explicit opt-in | `import_external_screenshot` (lossless copy, provenance says **unverified**) |
| PNG rendered from logs/JSONL | **No — illustrative rendering** | **Never** | `render_proxy_flows`, `render_terminal_log` |
| Annotated actual screenshot | Derived copy of real screenshot | Yes, **with source screenshot included in the package** | `annotate_image` |
| Annotated rendered flow table | **No — still generated** | **Never** | `annotate_image`, provenance preserved |

**Headless limitation:** if `mitmdump` has no rendered GUI (your `HEADLESS_NO_WINDOW` case), there are **no original application pixels to screenshot**. This server will not open/raise/focus a new terminal, use desktop crops to mimic a background capture, or present a log visualization as a screenshot. Use native source HTTP evidence, or separately open a real proxy UI as part of your testing and capture that UI if you choose. Capturing a reopened UI must not be represented as a live view from a closed window.

**Windows note:** occluded window capture still uses `PrintWindow` and may return blank for Windows Terminal/GPU apps. Windows Graphics Capture (WGC) is **not implemented** in v0.2.0. Native Windows and live CDP screenshots **must be tested on your PC**; the packaged tests run in the current Linux environment and cannot prove Windows behavior.

## 17 MCP tools

- `capture_poc`: **preferred original-only entry point**. Select window, existing browser tab, byte-exact mitmproxy row, full source snapshot, or imported external screenshot. Never substitutes a rendered PNG after failure.
- `doctor`: capture backends, safety and evidence policy.
- `list_windows`, `capture_window`: enumerate real HWNDs and capture a non-minimized visible window through Win32 `PrintWindow`, without focusing it.
- `list_browser_tabs`, `capture_browser_tab`: capture existing Chrome/Edge tab pixels through pre-existing localhost CDP debugging endpoint.
- `extract_original_flow_record`: select a flow from the captured JSONL and export that line **byte for byte** (no JSON reserialization). SHA256 and offset recorded. This preserves the *serialized record bytes*, not necessarily raw on-the-wire HTTP bytes; completeness depends on what your original JSONL logger saved.
- `snapshot_original_source`: make byte-for-byte copy of existing `.jsonl/.json/.har/.txt/.http/.flow/.log` without changing headers/bodies.
- `import_external_screenshot`: byte-for-byte copy an existing PNG; labels its capture origin **unverified**.
- `render_terminal_log`, `render_proxy_flows`: **illustrative only**, explicitly labeled and never accepted by strict PoC packaging.
- `annotate_image`: draw rectangles, circles, colored arrows, callouts, highlights and redactions on a **separate** PNG. Inherits source provenance: annotating a generated image never converts it into an original capture.
- `compare_evidence`: side-by-side composite from existing images, with parent provenance.
- `verify_image`: basic PNG dimensions/content checks.
- `inspect_provenance`: audit local SHA256 sidecar and parent lineage, check PoC eligibility.
- `verify_evidence_package`: verify all ZIP image/raw-record hashes, sidecars and PoC classification without extracting files.
- `package_evidence`: `purpose="poc"` **by default**. Rejects missing/tampered provenance and any rendered image, including annotation derived from one. Requires **at least one original screenshot or byte-exact original source**. `purpose="reference"` explicitly permits illustrations.

## Privacy and proof integrity

- The **source screenshot, source flow, or terminal log is never edited**. Annotations are in separate files.
- Captures and extracted files are saved with `.proofframe.json` SHA256 provenance sidecars. PoC ZIPs include the sidecars and a `manifest.json` with file hashes, capture methods and classification.
- These are **local hashes and editable metadata**, not a cryptographic signature or independent forensic attestation. They help spot subsequent changes and prevent accidental misclassification but cannot guarantee that the observed server was vulnerable or that a screenshot came from an authenticated session.
- An original HTTP JSONL record can contain access tokens, cookies, mTLS details, PII and bodies. **Raw artifacts are unredacted**; sharing requires intentional `include_raw=true`. Redact a *separate reporting copy* when appropriate and preserve the original securely.
- You are responsible for testing only authorized systems and for verifying that evidence supports the written vulnerability finding.

## Upgrade existing Windows installation (v0.1 to v0.2)

Download **ProofFrame-MCP-v0.2.0.zip** and extract into `C:\Users\godf\mcp\` with overwrite. The ZIP contains the `proofframe-mcp` folder; the name remains the same as v0.1 so your existing MCP server path can continue working.

Use PowerShell:

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\ProofFrame-MCP-v0.2.0.zip" -DestinationPath "$env:USERPROFILE\mcp" -Force
Set-Location "$env:USERPROFILE\mcp\proofframe-mcp"
$py = "$env:USERPROFILE\AppData\Local\Python\pythoncore-3.15-64\python.exe"
& $py -m pip install -r .\requirements.txt
& $py -m unittest discover -s .\tests -v
& $py .\install.py --upgrade
# Restart OpenCode after successful tests/config update
opencode mcp list
```

`install.py --upgrade` is idempotent and preserves all other MCP servers. It overwrites **only** an entry named `proofframe` if the old entry is a recognizable ProofFrame installation. It backs up the JSON config before a change. If your config uses JSONC comments, the installer refuses to rewrite it automatically.

An alternative helper is `install_windows.ps1`; it looks for Python on PATH and in your local Python installation. No system-wide PATH change or Node.js installation is required. Pillow is the sole pip dependency.

### Manual OpenCode config (only if needed)

Merge, don't replace your existing MCP config:

```json
{
  "mcp": {
    "servers": {
      "proofframe": {
        "type": "local",
        "protocol": "legacy",
        "cwd": "C:\\Users\\godf\\mcp\\proofframe-mcp",
        "command": [
          "C:\\Users\\godf\\AppData\\Local\\Python\\pythoncore-3.15-64\\python.exe",
          "C:\\Users\\godf\\mcp\\proofframe-mcp\\server.py"
        ]
      }
    }
  }
}
```

## Original-only PoC workflow examples

### A. Existing real browser or background GUI window

1. Call `list_windows` and identify exact existing HWND and visible/non-minimized state (or `list_browser_tabs` for an already running CDP browser).
2. Call `capture_poc` with `target_type="window"`, `hwnd=<actual HWND>` (or `target_type="browser"`, `target_id=...`, `port=9222`).
3. If successful, the output has `source_type="native_printwindow"` or `"browser_native_cdp"`, SHA256 sidecar and `poc_primary=true`.
4. Call `annotate_image`, preserving the original PNG. Include **both** in `package_evidence(purpose="poc",files=[...])`.
5. If it fails, do **not** generate a replacement screenshot. Collect genuine raw HTTP evidence instead.

### B. Your headless mitmdump `flows.jsonl`

Call `capture_poc`:

```json
{
  "target_type":"mitmproxy_record",
  "file_path":"C:\\path\\to\\flows.jsonl",
  "host_filter":"beh.training.tcsapps.com",
  "path_filter":"/api/departments/hr/employees",
  "status_filter":"200",
  "focus_index":-1
}
```

The resulting `.jsonl` contains the **identical original byte sequence** for that captured record. If your source JSONL lacks request or response bodies, ProofFrame does not invent them. Include this file in a strict PoC ZIP using `include_raw=true`. Alternatively, use `snapshot_original_source` to preserve the entire source file as captured; note that the live logger can append to it, so ProofFrame checks whether its hash changed while copying and aborts on mismatch.

### C. Externally captured real Burp screenshot

```json
{"file_path":"C:\\path\\to\\burp_repeater.png","application":"Burp Suite"}
```

Call `import_external_screenshot`. The original PNG bytes are copied unchanged, but ProofFrame did not witness its capture and cannot assert authenticity. If you want it in a strict PoC ZIP, use `allow_imported_external=true`; its unverified origin remains stated in the manifest.

### D. Reference-only visualization (never PoC primary)

Call `render_proxy_flows` or `render_terminal_log`. The resulting PNG says `RENDERED FROM ...`; `inspect_provenance` returns `poc_eligible=false`. Pack these separately with `package_evidence(purpose="reference")`. The tool rejects inserting the generated image into a PoC ZIP even if it has been annotated.

## Automated acceptance test instruction for OpenCode

> Use only the local `proofframe` MCP. For vulnerability PoC/evidence tasks, use `capture_poc` and `package_evidence` with `purpose=poc`. Prefer native browser/window screenshot and exact original HTTP request/response evidence. Do not use `render_proxy_flows` or `render_terminal_log` for PoC screenshots; these are reference illustrations only. Do not open, focus, unminimize, or recreate a console window to capture it. If there is no real GUI, return `HEADLESS_NO_WINDOW` and preserve byte-exact original `flows.jsonl` records and hashes instead. Annotate only copies, preserve originals, verify hashes and include both original screenshot (if any) and relevant native raw HTTP records. Never claim a generated image is an actual captured screenshot.

## Tests / files

```powershell
& $py -m unittest discover -s tests -v
```

The suite checks MCP protocol/stdio, illustration rejection from PoCs, derivation classification, lossless record/source copying, tamper rejection, imported external opt-in, packaging and config upgrade safety. Native Windows capture/Chromium integration are not proven by these Linux tests.

`examples/run_demo.py` creates synthetic **REFERENCE ONLY** illustrations; it is intentionally **not** a PoC demonstration.

Architecture:

```text
OpenCode ── stdio MCP ── ProofFrame server
                          ├─ capture_poc (original-only router)
                          ├─ Win32 PrintWindow → real PNG or explicit failure
                          ├─ Chrome/Edge CDP → real PNG or explicit failure
                          ├─ JSONL/HAR/log source → byte-exact record/file copy
                          ├─ External PNG → byte-exact import (unverified origin)
                          ├─ Annotation → new PNG + inherited provenance
                          ├─ Optional illustration renderer (never PoC)
                          └─ strict PoC ZIP + provenance sidecars + SHA256
```
