# sqlmap Advanced Usage (Reference)

Reference notes for driving `sqlmap` during an **authorized** assessment: which
options matter, how to keep traffic bounded, and how to read results without
over-claiming. This describes configuration and workflow, not exploit payloads.

> Authorized targets only. sqlmap can be loud and destabilising if misused. Agree
> a request rate and a testing window first, prefer a staging clone, and stop if
> the target degrades. Never point it at a host you do not have written
> permission to test.

## Useful options

| Option | Purpose |
| :--- | :--- |
| `-u URL` / `-r request.txt` | Target a URL or a saved raw request (best for auth + headers). |
| `--cookie` / `--headers` | Supply session context without embedding it in the URL. |
| `-p param` | Restrict testing to a named parameter; avoids scanning everything. |
| `--level` / `--risk` | Keep low (1-2) to stay gentle; raise only with explicit approval. |
| `--technique=BEUSTQ` | Narrow the detection techniques you actually need. |
| `--batch` | Non-interactive; pair with `--answers` for deterministic runs. |
| `--threads=1 --delay` | Throttle and serialise requests. |
| `--time-sec` / `--time-based` limits | Keep timing tests short and repeatable. |
| `--output-dir` | Keep artifacts in the engagement folder for redaction. |
| `--flush-session` | Start clean when a previous run corrupted the state file. |

## A bounded workflow

1. Save one authenticated request to a file and target it with `-r`.
2. Confirm the parameter is reachable and establish a baseline response.
3. Test a single parameter with low level/risk and minimal techniques.
4. Confirm a finding with a paired true/false differential, not a single run.
5. Capture the exact request and response for the report; redact tokens.

## Reading results honestly

- A "parameter appears to be injectable" line is a **lead**, not a finding.
  Reproduce it manually before reporting.
- Timing results are noisy; repeat and compare against a baseline.
- A block or `403` may be the WAF, not proof of absence; note it as a limitation.

## Tamper and encoding

See [tamper-reference.md](tamper-reference.md) for script categories. Use the
fewest tamper scripts that restore normal parsing, and document which you used.

## Ethics and scope

- One proof is enough; do not dump tables of real-user data.
- Keep `--risk`/`--level` low unless the program explicitly allows more.
- Record every command you ran so the finding is reproducible.
