"""Evidence provenance ledger. Hash-verified audit metadata, not a cryptographic signature.

Strict packaging never promotes rendered log images to original PoC screenshots.
Sidecars are plain JSON and remain independently editable; hashes detect accidental
post-capture changes but cannot attest remote truth or defend against a local adversary.
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

SCHEMA = 'proofframe.provenance.v1'
SIDECAR_SUFFIX = '.proofframe.json'
PRIMARY_KINDS = {'native_screenshot', 'verbatim_raw_source', 'verbatim_raw_record'}
DERIVED_KINDS = {'annotated_image', 'comparison_composite'}
GENERATED_KINDS = {'rendered_terminal_log', 'rendered_mitmproxy_flows'}
EXTERNAL_KINDS = {'imported_external_screenshot'}
KNOWN_KINDS = PRIMARY_KINDS | DERIVED_KINDS | GENERATED_KINDS | EXTERNAL_KINDS


def sidecar_path(path: str | Path) -> Path:
    p = Path(path).expanduser().resolve()
    return p.with_name(p.name + SIDECAR_SUFFIX)


def record(path: str | Path, kind: str, method: str, *, parents=None, details=None):
    """Create immutable-by-convention SHA256 metadata for a newly created artifact."""
    import evidence
    if kind not in KNOWN_KINDS:
        raise ValueError('Unknown provenance kind: '+str(kind))
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)
    target = sidecar_path(p)
    if target.exists():
        raise ValueError(f'Refusing to overwrite provenance sidecar: {target}')
    refs = []
    for parent in parents or []:
        q = Path(parent).expanduser().resolve()
        if not q.is_file():
            raise FileNotFoundError(q)
        refs.append({'path':str(q), 'sha256':evidence.sha256(q)})
    result = {
        'schema': SCHEMA,
        'kind': kind,
        'method': str(method),
        'artifact': {'path':str(p), 'sha256':evidence.sha256(p), 'bytes':p.stat().st_size},
        'created_utc':evidence.now_utc(),
        'parents':refs,
        'details':details or {},
        'disclaimer':'Local hash audit, NOT a signed forensic attestation. Never represents a rendered image as a native screenshot.'
    }
    # Explicit exclusive creation avoids accidentally overwriting audit trails.
    with target.open('x', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
        f.write('\n')
    return str(target)


def inspect(path: str | Path, *, _seen=None, _depth=0) -> dict[str, Any]:
    """Verify content hashes and lineage; return true only for genuine capture/raw lineage."""
    import evidence
    p = Path(path).expanduser().resolve()
    result = {'path':str(p), 'sidecar':str(sidecar_path(p)), 'tracked':False,
              'integrity_ok':False, 'primary_original':False,
              'poc_eligible':False, 'eligible_with_external_opt_in':False, 'requires_external_opt_in':False,
              'kind':'untracked', 'warnings':[]}
    if not p.is_file():
        result['warnings'].append('Artifact not found')
        return result
    if _depth > 12:
        result['warnings'].append('Provenance depth limit reached')
        return result
    _seen = _seen or set()
    if str(p) in _seen:
        result['warnings'].append('Circular provenance reference')
        return result
    _seen = _seen | {str(p)}
    sp = sidecar_path(p)
    if not sp.is_file():
        result['warnings'].append('Untracked source. This file may be real, but capture origin cannot be checked by ProofFrame.')
        return result
    try:
        data = json.loads(sp.read_text(encoding='utf-8'))
        if data.get('schema') != SCHEMA or data.get('kind') not in KNOWN_KINDS:
            raise ValueError('Malformed or unknown provenance schema/kind')
        artifact = data.get('artifact') or {}
        if artifact.get('path') != str(p) or artifact.get('sha256') != evidence.sha256(p):
            raise ValueError('Artifact path/hash mismatch (content or provenance altered)')
        if artifact.get('bytes') != p.stat().st_size:
            raise ValueError('Artifact byte count mismatch')
        result['tracked'] = True
        result['kind'] = data['kind']
        result['method'] = data.get('method')
        result['sha256'] = artifact['sha256']
        result['created_utc'] = data.get('created_utc')
        result['details'] = data.get('details', {})
        parents = data.get('parents', [])
        if not isinstance(parents, list):
            raise ValueError('Parent list invalid')
        parent_results = []
        for parent in parents:
            q = Path(parent['path']).expanduser().resolve()
            if not q.is_file() or evidence.sha256(q) != parent['sha256']:
                raise ValueError('Parent source missing or changed: '+str(q))
            parent_info = inspect(q, _seen=_seen, _depth=_depth+1)
            parent_results.append(parent_info)
            if not parent_info['integrity_ok']:
                raise ValueError('Parent provenance invalid: '+str(q))
        result['parents'] = [{'path':r['path'], 'kind':r['kind'],
                              'poc_eligible':r['poc_eligible']} for r in parent_results]
        kind = data['kind']
        if kind in PRIMARY_KINDS and parents:
            raise ValueError('Primary original cannot claim a derived parent')
        if kind in DERIVED_KINDS and not parents:
            raise ValueError('Derived artifact has no recorded parents')
        result['integrity_ok'] = True
        result['primary_original'] = kind in PRIMARY_KINDS
        if kind in PRIMARY_KINDS:
            result['poc_eligible'] = True
            result['eligible_with_external_opt_in'] = True
        elif kind == 'annotated_image':
            result['poc_eligible'] = len(parent_results)==1 and parent_results[0]['poc_eligible']
            result['eligible_with_external_opt_in'] = len(parent_results)==1 and parent_results[0]['eligible_with_external_opt_in']
        elif kind == 'comparison_composite':
            result['poc_eligible'] = len(parent_results)==2 and all(r['poc_eligible'] for r in parent_results)
            result['eligible_with_external_opt_in'] = len(parent_results)==2 and all(r['eligible_with_external_opt_in'] for r in parent_results)
        elif kind in EXTERNAL_KINDS:
            result['requires_external_opt_in'] = True
            result['eligible_with_external_opt_in'] = True
            result['warnings'].append('Externally supplied image: screenshot origin cannot be independently verified.')
        elif kind in GENERATED_KINDS:
            result['warnings'].append('Illustrative rendering only. NOT a native screenshot or primary PoC evidence.')
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        result['integrity_ok'] = False
        result['poc_eligible'] = False
        result['primary_original'] = False
        result['eligible_with_external_opt_in'] = False
        result['warnings'].append(str(exc))
    return result
