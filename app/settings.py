"""Settings management for the standalone RedTeam Harness.

All mutations are validated with the same Pydantic models the loader uses, written
atomically to ``config.yaml`` and applied in place so the API and engine see changes
immediately. Write-only secrets (the LLM API key) go to a ``secrets/`` file with mode 600
and are never echoed back by the API.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any, Callable

import yaml

from .config import (
    AppConfig,
    ConfigError,
    EngineConfig,
    LLMConfig,
    TargetConfig,
    extract_target_values,
    infer_target_kind,
    load_config,
    normalize_target_value,
    suggest_target_id,
)


class SettingsError(Exception):
    """Raised for invalid or unsupported settings mutations."""


def _atomic_write(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(tmp, path)
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def apply_config_in_place(target: AppConfig, new_cfg: AppConfig) -> None:
    """Replace fields on the shared config object so every closure sees the new settings."""
    for name in type(new_cfg).model_fields:
        object.__setattr__(target, name, getattr(new_cfg, name))
    target._base_dir = new_cfg._base_dir
    target._source_path = new_cfg._source_path


class SettingsManager:
    def __init__(self, config: AppConfig, on_change: Callable[[], None] | None = None):
        self.config = config
        self.base_dir = config.base_dir
        self.path: Path = (config.source_path or (self.base_dir / "config.yaml")).resolve()
        self.on_change = on_change
        self._lock = threading.RLock()
        self._mtime_ns: int | None = self._stat_mtime()

    # ------------------------------------------------------------------ file helpers
    def _stat_mtime(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    def _candidate(self) -> AppConfig:
        cfg = AppConfig.model_validate(self.config.model_dump(mode="json"))
        cfg._base_dir = self.base_dir
        cfg._source_path = self.path
        return cfg

    def _save(self, candidate: AppConfig) -> AppConfig:
        data = candidate.model_dump(mode="json")
        text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        _atomic_write(self.path, text)
        # Reload from disk so the applied state is exactly what a restart would load.
        reloaded = load_config(self.path)
        apply_config_in_place(self.config, reloaded)
        self._mtime_ns = self._stat_mtime()
        if self.on_change:
            try:
                self.on_change()
            except Exception:
                pass
        return self.config

    def maybe_reload(self) -> bool:
        """Reload config.yaml when it changed on disk (hand edits / another process)."""
        with self._lock:
            m = self._stat_mtime()
            if m is None or m == self._mtime_ns:
                return False
            try:
                new_cfg = load_config(self.path)
            except Exception:
                return False
            apply_config_in_place(self.config, new_cfg)
            self._mtime_ns = m
            if self.on_change:
                try:
                    self.on_change()
                except Exception:
                    pass
            return True

    # ------------------------------------------------------------------ targets
    def upsert_target(self, payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if not isinstance(payload, dict):
            raise SettingsError("Target payload must be a JSON object.")
        with self._lock:
            data = dict(payload)
            if "value" in data and "url" not in data:
                data["url"] = data.pop("value")
            cfg = self._candidate()
            if not str(data.get("id") or "").strip():
                raw_value = str(data.get("url") or "").strip()
                kind = str(data.get("kind") or "auto").strip().lower()
                if kind in ("", "auto"):
                    try:
                        kind = infer_target_kind(raw_value)
                    except ValueError as exc:
                        raise SettingsError(str(exc)) from exc
                base_id = suggest_target_id(raw_value)
                candidate = base_id
                used = {t.id for t in cfg.targets}
                n = 2
                while candidate in used:
                    candidate = f"{base_id[:58]}-{n}"
                    n += 1
                data["id"] = candidate
            target = TargetConfig.model_validate(data)  # pydantic.ValidationError bubbles up
            idx = next((i for i, t in enumerate(cfg.targets) if t.id == target.id), None)
            created = idx is None
            if created:
                cfg.targets.append(target)
            else:
                cfg.targets[idx] = target  # type: ignore[index]
            saved = self._save(cfg)
            saved_target = saved.target(target.id)
            assert saved_target is not None
            return saved_target.public_dict(), created

    def upsert_target_batch(self, payload: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int]:
        """Atomically add/update multiple mixed target specs in one request."""
        if not isinstance(payload, dict):
            raise SettingsError("Batch target payload must be a JSON object.")
        raw_items = payload.get("targets")
        if not isinstance(raw_items, list) or not raw_items:
            raise SettingsError("targets must be a non-empty array of target values or objects.")
        if len(raw_items) > 200:
            raise SettingsError("A batch can contain at most 200 targets.")
        expanded_items: list[Any] = []
        for raw in raw_items:
            if isinstance(raw, str):
                extracted = extract_target_values(raw)
                if extracted:
                    expanded_items.extend(extracted)
                else:
                    expanded_items.append(raw)
            else:
                expanded_items.append(raw)
        if len(expanded_items) > 200:
            raise SettingsError("A batch can contain at most 200 targets.")
        raw_items = expanded_items
        defaults: dict[str, Any] = {}
        for key in ("description", "tags", "program"):
            if key in payload:
                defaults[key] = payload[key]
        with self._lock:
            cfg = self._candidate()
            used_ids = {t.id for t in cfg.targets}
            prepared: list[tuple[TargetConfig, bool]] = []
            for i, raw in enumerate(raw_items, start=1):
                if isinstance(raw, str):
                    value = raw.strip()
                    if not value:
                        continue
                    try:
                        kind = infer_target_kind(value)
                        base_id = suggest_target_id(value)
                    except ValueError as exc:
                        raise SettingsError(f"target #{i}: {exc}") from exc
                    candidate = base_id
                    n = 2
                    while candidate in used_ids:
                        candidate = f"{base_id[:58]}-{n}"
                        n += 1
                    data = {"id": candidate, "kind": kind, "url": value, **defaults}
                elif isinstance(raw, dict):
                    data = {**defaults, **raw}
                    if "value" in data and "url" not in data:
                        data["url"] = data.pop("value")
                    value = str(data.get("url") or "").strip()
                    if not value:
                        raise SettingsError(f"target #{i} is missing a target value.")
                    if not str(data.get("id") or "").strip():
                        kind_guess = str(data.get("kind") or "auto").strip().lower()
                        if kind_guess in ("", "auto"):
                            try:
                                kind_guess = infer_target_kind(value)
                            except ValueError as exc:
                                raise SettingsError(f"target #{i}: {exc}") from exc
                        base_id = suggest_target_id(value)
                        candidate = base_id
                        n = 2
                        while candidate in used_ids:
                            candidate = f"{base_id[:58]}-{n}"
                            n += 1
                        data["id"] = candidate
                else:
                    raise SettingsError(f"target #{i} must be a string or object.")
                target = TargetConfig.model_validate(data)  # ValidationError bubbles up
                idx = next((j for j, t in enumerate(cfg.targets) if t.id == target.id), None)
                if idx is None:
                    cfg.targets.append(target)
                    prepared.append((target, True))
                else:
                    cfg.targets[idx] = target
                    prepared.append((target, False))
                used_ids.add(target.id)
            if not prepared:
                raise SettingsError("No non-empty target values were supplied.")
            saved = self._save(cfg)
            results: list[dict[str, Any]] = []
            created_count = 0
            updated_count = 0
            for target, was_created in prepared:
                saved_target = saved.target(target.id)
                assert saved_target is not None
                results.append({"target": saved_target.public_dict(), "created": was_created})
                if was_created:
                    created_count += 1
                else:
                    updated_count += 1
            return results, created_count, updated_count

    def ensure_targets_from_text(self, text: str, *,
                                 description: str = "Added from run input",
                                 tags: list[str] | None = None,
                                 program: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Extract and ensure targets mentioned in a combined run input.

        Returns (matched_targets, created_targets) in input order. Existing targets
        with the same kind and normalized value are reused without modification.
        """
        return self.ensure_targets(
            extract_target_values(text), description=description, tags=tags, program=program,
        )

    def ensure_targets(self, values: list[str], *,
                       description: str = "Added from run input",
                       tags: list[str] | None = None,
                       program: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Ensure normalized target values exist, reusing equal targets and adding new ones."""
        prepared_values: list[tuple[str, str]] = []
        for raw in values or []:
            value = str(raw or "").strip()
            if not value:
                continue
            try:
                kind = infer_target_kind(value)
                normalized = normalize_target_value(value, kind)
            except ValueError:
                continue
            prepared_values.append((kind, normalized))
        if not prepared_values:
            return [], []
        with self._lock:
            cfg = self._candidate()
            existing_by_key = {(t.kind, t.url): t for t in cfg.targets}
            used_ids = {t.id for t in cfg.targets}
            selected_ids: list[str] = []
            created_ids: list[str] = []
            for kind, normalized in prepared_values:
                key = (kind, normalized)
                existing = existing_by_key.get(key)
                if existing is None:
                    base_id = suggest_target_id(normalized)
                    candidate = base_id
                    n = 2
                    while candidate in used_ids:
                        candidate = f"{base_id[:58]}-{n}"
                        n += 1
                    data: dict[str, Any] = {
                        "id": candidate, "kind": kind, "url": normalized,
                        "description": description,
                    }
                    if tags:
                        data["tags"] = list(tags)
                    if program:
                        data["program"] = program
                    target = TargetConfig.model_validate(data)
                    cfg.targets.append(target)
                    used_ids.add(candidate)
                    existing_by_key[key] = target
                    created_ids.append(candidate)
                    existing = target
                if existing.id not in selected_ids:
                    selected_ids.append(existing.id)
            saved = self._save(cfg) if created_ids else self.config
            matched = [saved.target(tid).public_dict() for tid in selected_ids if saved.target(tid)]
            created = [saved.target(tid).public_dict() for tid in created_ids if saved.target(tid)]
            return matched, created

    def delete_target(self, target_id: str) -> bool:
        with self._lock:
            cfg = self._candidate()
            before = len(cfg.targets)
            cfg.targets = [t for t in cfg.targets if t.id != target_id]
            if len(cfg.targets) == before:
                return False
            self._save(cfg)
            return True

    # ------------------------------------------------------------------ engine
    def update_engine(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise SettingsError("Engine payload must be a JSON object.")
        with self._lock:
            cfg = self._candidate()
            merged = {**cfg.engine.model_dump(mode="json"), **payload}
            engine = EngineConfig.model_validate(merged)
            cfg.engine = engine
            saved = self._save(cfg)
            return saved.engine.model_dump()

    # ------------------------------------------------------------------ LLM
    def _write_api_key(self, api_key_file: str, value: str) -> Path:
        rel = str(api_key_file or "secrets/llm.key").strip() or "secrets/llm.key"
        if any(ch in rel for ch in ("\n", "\r", "\x00")):
            raise SettingsError("apiKeyFile contains invalid characters.")
        path = Path(rel).expanduser()
        if not path.is_absolute():
            if ".." in path.parts:
                raise SettingsError("apiKeyFile must stay inside the harness folder.")
            path = (self.base_dir / path).resolve()
        else:
            path = path.resolve()
        clean = value.strip()
        if any(ord(ch) < 32 for ch in clean):
            raise SettingsError("API key contains control characters.")
        _atomic_write(path, clean + "\n", mode=0o600)
        return path

    def update_llm(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise SettingsError("LLM payload must be a JSON object.")
        allowed = set(LLMConfig.model_fields.keys())
        unknown = sorted(set(payload.keys()) - allowed - {"apiKey", "clearApiKey"})
        if unknown:
            raise SettingsError(f"Unknown LLM field(s): {', '.join(unknown)}")
        with self._lock:
            cfg = self._candidate()
            data = {k: v for k, v in payload.items() if k in allowed and v is not None}
            llm = LLMConfig.model_validate({**cfg.llm.model_dump(mode="json"), **data})
            new_key = payload.get("apiKey")
            clear_key = bool(payload.get("clearApiKey"))
            if new_key is not None and str(new_key).strip():
                self._write_api_key(llm.apiKeyFile, str(new_key))
                clear_key = False
            elif clear_key and llm.apiKeyFile:
                key_path = Path(llm.apiKeyFile).expanduser()
                if not key_path.is_absolute():
                    key_path = (self.base_dir / key_path).resolve()
                try:
                    if key_path.is_file():
                        key_path.unlink()
                except OSError as exc:
                    raise SettingsError(f"Could not remove API key file: {exc}") from exc
            cfg.llm = llm
            saved = self._save(cfg)
            return saved.llm_public()


__all__ = ["SettingsManager", "SettingsError", "apply_config_in_place", "ConfigError"]
