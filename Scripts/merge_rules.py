#!/usr/bin/env python3
"""Build Surge subscriptions only after all inputs and outputs pass validation."""

import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "PROCESS-NAME",
    "URL-REGEX", "RULE-SET", "USER-AGENT",
}


def fetch_url(url):
    # One initial attempt and three retries. Never publish a partial response.
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                if response.status != 200 or response.headers.get_content_type() == "text/html":
                    raise ValueError(f"unexpected response: {response.status} ({url})")
                data = response.read()
                charset = response.headers.get_content_charset() or "utf-8"
                return data.decode(charset)
        except (OSError, HTTPException) as exc:
            if attempt == 3:
                raise RuntimeError(f"download failed: {url}: {exc}") from exc
            print(f"[WARN] {url}: {exc}; retry {attempt + 1}/3", file=sys.stderr)
            time.sleep(2 ** attempt)


def normalize(line, normalize_ws):
    return re.sub(r"\s+", " ", line).strip() if normalize_ws else line.strip()


def rule_type(line):
    kind, _, value = line.partition(",")
    if kind.strip() not in RULE_TYPES or not value.partition(",")[0].strip():
        raise ValueError(f"invalid or unsupported rule: {line[:120]!r}")
    return kind.strip()


def exclusions(items, normalize_ws):
    if not isinstance(items, list) or not all(isinstance(s, str) for s in items):
        raise ValueError("exclude must be a list of full rule strings")
    result = {normalize(item, normalize_ws) for item in items}
    for line in result:
        rule_type(line)
    return result


def source_rules(text, src, normalize_ws):
    allowed = src.get("allow_types", [])
    if not isinstance(allowed, list) or any(t not in RULE_TYPES for t in allowed):
        raise ValueError(f"invalid allow_types: {allowed!r}")
    rules = []
    for raw in text.lstrip("\ufeff").splitlines():
        if not raw.strip() or raw.lstrip().startswith(("#", "//", ";")):
            continue
        if src.get("trim_inline_comments"):
            raw = re.sub(r"\s+#.*$", "", raw)
        line = normalize(raw, normalize_ws)
        kind = rule_type(line)
        if not allowed or kind in allowed:
            rules.append(line)
    if not rules:
        raise ValueError("source returned no usable rules")
    return rules


def merge(root, cfg):
    sources = cfg.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("sources must be a non-empty list")
    options = cfg.get("options", {})
    normalize_ws = options.get("normalize_whitespace", True)
    merged = {}
    for src in sources:
        label = src.get("label")
        if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", label):
            raise ValueError(f"invalid label: {label!r}")
        if bool(src.get("url")) == bool(src.get("path")):
            raise ValueError(f"{label}: specify exactly one url or path")
        merged.setdefault(label, [])

    by_label = cfg.get("exclude", {})
    if not isinstance(by_label, dict) or set(by_label) - merged.keys():
        raise ValueError("exclude must map existing labels to lists of rules")
    blocked = {k: exclusions(v, normalize_ws) for k, v in by_label.items()}
    for src in sources:
        label = src["label"]
        origin = src.get("url") or src["path"]
        excluded = blocked.get(label, set()) | exclusions(src.get("exclude", []), normalize_ws)
        try:
            text = fetch_url(origin) if src.get("url") else (root / origin).read_text(encoding="utf-8")
            rules = source_rules(text, src, normalize_ws)
        except (OSError, ValueError, LookupError) as exc:
            raise ValueError(f"{label} ({origin}): {exc}") from exc
        kept = [rule for rule in rules if rule not in excluded]
        merged[label].extend(kept)
        print(f"[INFO] {label} <= {origin}: {len(rules)} rules, excluded {len(rules) - len(kept)}")

    for label, rules in merged.items():
        if options.get("deduplicate", True):
            rules = list(dict.fromkeys(rules))
        merged[label] = sorted(rules) if options.get("sort", False) else rules
    return merged


def publish(directory, merged, options):
    limit = options.get("max_drop_percent", 20)
    if type(limit) not in (int, float) or not 0 <= limit <= 100:
        raise ValueError("max_drop_percent must be between 0 and 100")
    changes = {}
    for label, rules in merged.items():
        path = directory / f"{label}.list"
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        previous = [s for s in old.splitlines() if s.strip() and not s.startswith("#")]
        before, after = len(previous), len(rules)
        if not after or (before - after) * 100 > limit * before:
            raise ValueError(f"{label}: {before} -> {after} rules, empty or drop exceeds {limit}%")
        if previous == rules:
            print(f"[INFO] {label}: unchanged ({after})")
            continue
        stamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        changes[path] = (
            f"# label: {label}\n# count: {after}\n# build: merge_rules.py\n"
            f"# generated: {stamp}\n" + "\n".join(rules) + "\n"
        )
        print(f"[INFO] {label}: {before} -> {after} rules")

    # Validate the entire batch before staging files on the destination filesystem.
    directory.mkdir(parents=True, exist_ok=True)
    if changes:
        with TemporaryDirectory(dir=directory) as staging:
            for path, content in changes.items():
                (Path(staging) / path.name).write_text(content, encoding="utf-8", newline="\n")
            for path in changes:
                (Path(staging) / path.name).replace(path)
    if options.get("delete_orphan_outputs") is True:
        for path in directory.glob("*.list"):
            if path.stem not in merged:
                path.unlink()
                print(f"[INFO] removed orphan output: {path}")


def main(root=ROOT):
    cfg = yaml.safe_load((root / "Config/rule-sources.yaml").read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or not isinstance(cfg.get("options", {}), dict):
        raise ValueError("invalid configuration")
    publish(root / "Rule", merge(root, cfg), cfg.get("options", {}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
