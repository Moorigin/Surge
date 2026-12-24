#!/usr/bin/env python3
"""Build Surge subscriptions only after all inputs and outputs pass validation."""

import re
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from html import escape
from http.client import HTTPException
from ipaddress import collapse_addresses, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
BADGE_REGIONS = {
    "Mainland_China": ("中国大陆", "#b45309"),
    "Hong_Kong": ("香港", "#be3455"),
    "Japan": ("日本", "#7953b4"),
    "United_States": ("美国", "#2563ac"),
}
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "PROCESS-NAME",
    "URL-REGEX", "RULE-SET", "USER-AGENT",
    "PROTOCOL", "DEST-PORT", "SRC-PORT", "IN-PORT", "SRC-IP", "DEVICE-NAME",
    "MAC-ADDRESS", "HOSTNAME-TYPE", "SUBNET", "CELLULAR-RADIO", "CELLULAR-CARRIER",
}
SECTION = re.compile(r"\[([^\]]+)\]\s*(?:(?:#|;|//).*)?$")
DOMAIN_NAME = re.compile(r"\.?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]*", re.I)
MATCH_FLAGS = {"no-resolve", "extended-matching", "include-children"}
PROFILE_FLAGS = MATCH_FLAGS | {"pre-matching"}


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


def conf_fields(line):
    """Split Surge fields without breaking quoted regexes or https:// URLs."""
    fields = []
    start = 0
    quote = None
    escaped = False
    for i, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'" and not line[start:i].strip():
            quote = char
        elif char == ",":
            fields.append(line[start:i].strip())
            start = i + 1
        elif i and line[i - 1].isspace() and line.startswith(("#", ";", "//"), i):
            line = line[:i]
            break
    fields.append(line[start:].strip())
    if quote or not all(fields):
        raise ValueError("unclosed quote or empty field")
    return fields


def conf_rules(lines, policies, sectioned):
    """Convert standalone conditions only. Never follow references from a profile."""
    active = not sectioned
    skipped = 0
    imported_policies = set()
    for number, line in enumerate(lines, 1):
        header = SECTION.fullmatch(line)
        if header:
            active = header[1].strip().lower() == "rule"
            continue
        if not active or not line or line.startswith(("#", ";", "//")):
            continue
        kind = line.partition(",")[0].strip().upper()
        if kind in {"FINAL", "RULE-SET", "DOMAIN-SET", "SCRIPT"}:
            skipped += 1
            continue
        try:
            fields = conf_fields(line)
            if not sectioned and len(fields) == 1 and DOMAIN_NAME.fullmatch(fields[0]):
                host = fields[0]
                fields = ["DOMAIN-SUFFIX" if host.startswith(".") else "DOMAIN", host.lstrip(".")]
            if len(fields) < 2 or fields[0].upper() not in RULE_TYPES:
                raise ValueError("invalid or unsupported rule")
            kind, value, *tail = fields
            policy = None
            if tail and tail[0].lower() not in PROFILE_FLAGS and "=" not in tail[0]:
                policy = tail.pop(0).strip("\"'")
            if policies and policy not in policies:
                continue
            if policy:
                imported_policies.add(policy)
            flags = []
            for item in tail:
                if item.lower() in MATCH_FLAGS:
                    flags.append(item.lower())
                elif item.lower() != "pre-matching" and "=" not in item:
                    raise ValueError("unexpected rule parameter")
            yield ",".join([kind.upper(), value, *flags])
        except ValueError as exc:
            raise ValueError(f"conf line {number}: {exc}") from exc
    if skipped:
        print(f"[INFO] skipped {skipped} profile-only rules or references")
    if not policies and len(imported_policies) > 1:
        print("[WARN] combining multiple policies; set policies to select a subset", file=sys.stderr)


def txt_rules(lines):
    """Convert one bare CIDR per line without broadening misaligned networks."""
    for number, line in enumerate(lines, 1):
        if not line or line.startswith(("#", ";", "//")):
            continue
        cidr = re.split(r"\s+(?:#|;|//)", line, maxsplit=1)[0]
        try:
            if not re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]+", cidr):
                raise ValueError("expected an address and prefix length")
            network = ip_network(cidr, strict=True)
        except ValueError as exc:
            raise ValueError(f"txt line {number}: invalid CIDR {cidr[:120]!r}: {exc}") from exc
        kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
        yield f"{kind},{network}"


def ip_rule_fields(line):
    """Read the match value and no-resolve flag before any inline comment."""
    comment = re.search(r"\s+(?:#|;|//)", line)
    end = comment.start() if comment else len(line)
    _, value, *flags = line[:end].split(",")
    return value.strip(), any(flag.strip().lower() == "no-resolve" for flag in flags), end


def set_no_resolve(line, enabled):
    """Apply the source setting without changing other flags or comments."""
    _, marked, end = ip_rule_fields(line)
    if marked == enabled:
        return line
    if enabled:
        return line[:end] + ",no-resolve" + line[end:]
    kind, value, *flags = line[:end].split(",")
    remaining = [flag for flag in flags if flag.strip().lower() != "no-resolve"]
    return ",".join([kind, value, *remaining]) + line[end:]


def source_rules(text, src, normalize_ws):
    no_resolve = src.get("no_resolve", False)
    if not isinstance(no_resolve, bool):
        raise ValueError("no_resolve must be true or false")
    allowed = src.get("allow_types", [])
    if not isinstance(allowed, list) or any(t not in RULE_TYPES for t in allowed):
        raise ValueError(f"invalid allow_types: {allowed!r}")
    fmt = src.get("format", "auto")
    if fmt not in ("auto", "list", "conf", "txt"):
        raise ValueError("format must be auto, list, conf or txt")
    lines = [s.strip() for s in text.lstrip("\ufeff").splitlines()]
    sectioned = any(SECTION.fullmatch(s) for s in lines)
    if fmt == "auto":
        path = urlsplit(src["url"]).path if src.get("url") else src.get("path", "")
        if path.lower().endswith(".txt"):
            fmt = "txt"
        elif sectioned or path.lower().endswith(".conf"):
            fmt = "conf"
        else:
            fmt = "list"
    policies = src.get("policies", [])
    if not isinstance(policies, list) or not all(isinstance(p, str) and p for p in policies):
        raise ValueError("policies must be a list of policy names")
    if fmt == "conf":
        lines = conf_rules(lines, policies, sectioned)
    elif policies:
        raise ValueError("policies requires a conf source")
    elif fmt == "txt":
        lines = txt_rules(lines)
    rules = []
    for raw in lines:
        if not raw or raw.startswith(("#", "//", ";")):
            continue
        if fmt == "list" and src.get("trim_inline_comments"):
            raw = re.sub(r"\s+#.*$", "", raw)
        line = normalize(raw, normalize_ws) if fmt == "list" else raw
        kind = rule_type(line)
        if not allowed or kind in allowed:
            if kind in {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}:
                line = set_no_resolve(line, no_resolve)
            rules.append(line)
    if not rules:
        raise ValueError("source returned no usable rules")
    return rules


def custom_rules(cfg, labels, normalize_ws):
    by_label = cfg.get("custom_rules", {})
    if not isinstance(by_label, dict) or set(by_label) - labels:
        raise ValueError("custom_rules must map existing labels to lists of rules")
    result = {}
    for label, items in by_label.items():
        if not isinstance(items, list):
            raise ValueError(f"custom_rules.{label} must be a list")
        result[label] = []
        for index, item in enumerate(items):
            try:
                if not isinstance(item, str) or item.splitlines() != [item]:
                    raise ValueError("expected a single rule string")
                fields = conf_fields(normalize(item, normalize_ws))
                if any(flag.lower() not in MATCH_FLAGS for flag in fields[2:]):
                    raise ValueError("expected a rule without a policy name")
                line = ",".join(fields)
                rule_type(line)
                result[label].append(line)
            except ValueError as exc:
                raise ValueError(f"custom_rules.{label}[{index}]: {exc}") from exc
    return result


def exclude_subnets(rules, exclusions):
    """Subtract regional CIDRs without removing the rest of a covering route."""
    groups = {"IP-CIDR": [], "IP-CIDR6": []}
    for line in exclusions:
        kind, _, address = line.partition(",")
        kind = kind.strip()
        if kind not in groups or "," in address:
            continue  # Flagged exclusions retain their exact-match semantics.
        network = ip_network(address.strip())
        if network.version != (4 if kind == "IP-CIDR" else 6):
            raise ValueError(f"wrong address family in exclusion: {line}")
        groups[kind].append(network)
    blocked = {kind: list(collapse_addresses(nets)) for kind, nets in groups.items()}
    for line in rules:
        kind = line.partition(",")[0].strip()
        if not blocked.get(kind):
            yield line
            continue
        address, _, _ = ip_rule_fields(line)
        network = ip_network(address)
        parts = [network]
        for subnet in blocked[kind]:
            if not subnet.overlaps(network):
                continue
            if network.subnet_of(subnet):
                parts = []
                break
            # Collapsed exclusions are disjoint, so only one part can contain this subnet.
            for i, part in enumerate(parts):
                if subnet.subnet_of(part):
                    parts[i:i + 1] = part.address_exclude(subnet)
                    break
        for part in sorted(parts):
            yield line if part == network else line.replace(address, str(part), 1)


def deduplicate_rules(rules):
    """Resolve equal matches, then drop covered domains and CIDRs in this region."""
    selected = {}
    networks = {}
    domains = {}
    suffixes = {}
    keywords = set()
    for line in rules:
        kind = line.partition(",")[0].strip()
        key, preferred = line, False
        if kind in {"IP-CIDR", "IP-CIDR6"}:
            address, preferred, _ = ip_rule_fields(line)
            try:
                network = ip_network(address)
            except ValueError:
                # Preserve exact-text matching for unrecognized upstream values.
                pass
            else:
                key = (kind, network)
                networks.setdefault((kind, network.version), set()).add(network)
        elif kind in {"GEOIP", "IP-ASN"}:
            value, preferred, _ = ip_rule_fields(line)
            if kind == "GEOIP":
                value = value.upper()
            elif value.isdecimal():
                value = value.lstrip("0") or "0"
            key = (kind, value)
        elif kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
            try:
                _, value, *flags = conf_fields(line)
            except ValueError:
                pass  # Keep unrecognized upstream lines for exact-text deduplication.
            else:
                flags = frozenset(flag.lower() for flag in flags)
                if kind == "DOMAIN-KEYWORD":
                    keywords.add((value.lower(), flags))  # Dots are literal, even at the end.
                else:
                    host = value.lower().removesuffix(".")
                    if re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host):
                        domains[line] = (kind, host, flags)
                        if kind == "DOMAIN-SUFFIX":
                            suffixes.setdefault(host, set()).add(flags)
        if key not in selected or (preferred and not selected[key][1]):
            selected[key] = (line, preferred)

    # Keywords match anywhere in the full name. Suffixes match complete labels.
    for line, (kind, host, flags) in domains.items():
        if any(word in host and flags <= word_flags for word, word_flags in keywords):
            del selected[line]
            continue
        if kind == "DOMAIN-SUFFIX":
            host = host.partition(".")[2]  # A suffix cannot cover itself.
        while host:
            if any(flags <= parent_flags for parent_flags in suffixes.get(host, ())):
                del selected[line]
                break
            host = host.partition(".")[2]

    # Network order puts a parent before all its children. Only delete keys
    # so surviving rules keep their original order, flags and comments.
    for (kind, _), group in networks.items():
        parent = None
        for network in sorted(group):
            if parent is not None and network.subnet_of(parent):
                del selected[kind, network]
            else:
                parent = network
    return [line for line, _ in selected.values()]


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
    subnet_labels = options.get("exclude_subnets", [])
    if not isinstance(subnet_labels, list) or any(
        not isinstance(label, str) or label not in merged for label in subnet_labels
    ):
        raise ValueError("exclude_subnets must be a list of existing labels")
    custom = custom_rules(cfg, merged.keys(), normalize_ws)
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
        if custom.get(label):
            excluded = blocked.get(label, set())
            kept = [rule for rule in custom[label] if rule not in excluded]
            rules.extend(kept)
            print(f"[INFO] {label} <= custom_rules: {len(kept)} rules kept")
        if label in subnet_labels:
            count = len(rules)
            rules = list(exclude_subnets(rules, blocked.get(label, set())))
            print(f"[INFO] {label} after subnet exclusions: {count} -> {len(rules)} rules")
        if options.get("deduplicate", True):
            rules = deduplicate_rules(rules)
        merged[label] = sorted(rules) if options.get("sort", False) else rules
    return merged


def publish(directory, merged, options):
    limit = options.get("max_drop_percent", 50)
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


def badge_svg(label, value, color):
    # Chinese labels and ASCII values use different character widths.
    left, right = 16 + 12 * len(label), 16 + 7 * len(value)
    title = escape(f"{label} {value}", quote=True)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{left + right}" height="20" role="img" aria-label="{title}">
  <title>{title}</title>
  <rect width="{left + right}" height="20" rx="4" fill="#374151"/>
  <rect x="{left}" width="{right}" height="20" rx="4" fill="{color}"/>
  <rect x="{left}" width="4" height="20" fill="{color}"/>
  <g fill="white" text-anchor="middle" font-family="Verdana,Arial,sans-serif" font-size="11">
    <text x="{left / 2}" y="14">{escape(label)}</text>
    <text x="{left + right / 2}" y="14">{escape(value)}</text>
  </g>
</svg>
'''


def update_badges(directory):
    """Reflect the published files, even when a scheduled run changes nothing."""
    badges = directory / "badges"
    generated = []
    for region, (label, color) in BADGE_REGIONS.items():
        path = directory / f"{region}.list"
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        count = sum(1 for line in lines if line.strip() and not line.startswith("#"))
        for line in lines:
            if line.startswith("# generated: "):
                stamp = line.removeprefix("# generated: ").replace("Z", "+00:00")
                try:
                    generated.append(datetime.fromisoformat(stamp))
                except ValueError:
                    print(f"[WARN] ignoring invalid timestamp in {path.name}", file=sys.stderr)
                break
        badges.mkdir(exist_ok=True)
        (badges / f"{region}.svg").write_text(badge_svg(label, f"{count:,}", color), encoding="utf-8")
    if generated:
        latest = max(generated).astimezone(timezone(timedelta(hours=8)))
        svg = badge_svg("最后更新", latest.strftime("%Y-%m-%d %H:%M UTC+8"), "#08796b")
        (badges / "updated.svg").write_text(svg, encoding="utf-8")


def main(root=ROOT):
    cfg = yaml.safe_load((root / "Config/rule-sources.yaml").read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or not isinstance(cfg.get("options", {}), dict):
        raise ValueError("invalid configuration")
    publish(root / "Rule", merge(root, cfg), cfg.get("options", {}))
    update_badges(root / "Rule")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
