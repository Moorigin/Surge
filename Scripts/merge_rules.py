#!/usr/bin/env python3
"""Build Surge subscriptions only after all inputs and outputs pass validation."""

import json
import re
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from html import escape
from http.client import HTTPException
from ipaddress import collapse_addresses, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COUNTS = "source-counts.json"
ADS_AUTO_REPORT = "Ads_Auto_Exclude.json"
BADGE_REGIONS = {
    "Mainland_China": ("中国大陆", "#b45309"),
    "Hong_Kong": ("香港", "#be3455"),
    "Japan": ("日本", "#7953b4"),
    "United_States": ("美国", "#2563ac"),
    "HTTPDNS": ("HTTPDNS", "#0e7490"),
    "Ads": ("广告", "#be3455"),
    "Ads_Exclude": ("广告例外", "#08796b"),
}
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "PROCESS-NAME",
    "URL-REGEX", "RULE-SET", "USER-AGENT",
    "PROTOCOL", "DEST-PORT", "SRC-PORT", "IN-PORT", "SRC-IP", "DEVICE-NAME",
    "MAC-ADDRESS", "HOSTNAME-TYPE", "SUBNET", "CELLULAR-RADIO", "CELLULAR-CARRIER",
}
# A leading dot can introduce a single-label suffix (.data). A bare word is still invalid.
DOMAIN_NAME = re.compile(r"(?:\.?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*)?\.[a-z][a-z0-9-]*", re.I)
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}
FLAG_TYPES = {
    "no-resolve": IP_TYPES | {"RULE-SET"},
    "include-children": {"PROCESS-NAME"},
    # Keep existing IP entries carrying extended-matching distinct from plain entries.
    "extended-matching": IP_TYPES | {"RULE-SET", "DOMAIN", "DOMAIN-SUFFIX",
                                     "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"},
}
OUTPUT_FORMATS = ("rule-set", "domain-set")
DOMAIN_DIR = "Domain_Set"
ADS = ("Ads", "domain-set")
ADS_EXCLUDE = ("Ads_Exclude", "domain-set")


class ConfigLoader(yaml.SafeLoader):
    """Reject duplicate keys before PyYAML silently overwrites earlier entries."""

    def construct_mapping(self, node, deep=False):
        seen = {}
        for key, _ in node.value:
            name = "<<" if key.tag == "tag:yaml.org,2002:merge" else self.construct_object(key, deep=deep)
            line = key.start_mark.line + 1
            if not isinstance(name, str):
                raise ValueError(f"YAML line {line}: expected a string key")
            if name in seen:
                raise ValueError(f"YAML line {line}: duplicate key {name!r} (first at line {seen[name]})")
            seen[name] = line
        return super().construct_mapping(node, deep=deep)


def check_fields(mapping, path, allowed, booleans=()):
    if not isinstance(mapping, dict):
        raise ValueError(f"{path}: expected a mapping")
    unknown = set(mapping) - allowed
    if unknown:
        raise ValueError(f"{path}: unknown fields {sorted(unknown)}")
    for key in booleans:
        if key in mapping and not isinstance(mapping[key], bool):
            raise ValueError(f"{path}.{key} must be true or false")


def validate_source(src, index):
    path = f"sources[{index}]"
    check_fields(src, path, {"label", "url", "path", "format", "allow_types",
                             "exclude", "trim_inline_comments", "no_resolve"},
                 ("trim_inline_comments", "no_resolve"))
    label = src.get("label")
    if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", label):
        raise ValueError(f"{path}: invalid label {label!r}")
    if label.casefold() == ADS_EXCLUDE[0].casefold():
        raise ValueError(f"{path}: Ads_Exclude is generated from exclude.Ads")
    if ("url" in src) == ("path" in src):
        raise ValueError(f"{path}: specify exactly one url or path")
    origin = src.get("url", src.get("path"))
    if not isinstance(origin, str) or not origin.strip() or origin != origin.strip():
        raise ValueError(f"{path}: expected a non-empty url or path")
    if "url" in src:
        url = urlsplit(origin)
        if url.scheme not in {"http", "https"} or not url.hostname or re.search(r"\s", origin):
            raise ValueError(f"{path}: expected an HTTP(S) URL")
    elif Path(origin).is_absolute() or ".." in Path(origin).parts:
        raise ValueError(f"{path}: expected a repository-relative path")
    source_options(src)
    return label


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
    if not normalize_ws:
        return line.strip()
    # Spaces inside a quoted regular expression or process name are significant.
    return re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\s+''',
                  lambda m: " " if m[0].isspace() else m[0], line).strip()


def asn_key(value):
    if value.upper() == "UNKNOWN":
        return "UNKNOWN"
    match = re.fullmatch(r"(?:AS)?([0-9]+)", value, re.I)
    if not match or not 1 <= int(match[1]) <= 4294967295:
        raise ValueError(f"invalid ASN: {value!r}")
    return str(int(match[1]))


def validate_rule(fields):
    """Validate a policy-free rule regardless of input format or exclusion settings."""
    if len(fields) < 2 or fields[0] not in RULE_TYPES:
        raise ValueError(f"invalid or unsupported rule: {fields[:2]!r}")
    kind, value, *flags = fields
    for flag in flags:
        option = flag.lower()
        if option not in FLAG_TYPES:
            raise ValueError(f"unexpected policy or parameter {flag!r} in {kind}")
        if kind not in FLAG_TYPES[option]:
            raise ValueError(f"invalid {kind} parameter: {flag}")
    if kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP"}:
        if not re.fullmatch(r"[0-9a-fA-F:.]+(?:/[0-9]+)?", value):
            raise ValueError(f"invalid {kind} address: {value}")
        network = ip_network(value, strict=True)
        if kind != "SRC-IP" and network.version != (4 if kind == "IP-CIDR" else 6):
            raise ValueError(f"wrong address family for {kind}: {value}")
    elif kind == "IP-ASN":
        asn_key(value)
    elif kind == "GEOIP":
        if not re.fullmatch(r"[A-Za-z]{2}|UNKNOWN", value, re.I | re.ASCII):
            raise ValueError(f"invalid GEOIP code: {value}")
    elif kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        host = value.removesuffix(".")
        if not host or len(host) > 253 or any(
            not re.fullmatch(r"(?!-)[\w-]{1,63}(?<!-)", label) for label in host.split(".")
        ):
            raise ValueError(f"invalid domain: {value}")
    elif kind in {"DEST-PORT", "SRC-PORT", "IN-PORT"}:
        if not re.fullmatch(r"(?:[<>]=?)?[0-9]+|[0-9]+-[0-9]+", value):
            raise ValueError(f"invalid port: {value}")
        ports = [int(n) for n in re.findall(r"[0-9]+", value)]
        if not 1 <= ports[0] <= ports[-1] <= 65535:
            raise ValueError(f"invalid port range: {value}")
    return kind


def exclusions(items, normalize_ws, path="exclude"):
    if not isinstance(items, list) or not all(isinstance(s, str) for s in items):
        raise ValueError("exclude must be a list of full rule strings")
    result = set()
    for i, item in enumerate(items):
        try:
            if item.splitlines() != [item]:
                raise ValueError("expected a single rule")
            line = normalize(item, normalize_ws)
            fields = rule_fields(line)
            if len(fields) == 1:
                line = domain_entry(bare_domain(fields[0]))
            else:
                validate_rule(fields)
            result.add(line)
        except ValueError as exc:
            raise ValueError(f"{path}[{i}]: {exc}") from exc
    return result


def split_rule(line):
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
    return fields, len(line)


def rule_fields(line):
    return split_rule(line)[0]


def domain_entry(fields):
    """Serialize a domain without losing any per-rule options."""
    if len(fields) != 2 or fields[0] not in {"DOMAIN", "DOMAIN-SUFFIX"}:
        raise ValueError(f"cannot convert {fields[0]} with these parameters to domain-set")
    host = fields[1].lower().removesuffix(".")
    return ("." if fields[0] == "DOMAIN-SUFFIX" else "") + host


def bare_domain(value):
    if not DOMAIN_NAME.fullmatch(value.removesuffix(".")):
        raise ValueError(f"invalid bare domain or CIDR: {value[:120]!r}")
    fields = ["DOMAIN-SUFFIX" if value.startswith(".") else "DOMAIN", value.removeprefix(".")]
    validate_rule(fields)
    return fields


def parse_entry(line, trim_comments):
    """Return typed fields, the RULE-SET line and whether the input was a bare domain."""
    fields, end = split_rule(line)
    if len(fields) > 1:
        validate_rule(fields)
        return fields, line[:end].rstrip() if trim_comments else line, False
    value = fields[0]
    if re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]+", value):
        network = ip_network(value, strict=True)
        fields = ["IP-CIDR" if network.version == 4 else "IP-CIDR6", str(network)]
        return fields, ",".join(fields), False
    fields = bare_domain(value)
    return fields, ",".join(fields), True


def ip_rule_fields(line):
    """Read the match value and no-resolve flag before any inline comment."""
    comment = re.search(r"\s+(?:#|;|//)", line)
    end = comment.start() if comment else len(line)
    _, value, *flags = line[:end].split(",")
    return value.strip(), any(flag.strip().lower() == "no-resolve" for flag in flags), end


def set_no_resolve(line, enabled):
    """Apply the source setting without changing other flags or comments."""
    _, marked, end = ip_rule_fields(line)
    if not marked and enabled:
        return line[:end] + ",no-resolve" + line[end:]
    if not marked:
        return line
    kind, value, *flags = line[:end].split(",")
    remaining = []
    for flag in flags:
        if flag.strip().lower() == "no-resolve":
            if not enabled:
                continue
            enabled = False  # Keep only the first occurrence, with its original spelling.
        remaining.append(flag)
    return ",".join([kind, value, *remaining]) + line[end:]


def source_options(src):
    no_resolve = src.get("no_resolve", False)
    if not isinstance(no_resolve, bool):
        raise ValueError("no_resolve must be true or false")
    allowed = src.get("allow_types", [])
    if not isinstance(allowed, list) or any(not isinstance(t, str) or t not in RULE_TYPES for t in allowed):
        raise ValueError(f"invalid allow_types: {allowed!r}")
    fmt = src.get("format", "auto")
    if fmt not in ("auto", *OUTPUT_FORMATS):
        raise ValueError("format must be auto, rule-set or domain-set")
    return no_resolve, allowed, fmt


def source_rules(text, src, normalize_ws):
    """Classify one whole feed before filtering, regardless of the URL or extension."""
    no_resolve, allowed, fmt = source_options(src)
    native_domains = True
    rules = []
    for number, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        raw = raw.strip()
        if not raw or raw.startswith(("#", "//", ";")):
            continue
        try:
            fields, line, bare = parse_entry(normalize(raw, normalize_ws), src.get("trim_inline_comments"))
            native_domains = native_domains and bare
            kind = fields[0]
            if allowed and kind not in allowed:
                continue
            if fmt == "domain-set":
                line = domain_entry(fields)
            elif kind in IP_TYPES:
                line = set_no_resolve(line, no_resolve)
            rules.append(line)
        except ValueError as exc:
            raise ValueError(f"line {number}: {exc}") from exc
    if not rules:
        raise ValueError("source returned no usable rules")
    if fmt == "auto":
        fmt = "domain-set" if native_domains else "rule-set"
        if native_domains:
            rules = [domain_entry(line.split(",")) for line in rules]
    return fmt, rules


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
                fields = rule_fields(normalize(item, normalize_ws))
                if len(fields) == 1:
                    result[label].append(domain_entry(bare_domain(fields[0])))
                else:
                    validate_rule(fields)
                    result[label].append(",".join(fields))
            except ValueError as exc:
                raise ValueError(f"custom_rules.{label}[{index}]: {exc}") from exc
    return result


def exclude_subnets(rules, exclusions):
    """Subtract regional CIDRs without removing the rest of a covering route."""
    groups = {"IP-CIDR": [], "IP-CIDR6": []}
    for line in exclusions:
        if "," not in line:
            continue  # A DOMAIN-SET exclusion belongs to a different subscription.
        kind, address, *flags = rule_fields(line)
        if kind not in groups or flags:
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


def wildcard_literals(pattern):
    """Return only text that must occur contiguously in every matching host."""
    def character_class(match):
        chars = match[1]
        # A single possible character is fixed, e.g. [t] or [tT] after lowercasing.
        return chars[0] if len(set(chars)) == 1 and chars[0] not in "!^" else "?"

    pattern = re.sub(r"\[([^\[\]]+)\]", character_class, pattern)
    if any(char in pattern for char in "[]\\"):
        return ()  # Keep ambiguous patterns with escapes or unmatched brackets.
    return re.split(r"[*?]+", pattern)


def wildcard_covers(parent, child):
    """Prove that every string matched by child is also matched by parent."""
    if parent == child:
        return True
    # Reject obvious mismatches cheaply. A single match never proves coverage.
    if "[" not in child and not fnmatchcase(child.replace("*", "").replace("?", "a"), parent):
        return False

    def tokens(pattern):
        # Collapse adjacent stars, leaving stars inside character classes alone.
        return ["*" if t.startswith("*") else t for t in re.findall(r"\[[^\[\]]+\]|\*+|.", pattern)]

    def expand(pattern, positions):
        # '*' may consume nothing. Consecutive stars have already been collapsed.
        return frozenset(positions | {i + 1 for i in positions if i < len(pattern) and pattern[i] == "*"})

    def advance(pattern, positions, char):
        following = set()
        for i in positions:
            if i == len(pattern):
                continue
            token = pattern[i]
            if token == "*":
                following.add(i)
            elif token == "?" or token == char or (token.startswith("[") and fnmatchcase(char, token)):
                following.add(i + 1)
        return expand(pattern, following)

    # Literals and class ranges change membership only at their endpoints or
    # immediately after them. One representative per interval is sufficient.
    alphabet = set(parent + child) | {"\0"}
    if "[" in alphabet:
        alphabet.update(chr(ord(c) + 1) for c in parent + child if ord(c) < sys.maxunicode)
    broad, narrow = tokens(parent), tokens(child)
    start = (expand(broad, {0}), expand(narrow, {0}))
    pending, seen = [start], {start}
    while pending:
        left, right = pending.pop()
        if len(narrow) in right and len(broad) not in left:
            return False  # Found a match for the child alone.
        for char in alphabet:
            next_right = advance(narrow, right, char)
            if not next_right:
                continue
            pair = (advance(broad, left, char), next_right)
            if pair not in seen:
                if len(seen) >= 4096:
                    return False  # Keep the rule if the comparison becomes too complex.
                seen.add(pair)
                pending.append(pair)
    return True


def domain_suffixes(host):
    """Yield only complete label suffixes, including the host itself."""
    while host:
        yield "." + host
        host = host.partition(".")[2]


def deduplicate_domains(entries):
    """Keep the first occurrence unless a complete label suffix covers it."""
    unique = dict.fromkeys(entries)
    result = []
    for entry in unique:
        host = entry[1:].partition(".")[2] if entry.startswith(".") else entry
        if not any(suffix in unique for suffix in domain_suffixes(host)):
            result.append(entry)
    return result


def ads_exceptions(ads, exclusions):
    """Keep only global domain exclusions that still intersect the published Ads set."""
    requested = {entry for entry in exclusions if "," not in entry}
    if not requested:
        return []
    active = set(ads)
    # An exact exception can still match a suffix rule at its own or a higher level.
    needed = {entry for entry in requested
              if any(s in active for s in domain_suffixes(entry.removeprefix(".")))}
    # A suffix exception can also contain surviving exact or narrower Ads rules.
    if any(entry.startswith(".") for entry in requested):
        for entry in active:
            needed.update(s for s in domain_suffixes(entry.removeprefix(".")) if s in requested)
    return deduplicate_domains(sorted(needed))


def empty_ads_placeholder(ads):
    """Keep the URL loadable without exempting any host matched by Ads."""
    active = set(ads)
    if ".invalid" in active:
        raise ValueError("Ads covers the reserved .invalid namespace")
    index = 0
    while True:
        name = f"empty-ads-exclude{index or ''}.invalid"
        if name not in active and "." + name not in active:
            return name
        index += 1


def deduplicate_rules(rules):
    """Resolve equal matches, then drop covered domains and CIDRs in this region."""
    selected = {}
    networks = {}
    domains = {}
    suffixes = {}
    keyword_rules = {}
    for line in rules:
        kind = line.partition(",")[0].strip()
        key, preferred = line, False
        if kind in IP_TYPES:
            _, value, *params = rule_fields(line)
            flags = frozenset(p.lower() for p in params)
            preferred = "no-resolve" in flags
            other = flags - {"no-resolve"}
            if kind in {"IP-CIDR", "IP-CIDR6"}:
                value = ip_network(value)
                networks.setdefault((kind, other), set()).add(value)
            else:
                value = asn_key(value) if kind == "IP-ASN" else value.upper()
            key = (kind, value, other)
        elif kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
            try:
                _, value, *flags = rule_fields(line)
            except ValueError:
                pass  # Keep unrecognized upstream lines for exact-text deduplication.
            else:
                flags = frozenset(flag.lower() for flag in flags)
                if kind == "DOMAIN-KEYWORD":
                    keyword_rules[line] = (value.lower(), flags)  # Preserve literal dots and wildcard characters.
                else:
                    host = value.lower().removesuffix(".")
                    if kind == "DOMAIN-WILDCARD" or re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host):
                        domains[line] = (kind, host, flags)
                        if kind == "DOMAIN-SUFFIX":
                            suffixes.setdefault(host, set()).add(flags)
        if key not in selected or (preferred and not selected[key][1]):
            selected[key] = (line, preferred)

    # A keyword permits arbitrary text on both sides. If only '?' precedes
    # the first '*' and follows the last '*', these stars can absorb any
    # extra prefix and suffix once the pattern matches the literal word.
    # Check this direction first so equivalent *word* and word keep the glob.
    keyword_patterns = [
        (pattern, flags) for kind, pattern, flags in domains.values()
        if kind == "DOMAIN-WILDCARD" and pattern.lstrip("?").startswith("*")
        and pattern.rstrip("?").endswith("*") and "[^" not in pattern and wildcard_literals(pattern)
    ]

    # Shorter keywords cover longer ones containing them. For equal words,
    # check more inclusive flags first. Stable ties preserve the first line.
    def keyword_priority(line):
        word, flags = keyword_rules[line]
        return len(word), -len(flags)

    keywords = []
    for line in sorted(keyword_rules, key=keyword_priority):
        word, flags = keyword_rules[line]
        if (any(parent in word and flags <= parent_flags for parent, parent_flags in keywords)
                or any(flags <= params and fnmatchcase(word, pattern) for pattern, params in keyword_patterns)):
            del selected[line]
        else:
            keywords.append((word, flags))

    # Keywords match anywhere in the full name. Suffixes match complete labels.
    wildcards = {}
    for line, (kind, value, flags) in domains.items():
        parts = wildcard_literals(value) if kind == "DOMAIN-WILDCARD" else (value,)
        if any(word in part and flags <= word_flags
               for part in parts for word, word_flags in keywords):
            del selected[line]
            continue
        host = value
        if kind == "DOMAIN-WILDCARD":
            if not parts:
                continue  # Cannot prove coverage for an ambiguous pattern.
            # Only complete labels after the last wildcard are guaranteed.
            # *.example.com has suffix example.com, but *example.com only guarantees com.
            host = parts[-1].partition(".")[2] if len(parts) > 1 else parts[0]
        elif kind == "DOMAIN-SUFFIX":
            host = host.partition(".")[2]  # A suffix cannot cover itself.
        while host:
            if any(flags <= parent_flags for parent_flags in suffixes.get(host, ())):
                del selected[line]
                break
            host = host.partition(".")[2]
        if kind == "DOMAIN-WILDCARD" and line in selected and "[^" not in value:
            # Use surviving patterns only. A leading ^ in a class is ambiguous
            # across glob dialects, so don't use such patterns to discard rules.
            wildcards[line] = (value, flags)

    # Check later lines first so equivalent patterns keep the first original
    # line. A removed rule cannot remove another rule or erase its own parent.
    for line in reversed(list(wildcards)):
        pattern, flags = wildcards[line]
        if any(other != line and flags <= parent_flags and wildcard_covers(parent, pattern)
               for other, (parent, parent_flags) in wildcards.items()):
            del selected[line]
            del wildcards[line]

    for line, (kind, host, flags) in domains.items():
        if line not in selected or kind == "DOMAIN-WILDCARD":
            continue
        for pattern, pattern_flags in wildcards.values():
            if not flags <= pattern_flags:
                continue
            # A suffix includes the apex AND arbitrary subdomains. After any
            # leading single-character wildcards, '*' can absorb any extra prefix.
            if kind == "DOMAIN-SUFFIX" and not pattern.lstrip("?").startswith("*"):
                continue
            if fnmatchcase(host, pattern):
                del selected[line]
                break

    # A no-resolve parent cannot replace a child that may trigger DNS.
    # Keep the outermost active parent for each mode in network order.
    for (kind, other), group in networks.items():
        parents = {}
        for network in sorted(group):
            key = (kind, network, other)
            marked = selected[key][1]
            if any((marked or not parent_marked) and network.subnet_of(parent)
                   for parent_marked, parent in parents.items()):
                del selected[key]
            else:
                parents[marked] = network
    return [line for line, _ in selected.values()]


def source_key(src):
    """Separate different selections of the same feed without relying on YAML order."""
    origin = src.get("url") or src["path"]
    filters = {"allow_types": sorted(set(src["allow_types"]))} if src.get("allow_types") else {}
    return origin if not filters else origin + " " + json.dumps(filters, sort_keys=True, ensure_ascii=False)


def read_source_counts(path):
    if not path.exists():
        return {}
    try:
        counts = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"{path}: invalid source counts: {exc}") from exc
    invalid = ValueError(f"{path}: invalid source counts")
    if not isinstance(counts, dict) or not counts:
        raise invalid
    for group in counts.values():
        if not isinstance(group, dict) or not group:
            raise invalid
        for key, item in group.items():
            if type(item) is int:  # Legacy versions only published RULE-SET.
                item = group[key] = {"format": "rule-set", "count": item}
            if (not isinstance(item, dict) or item.get("format") not in OUTPUT_FORMATS
                    or type(item.get("count")) is not int or item["count"] < 1):
                raise invalid
    return counts


def comparable_domain(line, fmt):
    """Return a canonical DOMAIN-SET key. A leading dot is part of the key."""
    if fmt == "domain-set":
        return line  # Already normalized by source_rules or custom_rules.
    fields = rule_fields(line)
    if len(fields) == 2 and fields[0] in {"DOMAIN", "DOMAIN-SUFFIX"}:
        return domain_entry(fields)
    return None


def regional_domain_index(merged, regions):
    """Index only the selected regions' published domain conditions."""
    index = {}
    for (label, fmt), lines in merged.items():
        if label in regions:
            for line in lines:
                key = comparable_domain(line, fmt)
                if key is not None:
                    index.setdefault(key, set()).add(label)
    return index


def exclude_matching_ads(merged, index):
    """Remove equal matches before an Ads suffix can hide its children."""
    removed = set()
    for fmt in OUTPUT_FORMATS:
        target = ("Ads", fmt)
        if target not in merged:
            continue
        kept = []
        for line in merged[target]:
            key = comparable_domain(line, fmt)
            if key in index:
                removed.add(key)
            else:
                kept.append(line)
        merged[target] = kept
    return removed


def regional_ads_exceptions(ads, index):
    """Map each regional child to its nearest surviving Ads ancestor suffix."""
    if not index:
        return {}
    suffixes = {entry for entry in ads if entry.startswith(".")}
    matches = {}
    if suffixes:
        for key in index:
            # Skip the host itself: an exact host and its same-name suffix differ.
            parent = key.removeprefix(".").partition(".")[2]
            for suffix in domain_suffixes(parent):
                if suffix in suffixes:
                    matches[key] = suffix
                    break
    return matches


def ads_report_entry(key, index):
    rule = "DOMAIN-SUFFIX," + key[1:] if key.startswith(".") else "DOMAIN," + key
    return {"domain": key, "regions": sorted(index[key]), "matched_rule": rule}


def merge(root, cfg, *, source_counts=None, auto_report=None):
    check_fields(cfg, "config", {"sources", "custom_rules", "exclude", "options"})
    sources = cfg.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("sources must be a non-empty list")
    options = cfg.get("options", {})
    switches = {"normalize_whitespace", "sort", "deduplicate", "delete_orphan_outputs"}
    check_fields(options, "options", switches | {"exclude_subnets", "ads_auto_exclude", "max_drop_percent"}, switches)
    limit = drop_limit(options)
    previous = read_source_counts(root / "Rule" / SOURCE_COUNTS)
    normalize_ws = options.get("normalize_whitespace", True)
    merged = {}
    labels = set()
    source_exclusions = []
    for i, src in enumerate(sources):
        label = validate_source(src, i)
        source_exclusions.append(exclusions(src.get("exclude", []), normalize_ws, f"sources[{i}].exclude"))
        labels.add(label)

    by_label = cfg.get("exclude", {})
    if not isinstance(by_label, dict) or set(by_label) - labels:
        raise ValueError("exclude must map existing labels to lists of rules")
    blocked = {k: exclusions(v, normalize_ws, f"exclude.{k}") for k, v in by_label.items()}
    subnet_labels = options.get("exclude_subnets", [])
    if not isinstance(subnet_labels, list) or any(
        not isinstance(label, str) or label not in labels for label in subnet_labels
    ):
        raise ValueError("exclude_subnets must be a list of existing labels")
    custom = custom_rules(cfg, labels, normalize_ws)
    regions = options.get("ads_auto_exclude", [])
    if not isinstance(regions, list) or any(
        not isinstance(label, str) or label not in labels or label == "Ads" for label in regions
    ):
        raise ValueError("ads_auto_exclude must be a list of existing labels other than Ads")
    for src, local_blocked in zip(sources, source_exclusions):
        label = src["label"]
        origin = src.get("url") or src["path"]
        excluded = blocked.get(label, set()) | local_blocked
        try:
            text = fetch_url(origin) if src.get("url") else (root / origin).read_text(encoding="utf-8")
            fmt, rules = source_rules(text, src, normalize_ws)
        except (OSError, ValueError, LookupError) as exc:
            raise ValueError(f"{label} ({origin}): {exc}") from exc
        # Compare only this feed's usable rules, before exclusions, deduplication
        # and custom rules can hide a truncated response or create a false alarm.
        key = source_key(src)
        history = previous.get(label, {}).get(key)
        if history and src.get("format", "auto") == "auto" and history["format"] != fmt:
            raise ValueError(f"{label} ({key}): {history['format']} -> {fmt}, "
                             "check source and set format explicitly to approve the change")
        before = history["count"] if history else None
        after = len(rules)
        if before is not None and (before - after) * 100 > limit * before:
            raise ValueError(
                f"{label} ({key}): {before} -> {after} rules, "
                f"drop {(before - after) / before:.2%} exceeds {limit}%"
            )
        if source_counts is not None:
            group = source_counts.setdefault(label, {})
            # Explicit projections can share the same feed. Always track the
            # auto selection for format-change detection, independent of order.
            if key not in group or src.get("format", "auto") == "auto":
                group[key] = {"format": fmt, "count": after}
        kept = [rule for rule in rules if rule not in excluded]
        merged.setdefault((label, fmt), []).extend(kept)
        print(f"[INFO] {label} {fmt} <= {origin}: {len(rules)} rules, excluded {len(rules) - len(kept)}")

    for label, entries in custom.items():
        for line in entries:
            if line not in blocked.get(label, ()):
                fmt = "rule-set" if "," in line else "domain-set"
                merged.setdefault((label, fmt), []).append(line)

    def finalize(label, fmt):
        rules = merged[label, fmt]
        if fmt == "rule-set" and label in subnet_labels:
            count = len(rules)
            rules = list(exclude_subnets(rules, blocked.get(label, set())))
            print(f"[INFO] {label} after subnet exclusions: {count} -> {len(rules)} rules")
        if options.get("deduplicate", True):
            rules = deduplicate_domains(rules) if fmt == "domain-set" else deduplicate_rules(rules)
        merged[label, fmt] = sorted(rules) if options.get("sort", False) else rules

    # Only published regional conditions participate, regardless of source order.
    for label, fmt in merged:
        if label != "Ads":
            finalize(label, fmt)
    index = regional_domain_index(merged, set(regions))
    removed = exclude_matching_ads(merged, index) if index else set()
    for fmt in OUTPUT_FORMATS:
        if ("Ads", fmt) in merged:
            finalize("Ads", fmt)
    exceptions = []
    if ADS in merged:
        # Source-local exclusions must not exempt matches from other sources.
        manual = set(ads_exceptions(merged[ADS], blocked.get("Ads", ())))
        automatic = regional_ads_exceptions(merged[ADS], index)
        merged[ADS_EXCLUDE] = deduplicate_domains(sorted(manual.union(automatic)))
        exceptions = [dict(ads_report_entry(key, index), ads_suffix=automatic[key])
                      for key in merged[ADS_EXCLUDE] if key not in manual]
    if regions:
        totals = {region: sum(region in index[key] for key in removed) for region in sorted(set(regions))}
        print(f"[INFO] Ads auto exclusions: {len(removed)} unique, by region: {totals}")
        print(f"[INFO] Ads auto subdomain exceptions: {len(exceptions)}")
    if auto_report is not None:
        auto_report.update(count=len(removed), rules=[ads_report_entry(k, index) for k in sorted(removed)],
                           exception_count=len(exceptions), exceptions=exceptions)
    return merged


def drop_limit(options):
    limit = options.get("max_drop_percent", 30)
    if type(limit) not in (int, float) or not 0 <= limit <= 100:
        raise ValueError("max_drop_percent must be between 0 and 100")
    return limit


def output_path(directory, label, fmt):
    folder = directory / DOMAIN_DIR if fmt == "domain-set" else directory
    return folder / f"{label}.list"


def publish(directory, merged, options, *, auto_report=None):
    changes = {}
    for (label, fmt), rules in merged.items():
        path = output_path(directory, label, fmt)
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        previous = [s for s in old.splitlines() if s.strip() and not s.startswith("#")]
        is_exception_set = (label, fmt) == ADS_EXCLUDE
        was_placeholder = is_exception_set and "# count: 0" in old.splitlines()
        before, after = 0 if was_placeholder else len(previous), len(rules)
        placeholder = not after and is_exception_set
        if placeholder:
            rules = [empty_ads_placeholder(merged[ADS])]
        elif not after:
            raise ValueError(f"{label} {fmt}: empty subscription")
        if previous == rules and placeholder == was_placeholder:
            print(f"[INFO] {label} {fmt}: unchanged ({after})")
            continue
        stamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        note = "# No active exceptions. Reserved .invalid placeholder only.\n" if placeholder else ""
        changes[path] = (
            f"# label: {label}\n# count: {after}\n# build: merge_rules.py\n"
            f"# generated: {stamp}\n" + note + "\n".join(rules) + "\n"
        )
        print(f"[INFO] {label} {fmt}: {before} -> {after} rules")

    # Clear stale matches when the feature is disabled, even if orphan lists are retained.
    report_path = directory / ADS_AUTO_REPORT
    if options.get("ads_auto_exclude") or report_path.exists():
        data = auto_report or {"count": 0, "rules": [], "exception_count": 0, "exceptions": []}
        count = data["count"]
        report = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        badge = directory / "badges" / "Ads_Auto_Exclude.svg"
        for path, content in ((report_path, report), (badge, badge_svg("广告自动排除", f"{count:,}", "#475569"))):
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                changes[path] = content

    # Validate the entire batch before staging files on the destination filesystem.
    directory.mkdir(parents=True, exist_ok=True)
    if changes:
        with TemporaryDirectory(dir=directory) as staging:
            for path, content in changes.items():
                pending = Path(staging) / path.relative_to(directory)
                pending.parent.mkdir(exist_ok=True)
                pending.write_text(content, encoding="utf-8", newline="\n")
            for path in changes:
                path.parent.mkdir(exist_ok=True)
                (Path(staging) / path.relative_to(directory)).replace(path)
    if options.get("delete_orphan_outputs") is True:
        expected = {output_path(directory, *key) for key in merged}
        for folder in (directory, directory / DOMAIN_DIR):
            for path in folder.glob("*.list"):
                if path not in expected:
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


def published_entries(path, generated, *, exception_set=False):
    """Stream rules and collect publication dates without changing the subscriptions."""
    if not path.is_file():
        return
    placeholder = False
    with path.open(encoding="utf-8") as source:
        for raw in source:
            line = raw.strip()
            if line.startswith("# generated: "):
                stamp = line.removeprefix("# generated: ").replace("Z", "+00:00")
                try:
                    generated.append(datetime.fromisoformat(stamp))
                except ValueError:
                    print(f"[WARN] ignoring invalid timestamp in {path.name}", file=sys.stderr)
            elif exception_set and line == "# count: 0":
                placeholder = True
            elif line and not placeholder and not line.startswith("#"):
                yield line


def rule_statistics(directory, label, generated):
    """Pair equal conditions across formats, never within one subscription."""
    rules = output_path(directory, label, "rule-set")
    domains = output_path(directory, label, "domain-set")
    compare = domains.is_file()
    unmatched = Counter()
    rule_count = domain_count = duplicates = 0
    for line in published_entries(rules, generated):
        rule_count += 1
        if compare:
            key = comparable_domain(line, "rule-set")
            if key is not None:
                unmatched[key] += 1
    for line in published_entries(domains, generated, exception_set=label == ADS_EXCLUDE[0]):
        domain_count += 1
        if unmatched:
            key = line.lower().removesuffix(".")
            if unmatched[key]:
                unmatched[key] -= 1
                duplicates += 1
    return {"rule_set": rule_count, "domain_set": domain_count, "duplicates": duplicates,
            "total": rule_count + domain_count - duplicates}


def update_badges(directory):
    """Count published files independently of merging and upstream drop protection."""
    badges = directory / "badges"
    generated = []
    labels = {path.stem for folder in (directory, directory / DOMAIN_DIR)
              for path in folder.glob("*.list") if path.is_file()}
    statistics = {key: rule_statistics(directory, key, generated) for key in sorted(labels)}
    report_path = directory / "rule-statistics.json"
    managed = set(BADGE_REGIONS)
    if report_path.exists():
        # Include previously published custom labels when cleaning up retired badges.
        try:
            previous = json.loads(report_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            previous = {}
        if isinstance(previous, dict):
            managed.update(k for k in previous if re.fullmatch(r"[A-Za-z0-9_-]+", k))
    badges.mkdir(exist_ok=True)
    reserved = {"updated", "ads_auto_exclude"}
    for region in BADGE_REGIONS:
        # Retire the old format-specific badges, not the subscriptions.
        (badges / f"{DOMAIN_DIR}_{region}.svg").unlink(missing_ok=True)
    for region in managed - labels:
        if region.casefold() not in reserved:
            (badges / f"{region}.svg").unlink(missing_ok=True)
    for region, counts in statistics.items():
        if region.casefold() in reserved:
            continue  # These filenames already represent separate metrics.
        label, color = BADGE_REGIONS.get(region, (region, "#475569"))
        svg = badge_svg(label, f"{counts['total']:,}", color)
        (badges / f"{region}.svg").write_text(svg, encoding="utf-8")
    report = json.dumps(statistics, ensure_ascii=False, indent=2) + "\n"
    report_path.write_text(report, encoding="utf-8")
    if generated:
        latest = max(generated).astimezone(timezone(timedelta(hours=8)))
        svg = badge_svg("最后更新", latest.strftime("%Y-%m-%d %H:%M UTC+8"), "#08796b")
        (badges / "updated.svg").write_text(svg, encoding="utf-8")


def main(root=ROOT):
    cfg = yaml.load((root / "Config/rule-sources.yaml").read_text(encoding="utf-8"), Loader=ConfigLoader)
    directory = root / "Rule"
    counts = {}
    auto_report = {}
    merged = merge(root, cfg, source_counts=counts, auto_report=auto_report)
    publish(directory, merged, cfg.get("options", {}), auto_report=auto_report)
    update_badges(directory)

    # Advance the baseline only after the entire batch succeeds, even if
    # deduplication left the subscription files byte-for-byte unchanged.
    path = directory / SOURCE_COUNTS
    content = json.dumps(counts, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if not path.exists() or path.read_text(encoding="utf-8") != content:
        with TemporaryDirectory(dir=directory) as staging:
            pending = Path(staging) / path.name
            pending.write_text(content, encoding="utf-8", newline="\n")
            pending.replace(path)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
