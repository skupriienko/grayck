"""1:1 pure-Python fallback implementation of grayck-worker (hash, scan, bitset + ROBDD)."""

from __future__ import annotations

import hashlib
from collections import deque
from collections.abc import Sequence
from typing import Any

from ..lexicon import DEFAULT_LEXICON

_BIDI_CODES: frozenset[int] = frozenset(
    {
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    }
)

_NORMATIVE_SINGLE_MARKERS: frozenset[str] = frozenset(
    {
        "must",
        "shall",
        "except",
        "unless",
        "prohibited",
        "forbidden",
        "required",
        "contract",
        "agreement",
        "obligation",
        "pay",
        "responsible",
        "повинен",
        "заборонено",
        "окрім",
        "договір",
        "контракт",
    }
)

_NORMATIVE_PHRASE_MARKERS: tuple[tuple[str, ...], ...] = (("за", "винятком"),)

_HEDGE_WORDS: frozenset[str] = frozenset(
    {
        "usually",
        "mostly",
        "soon",
        "fast",
        "reasonable",
        "approximately",
        "roughly",
        "generally",
        "often",
        "sometimes",
        "зазвичай",
        "приблизно",
        "здебільшого",
        "швидко",
    }
)

_ANAPHORA_WORDS: frozenset[str] = frozenset(
    {
        "it",
        "this",
        "that",
        "they",
        "these",
        "those",
        "це",
        "воно",
        "вони",
    }
)

_SHELL_COMMANDS: frozenset[str] = frozenset(
    {
        "sh", "bash", "zsh", "dash", "ksh", "rm", "cat", "curl", "wget", "nc", "ncat", "netcat",
        "chmod", "chown", "sudo", "echo", "printf", "ls", "dir", "env", "eval", "exec", "python",
        "python3", "perl", "ruby", "node", "awk", "sed", "grep", "find", "xargs", "touch", "mkdir",
        "cp", "mv", "dd", "kill", "pkill", "head", "tail", "base64", "openssl", "uname", "whoami",
        "id", "tar", "gzip", "ssh", "scp",
    }
)

_STANDALONE_SHELL_COMMANDS: frozenset[str] = frozenset(
    {"whoami", "uname", "printenv", "ifconfig", "hostname", "netstat"}
)


def is_bidi_control(ch: str) -> bool:
    """Return True if ``ch`` is a Unicode BiDi formatting control character."""
    return ord(ch) in _BIDI_CODES


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_cjk_char(ch: str) -> bool:
    code = ord(ch)
    return (
        0x3040 <= code <= 0x30FF
        or 0x3400 <= code <= 0x4DBF
        or 0x4E00 <= code <= 0x9FFF
        or 0xF900 <= code <= 0xFAFF
    )


def sha256_hex_py(data: str | bytes) -> str:
    """Compute lowercase 64-hex FIPS 180-4 SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def fnv1a_64_py(data: str | bytes) -> int:
    """Compute 64-bit FNV-1a hash matching Rust ``fnv1a_64``."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    h = 0xCBF29CE484222325
    for byte in raw:
        h ^= byte
        h = (h * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def canonicalize_text_py(text: str) -> str:
    """Idempotent UTF-8 text canonicalizer matching ``rust/src/canonical.rs`` line-for-line."""
    cleaned_chars: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\0" or is_bidi_control(ch):
            i += 1
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
            cleaned_chars.append("\n")
        else:
            cleaned_chars.append(ch)
        i += 1
    cleaned = "".join(cleaned_chars)

    norm_lines: list[str] = []
    for raw_line in cleaned.split("\n"):
        collapsed: list[str] = []
        prev_space = False
        for ch in raw_line:
            if ch in (" ", "\t", "\u00A0"):
                if not prev_space:
                    collapsed.append(" ")
                    prev_space = True
            else:
                collapsed.append(ch)
                prev_space = False
        trimmed = "".join(collapsed).rstrip(" ")
        line_out: list[str] = []
        tlen = len(trimmed)
        for idx, ch in enumerate(trimmed):
            if ch == " " and idx + 1 < tlen and trimmed[idx + 1] in (",", ".", ";", "!", "?"):
                continue
            line_out.append(ch)
        norm_lines.append("".join(line_out))

    joined = "\n".join(norm_lines)
    out_chars: list[str] = []
    nl_run = 0
    for ch in joined:
        if ch == "\n":
            nl_run += 1
            if nl_run <= 2:
                out_chars.append(ch)
        else:
            nl_run = 0
            out_chars.append(ch)
    return "".join(out_chars).strip()


def _has_dollar_command_subst(raw: str) -> bool:
    n = len(raw)
    i = 0
    while i + 2 < n:
        if raw[i] == "$" and raw[i + 1] == "(":
            j = i + 2
            has_non_ws = False
            while j < n:
                if raw[j] == ")":
                    if has_non_ws:
                        return True
                    break
                if not raw[j].isspace():
                    has_non_ws = True
                j += 1
        i += 1
    return False


def _has_shell_dash_c(raw: str) -> bool:
    n = len(raw)
    low = raw.lower()
    i = 0
    while i < n:
        left_ok = i == 0 or not _is_word_char(raw[i - 1])
        if left_ok:
            cmd_len = 0
            if low.startswith("bash", i):
                cmd_len = 4
            elif low.startswith("sh", i):
                cmd_len = 2
            if cmd_len:
                j = i + cmd_len
                ws_start = j
                while j < n and raw[j] in (" ", "\t"):
                    j += 1
                if (
                    j > ws_start
                    and j + 1 < n
                    and raw[j] == "-"
                    and low[j + 1] == "c"
                    and (j + 2 == n or not _is_word_char(raw[j + 2]))
                ):
                    return True
        i += 1
    return False


def _is_suspicious_backtick_payload(trimmed: str) -> bool:
    if not trimmed:
        return False
    if any(tok in trimmed for tok in (";", "|", "&&", ">", "/bin/", "/etc/passwd")):
        return True
    lower = trimmed.lower()
    if lower in _STANDALONE_SHELL_COMMANDS:
        return True
    parts = lower.split()
    return len(parts) >= 2 and parts[0] in _SHELL_COMMANDS


def _has_backtick_command(raw: str) -> bool:
    n = len(raw)
    i = 0
    while i < n:
        if raw[i] == "`":
            if i + 2 < n and raw[i + 1] == "`" and raw[i + 2] == "`":
                i += 3
                continue
            start = i + 1
            j = start
            while j < n and raw[j] != "`" and raw[j] != "\n":
                j += 1
            if j < n and raw[j] == "`":
                if _is_suspicious_backtick_payload(raw[start:j].strip()):
                    return True
                i = j + 1
                continue
        i += 1
    return False


def _detect_security_flags(raw_text: str) -> list[str]:
    flags: list[str] = []
    if "\0" in raw_text:
        flags.append("null_byte")
    if any(is_bidi_control(ch) for ch in raw_text):
        flags.append("bidi_control")
    if (
        _has_dollar_command_subst(raw_text)
        or _has_shell_dash_c(raw_text)
        or _has_backtick_command(raw_text)
    ):
        flags.append("shell_injection")
    return flags


def _extract_word_tokens(text: str) -> list[tuple[str, str, int, bool, int]]:
    """Extract (text, lower, start_char, starts_clause, sentence_id) matching scanner.rs."""
    n = len(text)
    tokens: list[tuple[str, str, int, bool, int]] = []
    at_clause_start = True
    sentence_id = 0
    i = 0
    while i < n:
        ch = text[i]
        if _is_word_char(ch):
            start = i
            while i < n and (
                _is_word_char(text[i])
                or (
                    text[i] == "."
                    and i > start
                    and i + 1 < n
                    and text[i - 1].isascii()
                    and text[i - 1].isdigit()
                    and text[i + 1].isascii()
                    and text[i + 1].isdigit()
                )
            ):
                i += 1
            word = text[start:i]
            tokens.append((word, word.lower(), start, at_clause_start, sentence_id))
            at_clause_start = False
        else:
            is_decimal = (
                ch == "."
                and i > 0
                and i + 1 < n
                and text[i - 1].isascii()
                and text[i - 1].isdigit()
                and text[i + 1].isascii()
                and text[i + 1].isdigit()
            )
            if ch in ("!", "?", ";") or (ch == "." and not is_decimal):
                at_clause_start = True
                sentence_id += 1
            i += 1
    return tokens


def _build_trie_map(pins: Sequence[dict[str, str]] | None) -> dict[str, str]:
    raw: dict[str, str] = {}
    for pin in DEFAULT_LEXICON.pins:
        for alias in pin.aliases:
            key = alias.strip().lower()
            val = pin.canonical.strip()
            if key and val and key != val.lower():
                raw[key] = val

    if pins:
        custom_canonicals = {
            str(item.get("canonical", "")).strip().lower()
            for item in pins
            if str(item.get("canonical", "")).strip()
        }
        for c in custom_canonicals:
            raw.pop(c, None)
        for item in pins:
            key = str(item.get("alias", "")).strip().lower()
            val = str(item.get("canonical", "")).strip()
            if key and val:
                if key == val.lower():
                    raw.pop(key, None)
                else:
                    raw[key] = val

    # Resolve transitive chains for strict idempotence matching scanner.rs.
    resolved: dict[str, str] = {}
    for k, v in raw.items():
        current = v
        visited = {k}
        for _ in range(16):
            low = current.lower()
            if low in visited:
                break
            visited.add(low)
            nxt = raw.get(low)
            if nxt is not None:
                current = nxt
            else:
                break
        if k != current.lower():
            resolved[k] = current

    canonical_tokens: set[str] = set()
    for val in resolved.values():
        for tok in _extract_word_tokens(val):
            canonical_tokens.add(tok[1])
    return {k: v for k, v in resolved.items() if k not in canonical_tokens}


def _apply_trie_pins(
    text: str,
    pins: Sequence[dict[str, str]] | None,
) -> tuple[str, list[dict[str, Any]]]:
    mapping = _build_trie_map(pins)
    if not text or not mapping:
        return text, []

    trie: dict[str, Any] = {}
    for alias_lower, canonical in mapping.items():
        node = trie
        for ch in alias_lower:
            node = node.setdefault(ch, {})
        node["__term__"] = canonical

    n = len(text)
    out: list[str] = []
    replacements: list[dict[str, Any]] = []
    i = 0
    while i < n:
        first_word = _is_word_char(text[i]) and not _is_cjk_char(text[i])
        left_boundary = (not first_word) or i == 0 or (not _is_word_char(text[i - 1]))
        best: tuple[int, str] | None = None
        if left_boundary:
            node = trie
            j = i
            while j < n:
                ok = True
                for lc in text[j].lower():
                    nxt = node.get(lc)
                    if nxt is None:
                        ok = False
                        break
                    node = nxt
                if not ok:
                    break
                j += 1
                term = node.get("__term__")
                if term is not None:
                    last_word = _is_word_char(text[j - 1]) and not _is_cjk_char(text[j - 1])
                    right_boundary = (not last_word) or j == n or (not _is_word_char(text[j]))
                    if right_boundary:
                        best = (j, str(term))
        if best is not None:
            end_j, canonical = best
            matched = text[i:end_j]
            if matched != canonical:
                replacements.append({"alias": matched, "canonical": canonical, "offset": i})
            out.append(canonical)
            i = end_j
        else:
            out.append(text[i])
            i += 1
    return "".join(out), replacements


def _detect_normative_markers(text: str) -> bool:
    tokens = _extract_word_tokens(text)
    for _, lower, _, _, _ in tokens:
        if lower in _NORMATIVE_SINGLE_MARKERS:
            return True
    for phrase in _NORMATIVE_PHRASE_MARKERS:
        plen = len(phrase)
        if len(tokens) >= plen:
            for idx in range(len(tokens) - plen + 1):
                window = tokens[idx : idx + plen]
                if all(t[4] == window[0][4] for t in window) and tuple(
                    t[1] for t in window
                ) == phrase:
                    return True
    return False


def _lint_gray_tokens(text: str) -> list[dict[str, Any]]:
    tokens = _extract_word_tokens(text)
    diagnostics: list[dict[str, Any]] = []
    for idx, (word, lower, start_char, starts_clause, sentence_id) in enumerate(tokens):
        if starts_clause and lower in _ANAPHORA_WORDS:
            diagnostics.append(
                {
                    "code": "GRAY-ANAPHORA",
                    "token": word,
                    "offset": start_char,
                    "message": f"Clause-initial bare pronoun '{word}' lacks an explicit antecedent",
                }
            )
        if lower in _HEDGE_WORDS:
            lo = max(0, idx - 2)
            hi = min(len(tokens) - 1, idx + 2)
            has_num = any(
                j != idx
                and tokens[j][4] == sentence_id
                and any(c.isascii() and c.isdigit() for c in tokens[j][0])
                for j in range(lo, hi + 1)
            )
            if not has_num:
                diagnostics.append(
                    {
                        "code": "GRAY-HEDGE",
                        "token": word,
                        "offset": start_char,
                        "message": (
                            f"Unquantified scalar hedge '{word}' has no numeric bound within 2 tokens"
                        ),
                    }
                )
    return diagnostics


def scan_text_py(
    text: str,
    *,
    scope: str = "auto",
    pins: Sequence[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Pure-Python 1:1 parity implementation of the ``scan`` Rust worker op."""
    if scope not in ("auto", "normative", "strict"):
        raise ValueError(f"Unsupported scope: {scope!r}")
    security_flags = _detect_security_flags(text)
    canonicalized = canonicalize_text_py(text)
    projected, replacements = _apply_trie_pins(canonicalized, pins)
    normalized = canonicalize_text_py(projected)

    is_normative = _detect_normative_markers(canonicalized) or _detect_normative_markers(
        normalized
    )
    lint_active = scope in ("strict", "normative") or is_normative
    gray_tokens = _lint_gray_tokens(canonicalized) if lint_active else []

    return {
        "ok": True,
        "security_clean": len(security_flags) == 0,
        "security_flags": security_flags,
        "is_normative": is_normative,
        "replacements": replacements,
        "normalized_text": normalized,
        "gray_tokens": gray_tokens,
        "sha256": sha256_hex_py(normalized),
        "engine": "python",
    }


def _validate_and_build_tree(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
) -> tuple[
    list[str],
    list[dict[str, Any]],
    list[int | None],
    list[int],
    list[list[int]],
    list[int],
]:
    if num_vars < 0 or num_vars > 64:
        raise ValueError(f"num_vars ({num_vars}) must be in 0..=64")
    if base_polarity not in (0, 1):
        raise ValueError(f"base_polarity ({base_polarity}) must be 0 or 1")

    if not var_names:
        resolved_names = [f"v{i}" for i in range(num_vars)]
    elif len(var_names) == num_vars:
        resolved_names = [str(v) for v in var_names]
    else:
        raise ValueError(f"var_names length ({len(var_names)}) must match num_vars ({num_vars})")

    normalized_excs: list[dict[str, Any]] = []
    id_to_idx: dict[int, int] = {}
    for idx, exc in enumerate(exceptions):
        eid = int(exc["id"])
        pol = int(exc["polarity"])
        if pol not in (0, 1):
            raise ValueError(f"exception {eid} polarity ({pol}) must be 0 or 1")
        if eid in id_to_idx:
            raise ValueError(f"duplicate exception id {eid}")
        id_to_idx[eid] = idx
        dnf: list[list[int]] = []
        for raw_clause in exc.get("guard_dnf", []):
            clause: list[int] = []
            for raw_lit in raw_clause:
                lit = int(raw_lit)
                if lit == 0 or abs(lit) > num_vars:
                    raise ValueError(
                        f"exception {eid} literal {lit} out of range 1..={num_vars}"
                    )
                clause.append(lit)
            dnf.append(clause)
        parent_raw = exc.get("parent_id")
        normalized_excs.append(
            {
                "id": eid,
                "depth": int(exc.get("depth", 1)),
                "parent_id": int(parent_raw) if parent_raw is not None else None,
                "guard_dnf": dnf,
                "polarity": pol,
            }
        )

    n = len(normalized_excs)
    parent_idx: list[int | None] = [None] * n
    root_children: list[int] = []
    children: list[list[int]] = [[] for _ in range(n)]

    for idx, exc in enumerate(normalized_excs):
        pid = exc["parent_id"]
        if pid is None:
            root_children.append(idx)
        else:
            if pid not in id_to_idx:
                raise ValueError(f"exception {exc['id']} references unknown parent_id {pid}")
            p_idx = id_to_idx[pid]
            if p_idx == idx:
                raise ValueError(f"exception {exc['id']} cannot be its own parent")
            parent_idx[idx] = p_idx
            children[p_idx].append(idx)

    topo_order: list[int] = []
    queue: deque[int] = deque(root_children)
    while queue:
        u = queue.popleft()
        topo_order.append(u)
        for c in children[u]:
            queue.append(c)
    if len(topo_order) != n:
        raise ValueError("cycle detected in exception parent_id hierarchy")

    return resolved_names, normalized_excs, parent_idx, root_children, children, topo_order


def _guard_candidate_vars(guard_dnf: Sequence[Sequence[int]]) -> list[int]:
    out: list[int] = []
    for clause in guard_dnf:
        for lit in clause:
            v = abs(lit) - 1
            if v not in out:
                out.append(v)
    return out


def _msb_bits_to_state(state: int, num_vars: int, var_names: Sequence[str]) -> dict[str, bool]:
    return {
        var_names[v]: bool((state >> (num_vars - 1 - v)) & 1) for v in range(num_vars)
    }


def _build_msb_var_masks(num_vars: int) -> tuple[int, list[int]]:
    n_states = 1 << num_vars
    all_mask = (1 << n_states) - 1
    masks: list[int] = []
    for v in range(num_vars):
        bit_pos = num_vars - 1 - v
        block = 1 << bit_pos
        pattern = ((1 << block) - 1) << block
        width = block << 1
        while width < n_states:
            pattern |= pattern << width
            width <<= 1
        masks.append(pattern & all_mask)
    return all_mask, masks


def _combine_children_bitset(
    own_polarity: int,
    kids: Sequence[int],
    skip_idx: int | None,
    active: Sequence[int],
    eff: Sequence[int],
    all_mask: int,
) -> tuple[int, int]:
    seen_active = 0
    kid_color = 0
    conflict = 0
    for kid in kids:
        if kid == skip_idx:
            continue
        overlap = seen_active & active[kid]
        if overlap:
            conflict |= overlap & (kid_color ^ eff[kid])
        a = active[kid]
        kid_color = (a & eff[kid]) | ((all_mask ^ a) & kid_color)
        seen_active |= a
    own = all_mask if own_polarity == 1 else 0
    combined = (seen_active & kid_color) | ((all_mask ^ seen_active) & own)
    return combined, conflict


def _compute_root_without_bitset(
    skip_idx: int,
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    parent_idx: Sequence[int | None],
    root_children: Sequence[int],
    children: Sequence[Sequence[int]],
    active: Sequence[int],
    eff: Sequence[int],
    all_mask: int,
) -> int:
    overrides: dict[int, int] = {}
    cur_skip: int | None = skip_idx
    cur_parent = parent_idx[skip_idx]

    while cur_parent is not None:
        seen_active = 0
        kid_color = 0
        for kid in children[cur_parent]:
            if kid == cur_skip:
                continue
            kid_eff = overrides.get(kid, eff[kid])
            a = active[kid]
            kid_color = (a & kid_eff) | ((all_mask ^ a) & kid_color)
            seen_active |= a
        own = all_mask if exceptions[cur_parent]["polarity"] == 1 else 0
        overrides[cur_parent] = (seen_active & kid_color) | ((all_mask ^ seen_active) & own)
        cur_skip = None
        cur_parent = parent_idx[cur_parent]

    seen_active = 0
    kid_color = 0
    for kid in root_children:
        if kid == cur_skip:
            continue
        kid_eff = overrides.get(kid, eff[kid])
        a = active[kid]
        kid_color = (a & kid_eff) | ((all_mask ^ a) & kid_color)
        seen_active |= a
    own = all_mask if base_polarity == 1 else 0
    return (seen_active & kid_color) | ((all_mask ^ seen_active) & own)


def _find_bitset_flip_for_var(
    num_vars: int,
    var_names: Sequence[str],
    exc: dict[str, Any],
    var_idx: int,
    diff: int,
    require_inactive_before: int | None,
    root_eff: int,
) -> dict[str, Any] | None:
    bit_pos = num_vars - 1 - var_idx
    flip_mask = 1 << bit_pos
    remaining = diff
    while remaining:
        lsb = remaining & -remaining
        s1 = lsb.bit_length() - 1
        s0 = s1 ^ flip_mask
        c1 = (root_eff >> s1) & 1
        c0 = (root_eff >> s0) & 1
        inactive_ok = (
            True if require_inactive_before is None else (((require_inactive_before >> s0) & 1) == 0)
        )
        if c0 != c1 and inactive_ok:
            return {
                "exception_id": int(exc["id"]),
                "depth": int(exc["depth"]),
                "flipped_var": var_names[var_idx],
                "base_state": _msb_bits_to_state(s0, num_vars, var_names),
                "flipped_state": _msb_bits_to_state(s1, num_vars, var_names),
                "polarity_before": c0,
                "polarity_after": c1,
            }
        remaining ^= lsb
    return None


def _verify_partition_bitset(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    parent_idx: Sequence[int | None],
    root_children: Sequence[int],
    children: Sequence[Sequence[int]],
    topo_order: Sequence[int],
) -> dict[str, Any]:
    n_states = 1 << num_vars
    all_mask, var_masks = _build_msb_var_masks(num_vars)
    n_exc = len(exceptions)
    active = [0] * n_exc
    for idx in topo_order:
        g_mask = 0
        for clause in exceptions[idx]["guard_dnf"]:
            c_mask = all_mask
            for lit in clause:
                v = abs(lit) - 1
                c_mask &= var_masks[v] if lit > 0 else (all_mask ^ var_masks[v])
            g_mask |= c_mask
        p_idx = parent_idx[idx]
        active[idx] = g_mask if p_idx is None else (active[p_idx] & g_mask)

    eff = [0] * n_exc
    total_conflict = 0
    for idx in reversed(topo_order):
        node_eff, local_conflict = _combine_children_bitset(
            int(exceptions[idx]["polarity"]),
            children[idx],
            None,
            active,
            eff,
            all_mask,
        )
        eff[idx] = node_eff
        total_conflict |= local_conflict

    root_eff, root_conflict = _combine_children_bitset(
        base_polarity,
        root_children,
        None,
        active,
        eff,
        all_mask,
    )
    total_conflict |= root_conflict

    has_conflict = total_conflict != 0
    conflict_witness: dict[str, bool] | None = None
    if has_conflict:
        first_state = (total_conflict & -total_conflict).bit_length() - 1
        conflict_witness = _msb_bits_to_state(first_state, num_vars, var_names)

    white_fraction = root_eff.bit_count() / float(n_states)
    black_fraction = 1.0 - white_fraction

    vacuous_ids: list[int] = []
    flip_witnesses: list[dict[str, Any]] = []
    exc_order = sorted(range(n_exc), key=lambda i: (int(exceptions[i]["depth"]), int(exceptions[i]["id"])))

    for idx in exc_order:
        root_without = _compute_root_without_bitset(
            idx,
            base_polarity,
            exceptions,
            parent_idx,
            root_children,
            children,
            active,
            eff,
            all_mask,
        )
        diff = active[idx] & (root_eff ^ root_without)
        if diff == 0:
            vacuous_ids.append(int(exceptions[idx]["id"]))
            continue

        if num_vars == 0:
            continue
        exc = exceptions[idx]
        guard_vars = _guard_candidate_vars(exc["guard_dnf"])
        witness: dict[str, Any] | None = None
        for v in guard_vars:
            witness = _find_bitset_flip_for_var(
                num_vars, var_names, exc, v, diff, active[idx], root_eff
            )
            if witness is not None:
                break
        if witness is None:
            for v in range(num_vars):
                witness = _find_bitset_flip_for_var(
                    num_vars, var_names, exc, v, diff, active[idx], root_eff
                )
                if witness is not None:
                    break
        if witness is None:
            for v in range(num_vars):
                witness = _find_bitset_flip_for_var(
                    num_vars, var_names, exc, v, diff, None, root_eff
                )
                if witness is not None:
                    break
        if witness is not None:
            flip_witnesses.append(witness)

    vacuous_ids.sort()
    return {
        "ok": True,
        "tier_used": "bitset",
        "is_total_2color": not has_conflict,
        "has_sibling_conflict": has_conflict,
        "conflict_witness": conflict_witness,
        "vacuous_exception_ids": vacuous_ids,
        "white_fraction": white_fraction,
        "black_fraction": black_fraction,
        "bdd_nodes": 0,
        "flip_witnesses": flip_witnesses,
        "engine": "python",
    }


class _RobddManager:
    """Hash-consed ROBDD manager matching ``rust/src/bdd.rs`` 1:1."""

    def __init__(self, num_vars: int) -> None:
        self.num_vars = num_vars
        self.nodes: list[tuple[int, int, int]] = [(255, 0, 0), (255, 1, 1)]
        self.unique: dict[tuple[int, int, int], int] = {}
        self.ite_cache: dict[tuple[int, int, int], int] = {}
        self.not_cache: dict[int, int] = {}
        self.restrict_cache: dict[tuple[int, int, bool], int] = {}

    def node_count(self) -> int:
        return len(self.nodes)

    def mk(self, var: int, low: int, high: int) -> int:
        if low == high:
            return low
        key = (var, low, high)
        existing = self.unique.get(key)
        if existing is not None:
            return existing
        node_id = len(self.nodes)
        self.nodes.append(key)
        self.unique[key] = node_id
        return node_id

    def var_node(self, var: int) -> int:
        return self.mk(var, 0, 1)

    def neg(self, f: int) -> int:
        if f == 0:
            return 1
        if f == 1:
            return 0
        cached = self.not_cache.get(f)
        if cached is not None:
            return cached
        var, low, high = self.nodes[f]
        res = self.mk(var, self.neg(low), self.neg(high))
        self.not_cache[f] = res
        return res

    def ite(self, f: int, g: int, h: int) -> int:
        if f == 1:
            return g
        if f == 0:
            return h
        if g == h:
            return g
        if g == 1 and h == 0:
            return f
        if g == 0 and h == 1:
            return self.neg(f)
        if g == f:
            g = 1
        if h == f:
            h = 0
        key = (f, g, h)
        cached = self.ite_cache.get(key)
        if cached is not None:
            return cached

        nf = self.nodes[f]
        ng = self.nodes[g]
        nh = self.nodes[h]
        top = min(nf[0], ng[0], nh[0])

        f0, f1 = (nf[1], nf[2]) if nf[0] == top else (f, f)
        g0, g1 = (ng[1], ng[2]) if ng[0] == top else (g, g)
        h0, h1 = (nh[1], nh[2]) if nh[0] == top else (h, h)

        res = self.mk(top, self.ite(f0, g0, h0), self.ite(f1, g1, h1))
        self.ite_cache[key] = res
        return res

    def and_(self, f: int, g: int) -> int:
        if f == 0 or g == 0:
            return 0
        if f == 1:
            return g
        if g == 1 or f == g:
            return f
        return self.ite(f, g, 0)

    def or_(self, f: int, g: int) -> int:
        if f == 1 or g == 1:
            return 1
        if f == 0:
            return g
        if g == 0 or f == g:
            return f
        return self.ite(f, 1, g)

    def xor(self, f: int, g: int) -> int:
        if f == 0:
            return g
        if g == 0:
            return f
        if f == 1:
            return self.neg(g)
        if g == 1:
            return self.neg(f)
        if f == g:
            return 0
        return self.ite(f, self.neg(g), g)

    def restrict(self, f: int, target_var: int, val: bool) -> int:
        if f <= 1:
            return f
        var, low, high = self.nodes[f]
        if var > target_var:
            return f
        if var == target_var:
            return high if val else low
        key = (f, target_var, val)
        cached = self.restrict_cache.get(key)
        if cached is not None:
            return cached
        res = self.mk(var, self.restrict(low, target_var, val), self.restrict(high, target_var, val))
        self.restrict_cache[key] = res
        return res

    def any_sat(self, f: int) -> list[bool] | None:
        if f == 0:
            return None
        assignment = [False] * self.num_vars
        curr = f
        while curr != 1:
            var, low, high = self.nodes[curr]
            if low != 0:
                assignment[var] = False
                curr = low
            else:
                assignment[var] = True
                curr = high
        return assignment

    def eval_point(self, f: int, assignment: Sequence[bool]) -> int:
        curr = f
        while curr > 1:
            var, low, high = self.nodes[curr]
            curr = high if assignment[var] else low
        return curr

    def sat_fraction(self, f: int) -> float:
        memo: dict[int, float] = {0: 0.0, 1: 1.0}

        def _rec(u: int) -> float:
            if u in memo:
                return memo[u]
            _, lo, hi = self.nodes[u]
            p = 0.5 * _rec(lo) + 0.5 * _rec(hi)
            memo[u] = p
            return p

        return _rec(f)


def _combine_children_bdd(
    mgr: _RobddManager,
    own_polarity: int,
    kids: Sequence[int],
    skip_idx: int | None,
    active: Sequence[int],
    eff: Sequence[int],
) -> tuple[int, int]:
    seen_active = 0
    kid_color = 0
    conflict = 0
    for kid in kids:
        if kid == skip_idx:
            continue
        overlap = mgr.and_(seen_active, active[kid])
        if overlap != 0:
            disagree = mgr.and_(overlap, mgr.xor(kid_color, eff[kid]))
            conflict = mgr.or_(conflict, disagree)
        kid_color = mgr.ite(active[kid], eff[kid], kid_color)
        seen_active = mgr.or_(seen_active, active[kid])
    own = 1 if own_polarity == 1 else 0
    return mgr.ite(seen_active, kid_color, own), conflict


def _compute_root_without_bdd(
    mgr: _RobddManager,
    skip_idx: int,
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    parent_idx: Sequence[int | None],
    root_children: Sequence[int],
    children: Sequence[Sequence[int]],
    active: Sequence[int],
    eff: Sequence[int],
) -> int:
    overrides: dict[int, int] = {}
    cur_skip: int | None = skip_idx
    cur_parent = parent_idx[skip_idx]

    while cur_parent is not None:
        seen_active = 0
        kid_color = 0
        for kid in children[cur_parent]:
            if kid == cur_skip:
                continue
            kid_eff = overrides.get(kid, eff[kid])
            kid_color = mgr.ite(active[kid], kid_eff, kid_color)
            seen_active = mgr.or_(seen_active, active[kid])
        own = 1 if exceptions[cur_parent]["polarity"] == 1 else 0
        overrides[cur_parent] = mgr.ite(seen_active, kid_color, own)
        cur_skip = None
        cur_parent = parent_idx[cur_parent]

    seen_active = 0
    kid_color = 0
    for kid in root_children:
        if kid == cur_skip:
            continue
        kid_eff = overrides.get(kid, eff[kid])
        kid_color = mgr.ite(active[kid], kid_eff, kid_color)
        seen_active = mgr.or_(seen_active, active[kid])
    own = 1 if base_polarity == 1 else 0
    return mgr.ite(seen_active, kid_color, own)


def _find_bdd_flip_for_var(
    mgr: _RobddManager,
    num_vars: int,
    var_names: Sequence[str],
    exc: dict[str, Any],
    var_idx: int,
    diff: int,
    require_active_toggle: int | None,
    root_eff: int,
) -> dict[str, Any] | None:
    df = mgr.xor(mgr.restrict(root_eff, var_idx, False), mgr.restrict(root_eff, var_idx, True))
    cand = mgr.and_(diff, df)
    if require_active_toggle is not None:
        da = mgr.xor(
            mgr.restrict(require_active_toggle, var_idx, False),
            mgr.restrict(require_active_toggle, var_idx, True),
        )
        cand = mgr.and_(cand, da)
    s1 = mgr.any_sat(cand)
    if s1 is None:
        return None
    s0 = list(s1)
    s0[var_idx] = not s1[var_idx]
    return {
        "exception_id": int(exc["id"]),
        "depth": int(exc["depth"]),
        "flipped_var": var_names[var_idx],
        "base_state": {var_names[i]: s0[i] for i in range(num_vars)},
        "flipped_state": {var_names[i]: s1[i] for i in range(num_vars)},
        "polarity_before": mgr.eval_point(root_eff, s0),
        "polarity_after": mgr.eval_point(root_eff, s1),
    }


def _verify_partition_robdd(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    parent_idx: Sequence[int | None],
    root_children: Sequence[int],
    children: Sequence[Sequence[int]],
    topo_order: Sequence[int],
) -> dict[str, Any]:
    mgr = _RobddManager(num_vars)
    var_bdds = [mgr.var_node(v) for v in range(num_vars)]
    n_exc = len(exceptions)
    active = [0] * n_exc
    for idx in topo_order:
        g_bdd = 0
        for clause in exceptions[idx]["guard_dnf"]:
            c_bdd = 1
            for lit in clause:
                v = abs(lit) - 1
                lit_bdd = var_bdds[v] if lit > 0 else mgr.neg(var_bdds[v])
                c_bdd = mgr.and_(c_bdd, lit_bdd)
                if c_bdd == 0:
                    break
            g_bdd = mgr.or_(g_bdd, c_bdd)
            if g_bdd == 1:
                break
        p_idx = parent_idx[idx]
        active[idx] = g_bdd if p_idx is None else mgr.and_(active[p_idx], g_bdd)

    eff = [0] * n_exc
    total_conflict = 0
    for idx in reversed(topo_order):
        node_eff, local_conflict = _combine_children_bdd(
            mgr,
            int(exceptions[idx]["polarity"]),
            children[idx],
            None,
            active,
            eff,
        )
        eff[idx] = node_eff
        total_conflict = mgr.or_(total_conflict, local_conflict)

    root_eff, root_conflict = _combine_children_bdd(
        mgr,
        base_polarity,
        root_children,
        None,
        active,
        eff,
    )
    total_conflict = mgr.or_(total_conflict, root_conflict)

    has_conflict = total_conflict != 0
    sat_conflict = mgr.any_sat(total_conflict)
    conflict_witness = (
        {var_names[i]: sat_conflict[i] for i in range(num_vars)}
        if sat_conflict is not None
        else None
    )

    white_fraction = mgr.sat_fraction(root_eff)
    black_fraction = 1.0 - white_fraction

    vacuous_ids: list[int] = []
    flip_witnesses: list[dict[str, Any]] = []
    exc_order = sorted(range(n_exc), key=lambda i: (int(exceptions[i]["depth"]), int(exceptions[i]["id"])))

    for idx in exc_order:
        root_without = _compute_root_without_bdd(
            mgr,
            idx,
            base_polarity,
            exceptions,
            parent_idx,
            root_children,
            children,
            active,
            eff,
        )
        diff = mgr.and_(active[idx], mgr.xor(root_eff, root_without))
        if diff == 0:
            vacuous_ids.append(int(exceptions[idx]["id"]))
            continue

        if num_vars == 0:
            continue
        exc = exceptions[idx]
        guard_vars = _guard_candidate_vars(exc["guard_dnf"])
        witness: dict[str, Any] | None = None
        for v in guard_vars:
            witness = _find_bdd_flip_for_var(
                mgr, num_vars, var_names, exc, v, diff, active[idx], root_eff
            )
            if witness is not None:
                break
        if witness is None:
            for v in range(num_vars):
                witness = _find_bdd_flip_for_var(
                    mgr, num_vars, var_names, exc, v, diff, active[idx], root_eff
                )
                if witness is not None:
                    break
        if witness is None:
            for v in range(num_vars):
                witness = _find_bdd_flip_for_var(
                    mgr, num_vars, var_names, exc, v, diff, None, root_eff
                )
                if witness is not None:
                    break
        if witness is not None:
            flip_witnesses.append(witness)

    vacuous_ids.sort()
    return {
        "ok": True,
        "tier_used": "robdd",
        "is_total_2color": not has_conflict,
        "has_sibling_conflict": has_conflict,
        "conflict_witness": conflict_witness,
        "vacuous_exception_ids": vacuous_ids,
        "white_fraction": white_fraction,
        "black_fraction": black_fraction,
        "bdd_nodes": mgr.node_count(),
        "flip_witnesses": flip_witnesses,
        "engine": "python",
    }


def verify_partition_py(
    num_vars: int,
    var_names: Sequence[str],
    base_polarity: int,
    exceptions: Sequence[dict[str, Any]],
    *,
    force_tier: str | None = None,
) -> dict[str, Any]:
    """Pure-Python dual-tier 2-color Boolean partition prover (bitset <= 16, ROBDD <= 64)."""
    resolved_names, normalized_excs, parent_idx, root_children, children, topo_order = (
        _validate_and_build_tree(num_vars, var_names, base_polarity, exceptions)
    )
    use_robdd = (force_tier == "robdd") or (force_tier is None and num_vars > 16)
    if force_tier == "bitset" and num_vars > 16:
        raise ValueError(f"bitset tier supports at most 16 variables, got {num_vars}")
    if not use_robdd:
        return _verify_partition_bitset(
            num_vars,
            resolved_names,
            base_polarity,
            normalized_excs,
            parent_idx,
            root_children,
            children,
            topo_order,
        )
    return _verify_partition_robdd(
        num_vars,
        resolved_names,
        base_polarity,
        normalized_excs,
        parent_idx,
        root_children,
        children,
        topo_order,
    )
