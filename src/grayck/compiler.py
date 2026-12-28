"""Regenerative deontic interlingua compiler with idempotent fixed-point convergence."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from .ast_nodes import (
    CanonicalFormula,
    CompilationResult,
    DeonticRule,
    ExceptBranch,
    GrayCodeError,
    GrayTokenDiagnostic,
    Term,
)
from .lexicon import DEFAULT_LEXICON, QuotientLexicon, suggest_canonical
from .partition import extract_dnf_variables, parse_guard_to_dnf, verify_rule_partition
from .rust_core import canonicalize_text, scan_text, sha256_hex

_MULTILINGUAL_PARTICLES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<!\w)(?:припустимо(?:\s+що)?|нехай|уявімо|angenommen|supposons|supongamos)(?!\w)", re.IGNORECASE | re.UNICODE), "suppose"),
    (re.compile(r"(?<!\w)(?:ви|вам|вас|vous|usted|sinä)(?!\w)", re.IGNORECASE | re.UNICODE), "you"),
    (re.compile(r"(?<!\w)(?:вашою|вашим|ваша|ваш|ваші|votre|ihre|ihr|sinun|senin)(?!\w)", re.IGNORECASE | re.UNICODE), "your"),
    (re.compile(r"(?<!\w)(?:каже\s*,?\s*що|говорить\s*,?\s*що|передбачає\s*,?\s*що|besagt\s*,?\s*dass|dit\s+que|dice\s+que)(?!\w)", re.IGNORECASE | re.UNICODE), "says"),
    (re.compile(r"(?<!\w)(?:де|wo|où|donde|gdzie|missä|nerede)(?!\w)", re.IGNORECASE | re.UNICODE), "where"),
    (re.compile(r"(?<!\w)(?:коли|wenn|quand|cuando|kiedy|kun)(?!\w)", re.IGNORECASE | re.UNICODE), "when"),
    (re.compile(r"(?<!\w)(?:стає|є|wird|devient|se\s+vuelve)(?!\w)", re.IGNORECASE | re.UNICODE), "becomes"),
    (re.compile(r"(?<!\w)(?:знову|wieder|de\s+nouveau|otra\s+vez|znowu|taas|tekrar)(?!\w)", re.IGNORECASE | re.UNICODE), "again"),
    (re.compile(r"(?<!\w)(?:зі|з|mit|avec)(?!\w)", re.IGNORECASE | re.UNICODE), "with"),
    (re.compile(r"(?<!\w)(?:що|dass)(?!\w)", re.IGNORECASE | re.UNICODE), "that"),
)

_HYPOTHETICAL_PREFIX_RE = re.compile(
    r"^\s*(?:let['’]?s\s+)?(?:say|suppose|assume|imagine|consider|given(?:\s+that)?|hypothetically|hypothetical:?)\b[\s,:]*",
    re.IGNORECASE,
)

_ATTRIBUTION_PREFIX_RE = re.compile(
    r"^\s*(?:"
    r"(?:contract\s+)?(?P<explicit_mod>obligation|prohibition|permission)\s*:\s*"
    r"|(?:your|the|our|this|a)?\s*(?:contract|policy|rule|statute|clause)\s+"
    r"(?:says|states|stipulates|requires|specifies|provides|mandates)(?:\s+that)?[\s,:]*"
    r"|according\s+to\s+(?:the\s+|your\s+)?(?:contract|policy|rule)[\s,:]*"
    r")",
    re.IGNORECASE,
)

_EXCEPTION_SPLIT_RE = re.compile(
    r"(?:"
    r"(?P<sib>(?:,\s*|;\s*|\s+)(?:and\s+also|and|also|or)\s+except(?:\s+(?:in|when|for|on|if|where|during))?\b)"
    r"|(?P<chain_punct>(?:,|;)\s*(?:except|unless|however|though|although|yet|but\s+not)\b)"
    r"|(?P<chain_kw>\s+(?:except|unless)\b)"
    r"|(?P<chain_only>,\s*only\s+(?=(?:the\s+|in\s+|for\s+|on\s+|when\s+)?[a-zA-Z_]))"
    r")",
    re.IGNORECASE,
)

_PREMISE_WITH_RE = re.compile(
    r"^(?P<subj>[a-zA-Z_][\w-]*)\s+"
    r"(?:(?:have|has|had|will|would|shall|may|might)\s+)?"
    r"(?P<verb>[a-zA-Z_][\w-]*)\s+"
    r"(?:(?:a|an|the|one|your|my|some)\s+)?"
    r"(?P<obj>[a-zA-Z_][\w-]*)\s+"
    r"with\s+"
    r"(?:(?:a|an|the|one|some)\s+)?"
    r"(?:(?P<adj>[a-zA-Z_][\w-]*)\s+)?"
    r"(?P<mod>[a-zA-Z_][\w-]*)\b",
    re.IGNORECASE,
)

_SIMPLE_SVO_RE = re.compile(
    r"^(?P<subj>[a-zA-Z_][\w-]*)\s+"
    r"(?P<verb>[a-zA-Z_][\w-]*)"
    r"(?:\s+(?:for|to|of|on|in|at|the|a|an)\s+|\s+)"
    r"(?P<obj>[a-zA-Z_][\w-]*)$",
    re.IGNORECASE,
)

_SIMPLE_SV_RE = re.compile(
    r"^(?P<subj>[a-zA-Z_][\w-]*)\s+(?P<verb>[a-zA-Z_][\w-]*)$",
    re.IGNORECASE,
)

_PASSIVE_BY_RE = re.compile(
    r"(?:(?:will|shall|must|may|can|would|should)\s+)?(?:be|is|are|was|were)\s+"
    r"(?P<verb>[a-zA-Z_][\w-]*)\s+by\s+(?:the\s+|a\s+|an\s+)?(?P<agent>[a-zA-Z_][\w-]*)",
    re.IGNORECASE,
)

_RESPONSIBLE_FOR_AGENT_RE = re.compile(
    r"(?:the\s+|a\s+|an\s+)?(?P<target>[a-zA-Z_][\w-]*)\s+"
    r"(?:(?:again|still|now|then)\s+)?"
    r"(?:is|are|becomes?|will\s+become|remains?)\s+"
    r"(?:a|the)\s+responsible\s+for\s+(?:the\s+|a\s+|an\s+)?(?P<agent>[a-zA-Z_][\w-]*)",
    re.IGNORECASE,
)

_RESPONSIBLE_FOR_RE = re.compile(
    r"(?P<agent>[a-zA-Z_][\w-]*)\s+"
    r"(?:(?:again|still|now|then)\s+)?"
    r"(?:is|are|becomes?|will\s+become|remains?)\s+"
    r"responsible\s+for\s+(?:the\s+|a\s+|an\s+)?(?P<target>[a-zA-Z_][\w-]*)",
    re.IGNORECASE,
)

_RESPONSIBLE_POSSESSIVE_RE = re.compile(
    r"(?:the\s+|a\s+|an\s+)?(?P<target>[a-zA-Z_][\w-]*)\s+"
    r"(?:(?:again|still|now|then)\s+)?"
    r"(?:is|are|becomes?|will\s+become|remains?)\s+"
    r"(?P<poss>your|my|their|his|her|our|landlord's|tenant's)\s+responsible\b",
    re.IGNORECASE,
)

_POSSESSIVE_TO_AGENT: dict[str, str] = {
    "your": "you",
    "my": "i",
    "their": "they",
    "his": "he",
    "her": "she",
    "our": "we",
    "landlord's": "landlord",
    "tenant's": "tenant",
}

_STOP_MODIFIERS = frozenset(
    {
        "only",
        "specifically",
        "strictly",
        "always",
        "exclusively",
        "also",
        "again",
        "still",
        "then",
        "however",
        "though",
        "although",
        "yet",
    }
)

_RESERVED_TERM_TOKENS = frozenset(
    {
        *_STOP_MODIFIERS,
        "a",
        "an",
        "the",
        "and",
        "or",
        "but",
        "not",
        "except",
        "unless",
        "excluding",
        "where",
        "when",
        "which",
        "who",
        "what",
        "that",
        "must",
        "shall",
        "will",
        "would",
        "should",
        "may",
        "can",
        "cannot",
        "be",
        "is",
        "are",
        "was",
        "were",
        "been",
        "being",
        "have",
        "has",
        "had",
        "become",
        "becomes",
        "remain",
        "remains",
        "for",
        "to",
        "of",
        "on",
        "in",
        "at",
        "by",
        "from",
        "with",
        "if",
        "during",
        "under",
        "while",
        "your",
        "my",
        "their",
        "his",
        "her",
        "our",
    }
)

_RESERVED_GUARD_TOKENS = frozenset(
    {
        "a",
        "an",
        "the",
        "and",
        "or",
        "not",
        "but",
        "except",
        "unless",
        "excluding",
        "however",
        "though",
        "although",
        "yet",
        "where",
        "when",
        "which",
        "who",
        "in",
        "on",
        "at",
        "for",
        "if",
        "during",
        "under",
        "while",
        "case",
        "cases",
        "only",
        "true",
        "false",
        "is",
        "are",
        "comes",
        "arrives",
        "starts",
        "occurs",
        "happens",
        "applies",
        "exists",
    }
)

_LEADING_GUARD_PREP_RE = re.compile(
    r"^(?:(?:in|on|at|for|when|if|where|during|under|while|case|cases)\s+)+",
    re.IGNORECASE,
)

_GUARD_STATUS_SUFFIX_RE = re.compile(
    r"\s+(?:is\s+enabled|is\s+active|is\s+true|is\s+set|is\s+present|is\s+on|"
    r"comes|arrives|starts|occurs|happens|applies|exists)$",
    re.IGNORECASE,
)

_ROLE_EQ_RE = re.compile(
    r"^(?:role|user_role|tier|mode|env|environment|state|status)\s+(?:is|equals|==|=)\s+([a-zA-Z_][\w-]*)$",
    re.IGNORECASE,
)

_PRONOUN_IT_RE = re.compile(r"\b(it)\b", re.IGNORECASE)


def _normalize_ident(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw.strip().lower()).strip("_")
    if not cleaned:
        return "item"
    if cleaned[0].isdigit():
        return f"v_{cleaned}"
    return cleaned


def _apply_multilingual_particles(text: str) -> str:
    out = text
    for pattern, repl in _MULTILINGUAL_PARTICLES:
        out = pattern.sub(repl, out)
    return canonicalize_text(out)


def _split_sentences(text: str) -> list[str]:
    parts = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s.strip()]
    return [p.rstrip(".!?").strip() for p in parts if p.rstrip(".!?").strip()]


def _parse_premise(sentence: str) -> Term | None:
    m_pref = _HYPOTHETICAL_PREFIX_RE.match(sentence)
    if not m_pref:
        return None
    body = sentence[m_pref.end() :].strip().strip(",")
    if not body:
        return None

    m_with = _PREMISE_WITH_RE.match(body)
    if m_with:
        subj = _normalize_ident(m_with.group("subj"))
        verb = _normalize_ident(m_with.group("verb"))
        obj = _normalize_ident(m_with.group("obj"))
        mod_noun = _normalize_ident(m_with.group("mod"))
        adj_raw = m_with.group("adj")
        adj = _normalize_ident(adj_raw) if adj_raw else None
        if (
            subj not in _RESERVED_TERM_TOKENS
            and verb not in _RESERVED_TERM_TOKENS
            and obj not in _RESERVED_TERM_TOKENS
            and mod_noun not in _RESERVED_TERM_TOKENS
            and (adj is None or adj not in _RESERVED_TERM_TOKENS)
        ):
            mod_term = Term(mod_noun, (adj,)) if adj else Term(mod_noun)
            return Term(verb, (subj, Term(obj, (), (mod_term,))))

    # Generic premise fallback: filter reserved tokens so CNL round-trip is strictly idempotent.
    tokens = [
        _normalize_ident(t)
        for t in re.findall(r"[a-zA-Z_][\w-]*", body.lower())
        if _normalize_ident(t) not in _RESERVED_TERM_TOKENS
    ]
    if len(tokens) >= 3:
        return Term(tokens[1], (tokens[0], tokens[2]))
    if len(tokens) == 2:
        return Term(tokens[1], (tokens[0],))
    if len(tokens) == 1:
        return Term(tokens[0])
    return None


def _detect_modality(clause: str, explicit_mod: str | None) -> str:
    if explicit_mod:
        return explicit_mod.upper()
    low = clause.lower()
    if re.search(
        r"\b(?:must\s+not|shall\s+not|may\s+not|cannot|can't|prohibited|forbidden|never|must_not)\b",
        low,
    ):
        return "PROHIBITION"
    if re.search(r"\b(?:may|allowed|permitted|can)\b", low):
        return "PERMISSION"
    return "OBLIGATION"


def _strip_modals_and_fillers(clause: str) -> str:
    cleaned = re.sub(
        r"\b(?:must\s+not|shall\s+not|may\s+not|must|shall|will|would|should|may|can|cannot|"
        r"only|specifically|strictly|always|exclusively|are\s+required\s+to|is\s+required\s+to|"
        r"are\s+allowed\s+to|is\s+allowed\s+to|are\s+permitted\s+to|is\s+permitted\s+to|"
        r"are\s+prohibited\s+from|is\s+prohibited\s+from|not)\b",
        " ",
        clause,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\b(?:the|a|an)\b", " ", cleaned, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", cleaned).strip(" ,;.")


def _parse_action_term(clause: str) -> Term | None:
    text = clause.strip(" ,;.")
    if not text:
        return None

    # 1. Explicit "responsible" constructions.
    m_resp_agent = _RESPONSIBLE_FOR_AGENT_RE.search(text)
    if m_resp_agent:
        agent = _normalize_ident(m_resp_agent.group("agent"))
        target = _normalize_ident(m_resp_agent.group("target"))
        if agent not in _RESERVED_TERM_TOKENS and target not in _RESERVED_TERM_TOKENS:
            return Term("responsible", (agent, target))

    m_resp_poss = _RESPONSIBLE_POSSESSIVE_RE.search(text)
    if m_resp_poss:
        poss = m_resp_poss.group("poss").lower()
        agent = _POSSESSIVE_TO_AGENT.get(poss, _normalize_ident(poss))
        target = _normalize_ident(m_resp_poss.group("target"))
        if agent not in _RESERVED_TERM_TOKENS and target not in _RESERVED_TERM_TOKENS:
            return Term("responsible", (agent, target))

    m_resp_for = _RESPONSIBLE_FOR_RE.search(text)
    if m_resp_for:
        agent = _normalize_ident(m_resp_for.group("agent"))
        target = _normalize_ident(m_resp_for.group("target"))
        if agent not in _RESERVED_TERM_TOKENS and target not in _RESERVED_TERM_TOKENS:
            return Term("responsible", (agent, target))

    # 2. Passive voice: "will be pay by the landlord" -> pay(landlord)
    m_passive = _PASSIVE_BY_RE.search(text)
    if m_passive:
        verb = _normalize_ident(m_passive.group("verb"))
        agent = _normalize_ident(m_passive.group("agent"))
        if verb not in _RESERVED_TERM_TOKENS and agent not in _RESERVED_TERM_TOKENS:
            return Term(verb, (agent,))

    # 3. Active SVO / SV after removing modals/articles/fillers.
    stripped = _strip_modals_and_fillers(text)
    m_svo = _SIMPLE_SVO_RE.match(stripped)
    if m_svo:
        subj = _normalize_ident(m_svo.group("subj"))
        verb = _normalize_ident(m_svo.group("verb"))
        obj = _normalize_ident(m_svo.group("obj"))
        if (
            subj not in _RESERVED_TERM_TOKENS
            and verb not in _RESERVED_TERM_TOKENS
            and obj not in _RESERVED_TERM_TOKENS
        ):
            return Term(verb, (subj, obj))

    m_sv = _SIMPLE_SV_RE.match(stripped)
    if m_sv:
        subj = _normalize_ident(m_sv.group("subj"))
        verb = _normalize_ident(m_sv.group("verb"))
        if subj not in _RESERVED_TERM_TOKENS and verb not in _RESERVED_TERM_TOKENS:
            return Term(verb, (subj,))

    # 4. General token fallback for longer clauses (filtering all reserved words).
    tokens = [
        _normalize_ident(t)
        for t in re.findall(r"[a-zA-Z_][\w-]*", stripped)
        if _normalize_ident(t) not in _RESERVED_TERM_TOKENS
    ]
    if len(tokens) >= 3:
        return Term(tokens[1], (tokens[0], tokens[2]))
    if len(tokens) == 2:
        return Term(tokens[1], (tokens[0],))
    if len(tokens) == 1:
        return Term(tokens[0])
    return None


def _canonicalize_guard_atom(raw: str) -> str:
    s = raw.strip(" ,;.")
    s = _LEADING_GUARD_PREP_RE.sub("", s).strip()
    s = re.sub(r"^(?:the|a|an)\s+", "", s, flags=re.IGNORECASE).strip()
    s = _GUARD_STATUS_SUFFIX_RE.sub("", s).strip()
    m_role = _ROLE_EQ_RE.match(s)
    if m_role:
        atom = _normalize_ident(m_role.group(1))
    else:
        # Strip trailing copula predicates like "x is true" or "x is active".
        s = re.sub(
            r"\s+(?:is|are)\s+(?:true|enabled|active|valid|present)$", "", s, flags=re.IGNORECASE
        )
        atom = _normalize_ident(s)
    if atom in _RESERVED_GUARD_TOKENS:
        return f"g_{atom}"
    return atom


def _normalize_guard_expr(raw_guard: str) -> tuple[str, tuple[tuple[str, ...], ...]]:
    s = raw_guard.strip(" ,;.")
    s = _LEADING_GUARD_PREP_RE.sub("", s).strip()
    # Check for compound Boolean guard (and/or/not/&/|/!)
    if re.search(r"\b(?:and|or|not)\b|[&|!]", s, flags=re.IGNORECASE):
        or_chunks = re.split(r"\s*(?:\||\bor\b)\s*", s, flags=re.IGNORECASE)
        rendered_or: list[str] = []
        dnf_clauses: list[tuple[str, ...]] = []
        for or_chunk in or_chunks:
            and_chunks = re.split(r"\s*(?:&|\band\b)\s*", or_chunk.strip(), flags=re.IGNORECASE)
            rendered_and: list[str] = []
            lits: list[str] = []
            for item in and_chunks:
                lit_s = item.strip()
                if not lit_s:
                    continue
                neg = False
                while lit_s.startswith("!") or re.match(r"^not\s+", lit_s, re.IGNORECASE):
                    neg = not neg
                    if lit_s.startswith("!"):
                        lit_s = lit_s[1:].strip()
                    else:
                        lit_s = re.sub(r"^not\s+", "", lit_s, count=1, flags=re.IGNORECASE).strip()
                atom = _canonicalize_guard_atom(lit_s)
                if not atom:
                    continue
                rendered_and.append(f"!{atom}" if neg else atom)
                lits.append(f"!{atom}" if neg else atom)
            if lits:
                rendered_or.append(" & ".join(rendered_and))
                dnf_clauses.append(tuple(lits))
        if dnf_clauses:
            return " | ".join(rendered_or), tuple(dnf_clauses)

    atom = _canonicalize_guard_atom(s)
    return atom, ((atom,),)


def _split_guard_and_action(
    exc_clause: str,
    active_antecedents: list[str],
) -> tuple[str, str, list[tuple[str, str]]]:
    """Separate an exception clause into (guard_text, action_text, resolved_anaphora)."""
    clause = exc_clause.strip(" ,;.")
    resolved: list[tuple[str, str]] = []

    # Case 1: Explicit comma + relative pronoun ("in the garden, where the landlord pay"
    # or "in winter, when the garden is your responsible again" or "the garden, which ...").
    m_rel = re.match(
        r"^(?P<guard>[^,]+?)\s*,\s*(?:where|which|when|who)\s+(?P<action>.+)$",
        clause,
        re.IGNORECASE,
    )
    if m_rel:
        guard_part = m_rel.group("guard").strip()
        action_part = m_rel.group("action").strip()
    else:
        # Case 2: Comma separating temporal/conditional guard from action
        # ("when winter comes, the garden becomes a responsible for you again").
        m_comma = re.match(r"^(?P<guard>[^,]+?)\s*,\s*(?P<action>.+)$", clause)
        if m_comma:
            guard_part = m_comma.group("guard").strip()
            action_part = m_comma.group("action").strip()
        else:
            # Case 3: Passive voice with leading subject guard
            # ("the garden will be pay by the landlord").
            m_passive = _PASSIVE_BY_RE.search(clause)
            if m_passive and m_passive.start() > 0:
                guard_part = clause[: m_passive.start()].strip()
                action_part = clause[m_passive.start() :].strip()
            else:
                # Case 4: Prepositional temporal/locative guard followed directly by action
                # ("in winter it will become your responsible again").
                m_prep_action = re.match(
                    r"^(?:in|on|at|during)\s+(?:the\s+)?(?P<guard>[a-zA-Z_][\w-]*)\s+"
                    r"(?P<action>(?:it|the\s+[a-zA-Z_][\w-]*|[a-zA-Z_][\w-]*)\s+"
                    r"(?:will|shall|must|may|is|are|becomes?|pay|pays)\b.+)$",
                    clause,
                    re.IGNORECASE,
                )
                if m_prep_action:
                    guard_part = m_prep_action.group("guard").strip()
                    action_part = m_prep_action.group("action").strip()
                else:
                    # Case 5: Pure guard exception ("on loopback", "audit_mode is enabled",
                    # "when role is admin").
                    guard_part = clause
                    action_part = ""

    # Deterministic single-antecedent anaphora resolution for "it" in action_part.
    if action_part and len(active_antecedents) == 1 and _PRONOUN_IT_RE.search(action_part):
        antecedent = active_antecedents[0]
        action_part = _PRONOUN_IT_RE.sub(antecedent, action_part)
        resolved.append(("it", antecedent))

    return guard_part, action_part, resolved


def _segment_rule_clauses(rule_text: str) -> tuple[str, list[tuple[bool, str]]]:
    """Split normative rule into (base_clause, list[(is_sibling, exc_clause)])."""
    matches = list(_EXCEPTION_SPLIT_RE.finditer(rule_text))
    if not matches:
        return rule_text.strip(" ,;."), []

    base = rule_text[: matches[0].start()].strip(" ,;.")
    segments: list[tuple[bool, str]] = []
    for idx, match in enumerate(matches):
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(rule_text)
        seg = rule_text[start:end].strip(" ,;.")
        if seg:
            is_sibling = match.group("sib") is not None
            segments.append((is_sibling, seg))
    return base, segments


def _render_term_cnl(term: Term, *, modality: str | None = None) -> str:
    """Render a Term back into deterministic canonical Controlled Natural Language."""
    if term.predicate == "responsible" and len(term.args) == 2:
        a0 = term.args[0].render() if isinstance(term.args[0], Term) else term.args[0]
        a1 = term.args[1].render() if isinstance(term.args[1], Term) else term.args[1]
        return f"{a0} are responsible for {a1}"

    if term.predicate == "exempt" and modality is None:
        return ""

    if len(term.args) == 2:
        subj = term.args[0]
        obj = term.args[1]
        subj_s = subj.render() if isinstance(subj, Term) else subj
        if isinstance(obj, Term) and obj.modifiers:
            mod = obj.modifiers[0]
            if mod.args:
                arg0 = mod.args[0].render() if isinstance(mod.args[0], Term) else mod.args[0]
                obj_s = f"{obj.predicate} with {arg0} {mod.predicate}"
            else:
                obj_s = f"{obj.predicate} with {mod.predicate}"
        elif isinstance(obj, Term):
            obj_s = obj.predicate
        else:
            obj_s = obj

        if modality == "OBLIGATION":
            return f"{subj_s} must {term.predicate} {obj_s}"
        if modality == "PROHIBITION":
            return f"{subj_s} must not {term.predicate} {obj_s}"
        if modality == "PERMISSION":
            return f"{subj_s} may {term.predicate} {obj_s}"
        return f"{subj_s} {term.predicate} {obj_s}"

    if len(term.args) == 1:
        arg0 = term.args[0].render() if isinstance(term.args[0], Term) else term.args[0]
        return f"{arg0} {term.predicate}"

    return term.predicate


def _guard_to_cnl(guard: str) -> str:
    s = guard.replace(" | ", " or ").replace(" & ", " and ")
    return re.sub(r"!([a-zA-Z_][\w]*)", r"not \1", s)


def _render_branch_cnl(
    branch: ExceptBranch,
    base_action: Term,
    *,
    is_sibling: bool = False,
) -> str:
    prefix = "and also except when" if is_sibling else "except when"
    guard_s = _guard_to_cnl(branch.guard)
    # Omit redundant action clause when action is canonical exempt() or reinstated base_action.
    if branch.action.predicate == "exempt" or branch.action == base_action:
        head = f"{prefix} {guard_s}"
    else:
        act_s = _render_term_cnl(branch.action)
        head = f"{prefix} {guard_s}, where {act_s}" if act_s else f"{prefix} {guard_s}"

    parts = [head]
    for child_idx, child in enumerate(branch.exceptions):
        parts.append(_render_branch_cnl(child, base_action, is_sibling=child_idx > 0))
    return ", ".join(parts)


def render_canonical_cnl(formula: CanonicalFormula) -> str:
    """Render a ``CanonicalFormula`` to idempotent canonical Controlled Natural Language."""
    sentences: list[str] = []
    if formula.premise is not None:
        sentences.append(f"Suppose {_render_term_cnl(formula.premise)}.")

    mod_label = formula.rule.modality.capitalize()
    base_cnl = _render_term_cnl(formula.rule.action, modality=formula.rule.modality)
    rule_parts = [f"{mod_label}: {base_cnl}"]
    for idx, exc in enumerate(formula.rule.exceptions):
        rule_parts.append(
            _render_branch_cnl(exc, formula.rule.action, is_sibling=idx > 0)
        )
    sentences.append(", ".join(rule_parts) + ".")
    return " ".join(sentences)


def _attach_branch_tree(
    parsed_branches: list[tuple[bool, str, tuple[tuple[str, ...], ...], Term | None]],
    base_action: Term,
    base_polarity: int,
) -> tuple[ExceptBranch, ...]:
    """Assemble linear parsed exception clauses into nested/sibling ``ExceptBranch`` trees."""
    if not parsed_branches:
        return ()

    # Build mutable tree nodes first so arbitrary depth nesting and sibling splits both work.
    nodes: list[dict[str, Any]] = []
    root_indices: list[int] = []
    last_idx: int | None = None

    for is_sibling, guard, guard_dnf, explicit_action in parsed_branches:
        if last_idx is None:
            parent_idx: int | None = None
            depth = 1
            parent_pol = base_polarity
        elif is_sibling:
            parent_idx = nodes[last_idx]["parent_idx"]
            depth = int(nodes[last_idx]["depth"])
            parent_pol = (
                base_polarity if parent_idx is None else int(nodes[parent_idx]["polarity"])
            )
        else:
            parent_idx = last_idx
            depth = int(nodes[last_idx]["depth"]) + 1
            parent_pol = int(nodes[last_idx]["polarity"])

        polarity = 1 - parent_pol
        if explicit_action is not None:
            action = explicit_action
        elif polarity == base_polarity:
            action = base_action
        else:
            action = Term("exempt", (base_action.predicate,))

        node_id = len(nodes) + 1
        node: dict[str, Any] = {
            "id": node_id,
            "parent_idx": parent_idx,
            "depth": depth,
            "guard": guard,
            "guard_dnf": guard_dnf,
            "action": action,
            "polarity": polarity,
            "children": [],
        }
        idx = len(nodes)
        nodes.append(node)
        if parent_idx is None:
            root_indices.append(idx)
        else:
            nodes[parent_idx]["children"].append(idx)
        last_idx = idx

    def _freeze(idx: int) -> ExceptBranch:
        n = nodes[idx]
        return ExceptBranch(
            guard=str(n["guard"]),
            guard_dnf=tuple(n["guard_dnf"]),
            action=n["action"],
            polarity=int(n["polarity"]),
            exceptions=tuple(_freeze(c) for c in n["children"]),
            branch_id=int(n["id"]),
            depth=int(n["depth"]),
        )

    return tuple(_freeze(i) for i in root_indices)


def compile_to_csi(
    text: str,
    *,
    scope: str = "auto",
    lexicon: QuotientLexicon | None = None,
    strict: bool = False,
    force_python: bool = False,
) -> CompilationResult:
    """Compile natural-language prose into canonical deontic interlingua AST + SHA-256."""
    lex = lexicon if lexicon is not None else DEFAULT_LEXICON
    scan = scan_text(
        text,
        scope=scope,
        pins=lex.to_worker_pins(),
        force_python=force_python,
    )
    engine = str(scan.get("engine", "python"))
    security_flags = tuple(str(f) for f in scan.get("security_flags", []))
    security_clean = bool(scan.get("security_clean", len(security_flags) == 0))
    is_normative = bool(scan.get("is_normative", False))

    canonicalized = canonicalize_text(text)
    projected, py_replacements = lex.project(canonicalized)
    # Apply second-pass projection after multilingual particle alignment for cross-language parity.
    aligned = _apply_multilingual_particles(projected)
    projected2, py_replacements2 = lex.project(aligned)
    normalized_text = canonicalize_text(projected2)

    replacements: list[tuple[str, str]] = []
    for raw_rep in scan.get("replacements", []):
        pair = (str(raw_rep.get("alias", "")), str(raw_rep.get("canonical", "")))
        if pair[0] and pair[1] and pair not in replacements:
            replacements.append(pair)
    for pair in (*py_replacements, *py_replacements2):
        if pair not in replacements:
            replacements.append(pair)

    sentences = _split_sentences(normalized_text)
    premise: Term | None = None
    rule_sentences = list(sentences)
    if sentences:
        parsed_premise = _parse_premise(sentences[0])
        if parsed_premise is not None:
            premise = parsed_premise
            rule_sentences = sentences[1:]

    rule_body = ". ".join(rule_sentences).strip()
    if not rule_body and sentences:
        rule_body = sentences[0]

    explicit_mod: str | None = None
    while True:
        m_attr = _ATTRIBUTION_PREFIX_RE.match(rule_body)
        if not m_attr:
            break
        if m_attr.group("explicit_mod"):
            explicit_mod = m_attr.group("explicit_mod").upper()
            rule_body = rule_body[m_attr.end() :].strip()
            break
        rule_body = rule_body[m_attr.end() :].strip()

    base_clause, exc_segments = _segment_rule_clauses(rule_body)
    modality = _detect_modality(base_clause, explicit_mod)
    base_action = _parse_action_term(base_clause) or Term("statement", ("empty",))
    base_polarity = 1

    active_antecedents: list[str] = []
    resolved_anaphora: list[tuple[str, str]] = []
    parsed_branches: list[tuple[bool, str, tuple[tuple[str, ...], ...], Term | None]] = []
    var_order: list[str] = []

    for is_sibling, seg in exc_segments:
        guard_part, action_part, resolved = _split_guard_and_action(seg, active_antecedents)
        resolved_anaphora.extend(resolved)
        guard_str, guard_dnf = _normalize_guard_expr(guard_part)
        if not guard_dnf:
            guard_dnf = parse_guard_to_dnf(guard_str)
        vars_in_guard = extract_dnf_variables(guard_dnf)
        for v in vars_in_guard:
            if v not in var_order:
                var_order.append(v)
        # Update active scope antecedent for deterministic single-antecedent resolution.
        if len(vars_in_guard) == 1:
            if is_sibling:
                if vars_in_guard[0] not in active_antecedents:
                    active_antecedents.append(vars_in_guard[0])
            else:
                active_antecedents = [vars_in_guard[0]]
        action_term = _parse_action_term(action_part) if action_part else None
        parsed_branches.append((is_sibling, guard_str, guard_dnf, action_term))

    exceptions = _attach_branch_tree(parsed_branches, base_action, base_polarity)
    rule = DeonticRule(
        modality=modality,
        action=base_action,
        polarity=base_polarity,
        exceptions=exceptions,
        variables=tuple(var_order),
    )
    formula = CanonicalFormula(premise=premise, rule=rule)
    canonical_formula = formula.render(ascii_only=True)
    canonical_cnl = render_canonical_cnl(formula)
    digest = sha256_hex(canonical_formula, force_python=force_python)

    # Convert scanner gray tokens and attach canonical typo suggestions where helpful.
    diagnostics: list[GrayTokenDiagnostic] = []
    for flag in security_flags:
        diagnostics.append(
            GrayTokenDiagnostic(
                code="GRAY-SECURITY",
                token=flag,
                offset=0,
                message=f"Unsafe input marker detected: {flag}.",
                severity="error",
            )
        )

    resolved_pronouns = {p.lower() for p, _ in resolved_anaphora}
    for raw_gt in scan.get("gray_tokens", []):
        code = str(raw_gt.get("code", "GRAY-TOKEN"))
        tok = str(raw_gt.get("token", ""))
        offset = int(raw_gt.get("offset", 0))
        msg = str(raw_gt.get("message", ""))
        if code == "GRAY-ANAPHORA" and tok.lower() in resolved_pronouns and offset > 0:
            continue
        suggestion = suggest_canonical(tok, lex) if code == "GRAY-HEDGE" else None
        diagnostics.append(
            GrayTokenDiagnostic(
                code=code,
                token=tok,
                offset=offset,
                message=msg,
                suggestion=suggestion,
                severity="error",
            )
        )

    partition = (
        verify_rule_partition(rule, force_python=force_python)
        if rule.variables and len(rule.variables) <= 64
        else None
    )
    if partition is not None and partition.has_sibling_conflict:
        conflict_label = "sibling_exception"
        diagnostics.append(
            GrayTokenDiagnostic(
                code="GRAY-CONFLICT",
                token=conflict_label,
                offset=0,
                message=f"Sibling exception conflict at state {partition.conflict_witness}.",
                severity="error",
            )
        )

    diag_tuple = tuple(diagnostics)
    if strict and diag_tuple:
        summary = "; ".join(f"{d.code}({d.token}): {d.message}" for d in diag_tuple)
        raise GrayCodeError(
            f"Strict gray-zone check failed ({len(diag_tuple)} issue(s)): {summary}",
            diagnostics=diag_tuple,
        )

    return CompilationResult(
        source_text=text,
        normalized_text=normalized_text,
        scope=scope,
        is_normative=is_normative,
        security_clean=security_clean,
        security_flags=security_flags,
        formula=formula,
        canonical_formula=canonical_formula,
        canonical_cnl=canonical_cnl,
        sha256=digest,
        replacements=tuple(replacements),
        resolved_anaphora=tuple(resolved_anaphora),
        gray_tokens=diag_tuple,
        partition=partition,
        engine=engine,
    )


def converge_chain(
    anchor: str,
    candidates: Sequence[str],
    *,
    lexicon: QuotientLexicon | None = None,
    scope: str = "auto",
    force_python: bool = False,
) -> dict[str, Any]:
    """Verify multi-hop fixed-point convergence across candidate paraphrases/translations."""
    anchor_res = compile_to_csi(
        anchor, scope=scope, lexicon=lexicon, force_python=force_python
    )
    anchor_re = compile_to_csi(
        anchor_res.canonical_cnl, scope=scope, lexicon=lexicon, force_python=force_python
    )
    anchor_idempotent = anchor_re.sha256 == anchor_res.sha256

    items: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    matched = 0
    all_idempotent = anchor_idempotent

    for idx, candidate in enumerate(candidates):
        res = compile_to_csi(
            candidate, scope=scope, lexicon=lexicon, force_python=force_python
        )
        re_res = compile_to_csi(
            res.canonical_cnl, scope=scope, lexicon=lexicon, force_python=force_python
        )
        is_idem = re_res.sha256 == res.sha256
        if not is_idem:
            all_idempotent = False
        matches = res.sha256 == anchor_res.sha256
        if matches:
            matched += 1
        else:
            mismatches.append(
                {
                    "index": idx,
                    "expected_formula": anchor_res.canonical_formula,
                    "actual_formula": res.canonical_formula,
                    "expected_sha256": anchor_res.sha256,
                    "actual_sha256": res.sha256,
                }
            )
        items.append(
            {
                "index": idx,
                "sha256": res.sha256,
                "formula": res.canonical_formula,
                "canonical_cnl": res.canonical_cnl,
                "matches_anchor": matches,
                "idempotent": is_idem,
                "gray_token_count": len(res.gray_tokens),
            }
        )

    total = len(candidates)
    return {
        "converged": (matched == total) and all_idempotent,
        "idempotent": all_idempotent,
        "anchor_sha256": anchor_res.sha256,
        "anchor_formula": anchor_res.canonical_formula,
        "anchor_cnl": anchor_res.canonical_cnl,
        "total_candidates": total,
        "matched_count": matched,
        "match_rate": (matched / total) if total > 0 else 1.0,
        "mismatches": mismatches,
        "items": items,
    }
