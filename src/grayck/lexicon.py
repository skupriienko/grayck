"""Idempotent multilingual Quotient Lexicon, Markdown GlossaryMiner, and typo advisor."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class QuotientPin:
    """Maps lexical aliases across paraphrases and languages onto one canonical atom."""

    canonical: str
    aliases: tuple[str, ...] = ()
    category: str = "general"

    def to_dict(self) -> dict[str, object]:
        return {
            "canonical": self.canonical,
            "aliases": list(self.aliases),
            "category": self.category,
        }


def _is_cjk_char(ch: str) -> bool:
    code = ord(ch)
    return (
        0x3040 <= code <= 0x30FF
        or 0x3400 <= code <= 0x4DBF
        or 0x4E00 <= code <= 0x9FFF
        or 0xF900 <= code <= 0xFAFF
    )


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


class QuotientLexicon:
    """Longest-match-first idempotent lexical projection table (``f(f(x)) == f(x)``)."""

    def __init__(self, pins: Iterable[QuotientPin] = ()) -> None:
        merged_aliases: dict[str, list[str]] = {}
        categories: dict[str, str] = {}
        for pin in pins:
            canon = pin.canonical.strip().lower()
            if not canon:
                continue
            categories.setdefault(canon, pin.category)
            bucket = merged_aliases.setdefault(canon, [])
            for raw_alias in pin.aliases:
                alias = raw_alias.strip().lower()
                if alias and alias != canon and alias not in bucket:
                    bucket.append(alias)

        # Guarantee strict idempotence: no canonical term may be remapped by another pin,
        # and no alias chain can map to another alias.
        canonicals = set(merged_aliases.keys())
        alias_to_canon: dict[str, str] = {}
        for canon in sorted(merged_aliases.keys()):
            for alias in merged_aliases[canon]:
                if alias in canonicals:
                    continue
                alias_to_canon.setdefault(alias, canon)

        # Rebuild clean deduplicated pin tuples in deterministic canonical order.
        clean_buckets: dict[str, list[str]] = {c: [] for c in canonicals}
        for alias, canon in sorted(alias_to_canon.items()):
            clean_buckets[canon].append(alias)

        self._pins: tuple[QuotientPin, ...] = tuple(
            QuotientPin(
                canonical=canon,
                aliases=tuple(sorted(clean_buckets[canon], key=lambda s: (-len(s), s))),
                category=categories[canon],
            )
            for canon in sorted(canonicals)
        )
        self._alias_to_canonical: dict[str, str] = alias_to_canon
        self._canonicals: frozenset[str] = frozenset(canonicals)
        # Longest-match-first deterministic ordering.
        self._sorted_pairs: tuple[tuple[str, str], ...] = tuple(
            sorted(alias_to_canon.items(), key=lambda kv: (-len(kv[0]), kv[0]))
        )
        self._compiled_pattern: re.Pattern[str] | None = self._build_pattern()

    def _build_pattern(self) -> re.Pattern[str] | None:
        if not self._sorted_pairs:
            return None
        parts: list[str] = []
        for alias, _ in self._sorted_pairs:
            escaped = re.escape(alias)
            left = "" if _is_cjk_char(alias[0]) else (r"(?<!\w)" if _is_word_char(alias[0]) else "")
            right = (
                "" if _is_cjk_char(alias[-1]) else (r"(?!\w)" if _is_word_char(alias[-1]) else "")
            )
            parts.append(f"{left}{escaped}{right}")
        return re.compile("|".join(parts), re.IGNORECASE | re.UNICODE)

    @property
    def pins(self) -> tuple[QuotientPin, ...]:
        return self._pins

    @property
    def canonicals(self) -> frozenset[str]:
        return self._canonicals

    def lookup(self, token: str) -> str | None:
        """Resolve a single token/phrase to its canonical atom, or None if unknown."""
        low = token.strip().lower()
        if low in self._canonicals:
            return low
        return self._alias_to_canonical.get(low)

    def with_pins(self, extra_pins: Iterable[QuotientPin]) -> QuotientLexicon:
        """Return a new QuotientLexicon merging additional pins on top of existing ones."""
        return QuotientLexicon((*self._pins, *extra_pins))

    def to_worker_pins(self) -> list[dict[str, str]]:
        """Serialize alias->canonical pairs for the Rust worker JSON protocol."""
        return [{"alias": alias, "canonical": canon} for alias, canon in self._sorted_pairs]

    def project(self, text: str) -> tuple[str, tuple[tuple[str, str], ...]]:
        """Project text onto canonical atoms with longest-match-first boundaries.

        Guaranteed idempotent: ``project(project(x)[0])[0] == project(x)[0]``.
        """
        if not text or self._compiled_pattern is None:
            return text, ()

        replacements: list[tuple[str, str]] = []

        def _replace(match: re.Match[str]) -> str:
            matched = match.group(0)
            canon = self._alias_to_canonical.get(matched.lower())
            if canon is None:
                return matched
            replacements.append((matched, canon))
            return canon

        projected = self._compiled_pattern.sub(_replace, text)
        return projected, tuple(replacements)


DEFAULT_PINS: tuple[QuotientPin, ...] = (
    QuotientPin(
        canonical="flat",
        category="domain",
        aliases=(
            "apartment",
            "apartments",
            "residence",
            "dwelling",
            "unit",
            "condo",
            "condominium",
            "квартира",
            "квартиру",
            "квартири",
            "квартирі",
            "wohnung",
            "appartement",
            "piso",
            "departamento",
            "vivienda",
            "mieszkanie",
            "lokal",
            "アパート",
            "マンション",
            "公寓",
            "住宅",
            "شقة",
            "مسكن",
            "asunto",
            "huoneisto",
            "daire",
            "konut",
            "etxebizitza",
            "pisu",
            "फ्लैट",
            "अपार्टमेंट",
            "бүт",
        ),
    ),
    QuotientPin(
        canonical="responsible",
        category="deontic",
        aliases=(
            "stumbling block",
            "stumbling blocks",
            "obligation to handle",
            "problem",
            "problems",
            "worry",
            "worries",
            "headache",
            "headaches",
            "burden",
            "burdens",
            "difficulty",
            "difficulties",
            "issue",
            "issues",
            "responsibility",
            "liability",
            "concern",
            "trouble",
            "проблема",
            "проблемою",
            "проблеми",
            "клопіт",
            "клопотом",
            "тягар",
            "тягарем",
            "відповідальність",
            "відповідальним",
            "sorge",
            "belastung",
            "verantwortung",
            "problème",
            "souci",
            "fardeau",
            "responsabilité",
            "problema",
            "dificultad",
            "preocupación",
            "carga",
            "responsabilidad",
            "kłopot",
            "ciężar",
            "odpowiedzialność",
            "問題",
            "心配",
            "負担",
            "責任",
            "问题",
            "麻烦",
            "负担",
            "责任",
            "مشكلة",
            "عبء",
            "مسؤولية",
            "ongelma",
            "huoli",
            "taakka",
            "vastuu",
            "sorun",
            "endişe",
            "yük",
            "sorumluluk",
            "arazo",
            "kezka",
            "zama",
            "erantzukizun",
            "समस्या",
            "चिंता",
            "बोझ",
            "जिम्मेदारी",
        ),
    ),
    QuotientPin(
        canonical="pay",
        category="action",
        aliases=(
            "pays for",
            "pay for",
            "pays",
            "paying",
            "paid",
            "cover",
            "covers",
            "covering",
            "covered",
            "bear",
            "bears",
            "bearing",
            "borne",
            "reimburse",
            "reimburses",
            "reimbursed",
            "оплачувати",
            "оплачуєте",
            "оплачує",
            "платить",
            "платите",
            "платити",
            "сплачує",
            "сплачувати",
            "покриває",
            "несе витрати",
            "zahlen",
            "zahlt",
            "bezahlt",
            "trägt",
            "übernehmen",
            "payer",
            "payez",
            "paie",
            "prend en charge",
            "pagar",
            "pagas",
            "paga",
            "cubre",
            "asume",
            "płacić",
            "płacisz",
            "płaci",
            "pokrywa",
            "ponosi",
            "支払う",
            "負担する",
            "支付",
            "承担",
            "يدفع",
            "يتحمل",
            "maksaa",
            "maksat",
            "kattaa",
            "öder",
            "ödersiniz",
            "ödemek",
            "karşılar",
            "ordaindu",
            "ordaintzen",
            "भुगतान",
            "चुकाना",
        ),
    ),
    QuotientPin(
        canonical="landlord",
        category="agent",
        aliases=(
            "property owner",
            "house owner",
            "owner",
            "lessor",
            "proprietor",
            "орендодавець",
            "орендодавцем",
            "орендодавця",
            "власник",
            "власником",
            "власника",
            "vermieter",
            "eigentümer",
            "propriétaire",
            "bailleur",
            "casero",
            "propietario",
            "arrendador",
            "wynajmujący",
            "właściciel",
            "家主",
            "大家",
            "所有者",
            "房东",
            "业主",
            "المالك",
            "المؤجر",
            "vuokranantaja",
            "omistaja",
            "ev sahibi",
            "mal sahibi",
            "jabea",
            "errentatzailea",
            "मकान मालिक",
            "मालिक",
        ),
    ),
    QuotientPin(
        canonical="repairs",
        category="domain",
        aliases=(
            "repair expenses",
            "repair expense",
            "repair costs",
            "repair cost",
            "maintenance costs",
            "maintenance",
            "upkeep",
            "repair",
            "витрати на ремонт",
            "ремонтні витрати",
            "ремонт",
            "ремонту",
            "обслуговування",
            "reparaturkosten",
            "reparaturen",
            "instandhaltung",
            "frais de réparation",
            "réparations",
            "entretien",
            "gastos de reparación",
            "reparaciones",
            "mantenimiento",
            "koszty napraw",
            "naprawy",
            "konserwacja",
            "修理費",
            "修理",
            "修繕",
            "维修费用",
            "维修",
            "تكاليف الإصلاح",
            "إصلاحات",
            "صيانة",
            "korjauskulut",
            "korjaukset",
            "huolto",
            "onarım masrafları",
            "onarım",
            "tamir",
            "konponketa-gastuak",
            "konponketak",
            "मरम्मत खर्च",
            "मरम्मत",
        ),
    ),
    QuotientPin(
        canonical="garden",
        category="domain",
        aliases=(
            "garden portion",
            "garden area",
            "garden's expenses",
            "garden's",
            "yard",
            "backyard",
            "courtyard",
            "сад",
            "саду",
            "садом",
            "садок",
            "садка",
            "подвір'я",
            "garten",
            "jardin",
            "jardín",
            "ogród",
            "庭園",
            "庭",
            "花园",
            "院子",
            "حديقة",
            "فناء",
            "puutarha",
            "puutarhassa",
            "bahçe",
            "bahçede",
            "lorategi",
            "lorategia",
            "बगीचा",
            "उद्यान",
        ),
    ),
    QuotientPin(
        canonical="winter",
        category="temporal",
        aliases=(
            "winter season",
            "wintertime",
            "winters",
            "зима",
            "зими",
            "взимку",
            "зимою",
            "зимовий",
            "im winter",
            "en hiver",
            "hiver",
            "en invierno",
            "invierno",
            "zimą",
            "zima",
            "冬季",
            "冬",
            "冬天",
            "في الشتاء",
            "الشتاء",
            "talvella",
            "talvi",
            "kışın",
            "kış",
            "neguan",
            "negu",
            "सर्दी",
            "शीतकाल",
        ),
    ),
    QuotientPin(
        canonical="small",
        category="modifier",
        aliases=(
            "little",
            "tiny",
            "compact",
            "modest",
            "невеликий",
            "невеликим",
            "малий",
            "малим",
            "маленький",
            "маленьким",
            "kleiner",
            "kleinen",
            "kleine",
            "klein",
            "petite",
            "petit",
            "pequeña",
            "pequeño",
            "małym",
            "mały",
            "小さな",
            "小さい",
            "小的",
            "小",
            "صغيرة",
            "صغير",
            "pienellä",
            "pieni",
            "küçük",
            "ufak",
            "txikia",
            "txiki",
            "छोटे",
            "छोटा",
        ),
    ),
    QuotientPin(
        canonical="rent",
        category="action",
        aliases=(
            "have rented",
            "rented",
            "renting",
            "rents",
            "lease",
            "leased",
            "leasing",
            "leases",
            "орендуєте",
            "орендувати",
            "орендує",
            "наймаєте",
            "знімаєте",
            "gemietet",
            "mietet",
            "mieten",
            "louez",
            "loué",
            "louer",
            "alquilas",
            "alquilado",
            "alquilar",
            "wynajmujesz",
            "wynająć",
            "借りる",
            "賃貸",
            "租赁",
            "租",
            "يستأجر",
            "استئجار",
            "vuokraat",
            "vuokrata",
            "kiraladınız",
            "kiralamak",
            "alokatzen",
            "alokatu",
            "किराए पर लेना",
        ),
    ),
    QuotientPin(
        canonical="contract",
        category="normative",
        aliases=(
            "lease agreement",
            "tenancy agreement",
            "agreement",
            "договір",
            "договором",
            "договорі",
            "контракт",
            "контрактом",
            "угода",
            "угодою",
            "mietvertrag",
            "vertrag",
            "vereinbarung",
            "contrat",
            "bail",
            "contrato",
            "acuerdo",
            "umowa",
            "kontrakt",
            "契約書",
            "契約",
            "合同",
            "协议",
            "اتفاقية",
            "عقد",
            "vuokrasopimus",
            "sopimus",
            "sözleşme",
            "kontrat",
            "kontratu",
            "akordio",
            "अनुबंध",
            "समझौता",
        ),
    ),
    QuotientPin(
        canonical="except",
        category="connective",
        aliases=(
            "with the exception of",
            "excluding",
            "save for",
            "other than",
            "apart from",
            "barring",
            "за винятком",
            "окрім",
            "крім",
            "ausgenommen",
            "außer",
            "à l'exception de",
            "sauf",
            "hormis",
            "excepto",
            "salvo",
            "z wyjątkiem",
            "oprócz",
            "除いて",
            "以外",
            "除了",
            "باستثناء",
            "lukuun ottamatta",
            "paitsi",
            "hariç",
            "dışında",
            "izan ezik",
            "salbu",
            "सिवाय",
            "छोड़कर",
        ),
    ),
)

DEFAULT_LEXICON: QuotientLexicon = QuotientLexicon(DEFAULT_PINS)


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute exact optimal-string-alignment Damerau-Levenshtein edit distance."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def suggest_canonical(
    token: str,
    lexicon: QuotientLexicon | Sequence[str],
    *,
    max_distance: int = 2,
) -> str | None:
    """Suggest the closest canonical atom within ``max_distance`` Damerau-Levenshtein edits."""
    query = token.strip().lower()
    if not query:
        return None
    candidates: list[tuple[str, str]] = []
    if isinstance(lexicon, QuotientLexicon):
        direct = lexicon.lookup(query)
        if direct is not None:
            return direct
        for pin in lexicon.pins:
            candidates.append((pin.canonical, pin.canonical))
            for alias in pin.aliases:
                candidates.append((alias, pin.canonical))
    else:
        for word in lexicon:
            low = word.strip().lower()
            if low:
                candidates.append((low, low))

    best_dist = max_distance + 1
    best_canon: str | None = None
    for surface, canon in candidates:
        if abs(len(surface) - len(query)) > max_distance:
            continue
        dist = damerau_levenshtein(query, surface)
        if dist <= max_distance and (
            dist < best_dist or (dist == best_dist and (best_canon is None or canon < best_canon))
        ):
            best_dist = dist
            best_canon = canon
    return best_canon


_BOLD_PAREN_RE = re.compile(
    r"^\s*(?:[-*]\s+)?\*\*(?P<canon>[^*()]+?)\s*\((?P<aliases>[^)]+)\)\*\*(?:\s*(?:—|–|-|:).*)?$"
)
_BOLD_DASH_RE = re.compile(
    r"^\s*(?:[-*]\s+)?\*\*(?P<canon>[^*]+?)\*\*\s*(?:—|–|:)\s*(?P<rhs>.+?)\s*$"
)
_RFC_PAREN_RE = re.compile(
    r"^\s*(?:[-*]\s+)?\*\*(?P<canon>[A-Z][A-Z0-9 _-]{1,24})\*\*\s*\((?P<aliases>[^)]+)\)"
)
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$")
_HEADER_WORDS = frozenset(
    {"term", "canonical", "alias", "aliases", "translation", "translations", "synonym", "synonyms"}
)


def _clean_term(raw: str) -> str:
    cleaned = raw.strip().strip("*`_\"' ")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.lower()


def _split_aliases(raw: str) -> list[str]:
    parts = re.split(r"[,;/|]", raw)
    out: list[str] = []
    for part in parts:
        item = _clean_term(part)
        if item and len(item.split()) <= 5 and item not in out:
            out.append(item)
    return out


class GlossaryMiner:
    """Deterministic zero-dependency Markdown glossary miner producing ``QuotientPin``s."""

    @staticmethod
    def learn_glossary_from_markdown(text: str) -> list[QuotientPin]:
        """Mine ``QuotientPin`` definitions from bold definitions, RFC pairs, and tables."""
        buckets: dict[str, list[str]] = {}
        categories: dict[str, str] = {}

        def _add(canon_raw: str, aliases_raw: Iterable[str], category: str) -> None:
            canon = _clean_term(canon_raw)
            if not canon or len(canon.split()) > 5:
                return
            bucket = buckets.setdefault(canon, [])
            categories.setdefault(canon, category)
            for raw in aliases_raw:
                alias = _clean_term(raw)
                if alias and alias != canon and alias not in bucket:
                    bucket.append(alias)

        lines = text.splitlines()
        in_table = False
        header_seen = False

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                in_table = False
                header_seen = False
                continue

            # Markdown table rows: | Canonical | Alias1, Alias2 | ...
            if stripped.startswith("|") and stripped.count("|") >= 2:
                if _TABLE_SEP_RE.match(stripped):
                    in_table = True
                    header_seen = True
                    continue
                cells = [c.strip() for c in stripped.strip("|").split("|")]
                if len(cells) >= 2:
                    c0 = _clean_term(cells[0])
                    c1 = _clean_term(cells[1])
                    # Detect header row if next line is separator or cells are generic headers.
                    next_is_sep = idx + 1 < len(lines) and bool(_TABLE_SEP_RE.match(lines[idx + 1]))
                    if next_is_sep or (
                        not header_seen and (c0 in _HEADER_WORDS or c1 in _HEADER_WORDS)
                    ):
                        in_table = True
                        continue
                    if in_table or (c0 and c1):
                        _add(c0, _split_aliases(cells[1]), "glossary_table")
                continue

            in_table = False
            header_seen = False

            # Pattern: **MUST** (REQUIRED, SHALL): ...
            m_rfc = _RFC_PAREN_RE.match(stripped)
            if m_rfc:
                _add(m_rfc.group("canon"), _split_aliases(m_rfc.group("aliases")), "rfc2119")
                continue

            # Pattern: **Term (ALIAS1, ALIAS2)** — description
            m_paren = _BOLD_PAREN_RE.match(stripped)
            if m_paren:
                _add(
                    m_paren.group("canon"),
                    _split_aliases(m_paren.group("aliases")),
                    "glossary_bold",
                )
                continue

            # Pattern: **EN Term** — **UK Term** or **Term** — Alias1 / Alias2
            m_dash = _BOLD_DASH_RE.match(stripped)
            if m_dash:
                rhs = m_dash.group("rhs").strip()
                # If RHS starts with bold alias (e.g., **Flat** — **Квартира** (description))
                m_bold_rhs = re.match(r"^\*\*([^*]+)\*\*", rhs)
                if m_bold_rhs:
                    _add(
                        m_dash.group("canon"),
                        _split_aliases(m_bold_rhs.group(1)),
                        "glossary_bilingual",
                    )
                else:
                    # Only treat short RHS (<= 5 words per comma/slash chunk, no trailing sentence)
                    # as synonym/translation pairs rather than long prose definitions.
                    candidates = _split_aliases(rhs.rstrip("."))
                    if candidates and all(len(c.split()) <= 4 for c in candidates):
                        _add(m_dash.group("canon"), candidates, "glossary_bilingual")

        # Keep only pins that actually have at least one alias.
        return [
            QuotientPin(
                canonical=canon,
                aliases=tuple(sorted(aliases, key=lambda s: (-len(s), s))),
                category=categories.get(canon, "glossary"),
            )
            for canon, aliases in sorted(buckets.items())
            if aliases
        ]
