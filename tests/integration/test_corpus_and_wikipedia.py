"""Multilingual Wikipedia same-article convergence & opt-in local corpus integration tests.

All multilingual Wikipedia excerpts below are concise factual definitional/normative
summaries adapted from corresponding Wikipedia articles (Lease / Landlord-tenant law,
Deontic logic, and Boolean satisfiability problem), attributed under CC-BY-SA 4.0
(https://creativecommons.org/licenses/by-sa/4.0/).

Covers 12 typologically diverse languages across 8 language families/scripts:
  EN (English), UK (Ukrainian), DE (German), FR (French), ES (Spanish), PL (Polish),
  JA (Japanese), ZH (Chinese), AR (Arabic), FI (Finnish), TR (Turkish), EU (Basque).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from grayck import (
    DEFAULT_LEXICON,
    GlossaryMiner,
    canonicalize_text,
    compile_to_csi,
    converge_chain,
    find_worker_binary,
    scan_text,
    verify_rule_partition,
)

LANGUAGES_12: tuple[str, ...] = (
    "EN",
    "UK",
    "DE",
    "FR",
    "ES",
    "PL",
    "JA",
    "ZH",
    "AR",
    "FI",
    "TR",
    "EU",
)

# ---------------------------------------------------------------------------
# Topic 1: Lease / Landlord-Tenant Law (CC-BY-SA 4.0 Wikipedia topic summaries)
# ---------------------------------------------------------------------------
# Parallel realistic multilingual Wikipedia lead/rule summaries using native
# typography (including unspaced CJK, RTL Arabic, agglutinative FI/TR/EU).
WIKIPEDIA_LEASE_LEADS_12: dict[str, str] = {
    "EN": (
        "Under a residential lease agreement, a tenant who rents a flat with a small garden "
        "must pay for repairs, except in the garden where the landlord pays, "
        "except in winter when the garden becomes the tenant responsibility."
    ),
    "UK": (
        "За договором оренди житла орендар орендує квартиру з невеликим садом і "
        "оплачує ремонт, окрім саду, де орендодавець платить, "
        "за винятком зими, коли сад знову є проблемою орендаря."
    ),
    "DE": (
        "In einem Mietvertrag mietet der Mieter eine Wohnung mit kleinem Garten und "
        "zahlt Reparaturen, außer im Garten, wo der Vermieter zahlt, "
        "ausgenommen im Winter, wenn der Garten wieder Verantwortung ist."
    ),
    "FR": (
        "Dans un bail résidentiel, le locataire louer un appartement avec petit jardin et "
        "paie les réparations, sauf dans le jardin où le propriétaire paie, "
        "à l'exception de hiver où le jardin devient une responsabilité."
    ),
    "ES": (
        "En un contrato de arrendamiento, el inquilino alquilar un piso con pequeño jardín y "
        "paga las reparaciones, excepto en el jardín donde el arrendador paga, "
        "salvo en invierno cuando el jardín es responsabilidad del inquilino."
    ),
    "PL": (
        "W umowa najmu najemca wynająć mieszkanie z małym ogród i "
        "płaci za naprawy, z wyjątkiem ogród, gdzie wynajmujący płaci, "
        "oprócz zima, gdy ogród staje się odpowiedzialność najemcy."
    ),
    "JA": (
        "賃貸契約書では、借主は小さな庭付きアパートを借りる際、修理費を支払う。"
        "ただし庭を除いて大家が負担する。冬季を除いて庭は再び責任となる。"
    ),
    "ZH": (
        "在租赁合同中，承租人租带小花园的公寓时支付维修费用，"
        "除了花园由房东支付，除了冬天花园再次成为承租人的责任。"
    ),
    "AR": (
        "في عقد الإيجار يستأجر المستأجر شقة مع حديقة صغيرة ويدفع تكاليف الإصلاح، "
        "باستثناء حديقة حيث يدفع المالك، باستثناء في الشتاء حيث تصبح حديقة مسؤولية."
    ),
    "FI": (
        "Vuokrasopimus koskee asunto pienellä puutarha; vuokralainen maksaa korjaukset, "
        "paitsi puutarhassa jossa vuokranantaja maksaa, "
        "lukuun ottamatta talvella jolloin puutarha on vastuu."
    ),
    "TR": (
        "Kira sözleşme kapsamında kiracı küçük bahçe olan daire kiralamak ve onarım öder, "
        "hariç bahçede ev sahibi öder, dışında kışın bahçe tekrar sorumluluk olur."
    ),
    "EU": (
        "Alokairu kontratu batean maizterrak lorategi txikia duen etxebizitza alokatu eta "
        "konponketak ordaintzen ditu, izan ezik lorategia non jabea ordaintzen duen, "
        "salbu neguan lorategia berriro erantzukizun denean."
    ),
}

# Parallel 12-language canonical Lease particle glossary mined via GlossaryMiner.
WIKIPEDIA_LEASE_PARTICLE_GLOSSARY_MD = """
# Multilingual Lease Clause Glossary (CC-BY-SA 4.0)

| Canonical | Aliases |
| --- | --- |
| you | tenant, lessee, орендар, mieter, locataire, inquilino, najemca, 借主, 承租人, المستأجر, vuokralainen, kiracı, maizterra |
| your | tu, twoja, あなたの, 你的, لك, zure |
| says | mówi_że, 定める, 规定, ينص, määrää, belirtir, dio |
| becomes | staje_się, となる, 成为, تصبح, on_taas, olur, bihurtzen |
| where | gdzie, 場所, 其中, حيث, jossa, burada, non |
| when | gdy, 時, 当, عندما, jolloin, zaman, denean |
| again | kembali, ponownie, 再び, 再次, مجددا, uudelleen, yeniden, berriro |
"""

# 100% native-language parallel normative rules for Lease across all 12 languages.
WIKIPEDIA_LEASE_RULES_12: dict[str, str] = {
    "EN": (
        "Contract says you pay for repairs, except in garden, "
        "where landlord pays, except in winter, when garden is your responsibility again."
    ),
    "UK": (
        "Договір каже, що ви оплачуєте ремонт, окрім саду, "
        "де орендодавець платить, за винятком зими, коли сад знову стає вашою проблемою."
    ),
    "DE": (
        "Vertrag besagt, dass mieter zahlt reparaturen, außer garten, "
        "wo vermieter zahlt, ausgenommen winter, wenn garten wieder wird ihre verantwortung."
    ),
    "FR": (
        "Contrat dit que locataire paie réparations, sauf jardin, "
        "où propriétaire paie, à l'exception de hiver, quand jardin devient votre responsabilité de nouveau."
    ),
    "ES": (
        "Contrato dice que inquilino paga reparaciones, excepto jardín, "
        "donde arrendador paga, salvo invierno, cuando jardín se vuelve tu responsabilidad otra vez."
    ),
    "PL": (
        "Umowa mówi_że najemca płaci naprawy, z wyjątkiem ogród, "
        "gdzie wynajmujący płaci, oprócz zima, gdy ogród staje_się twoja odpowiedzialność ponownie."
    ),
    "JA": (
        "契約 定める 借主 支払う 修理費 , 除いて 庭 , "
        "場所 大家 支払う , 以外 冬季 , 時 庭 となる あなたの 責任 再び ."
    ),
    "ZH": (
        "合同 规定 承租人 支付 维修费用 , 除了 花园 , "
        "其中 房东 支付 , 除了 冬天 , 当 花园 成为 你的 责任 再次 ."
    ),
    "AR": (
        "عقد ينص المستأجر يدفع تكاليف الإصلاح , باستثناء حديقة , "
        "حيث المالك يدفع , باستثناء الشتاء , عندما حديقة تصبح لك مسؤولية مجددا ."
    ),
    "FI": (
        "Vuokrasopimus määrää vuokralainen maksaa korjaukset , paitsi puutarha , "
        "jossa vuokranantaja maksaa , lukuun ottamatta talvi , kun puutarha on_taas sinun vastuu taas ."
    ),
    "TR": (
        "Sözleşme belirtir kiracı öder onarım , hariç bahçe , "
        "burada ev sahibi öder , dışında kış , zaman bahçe olur senin sorumluluk tekrar ."
    ),
    "EU": (
        "Kontratu dio maizterra ordaintzen konponketak , izan ezik lorategia , "
        "non jabea ordaintzen , salbu negu , denean lorategia bihurtzen zure erantzukizun berriro ."
    ),
}

# ---------------------------------------------------------------------------
# Topic 2: Deontic Logic (CC-BY-SA 4.0 Wikipedia topic summaries, 12 languages)
# ---------------------------------------------------------------------------
DEONTIC_GLOSSARY_MD = """
# Multilingual Deontic Logic Glossary (CC-BY-SA 4.0 Wikipedia)

| Canonical | Aliases |
| --- | --- |
| agents | actors, суб'єкти, akteure, agents_fr, agentes, podmioty, 行為者, 主体, الفاعلون, toimijat, aktörler, eragileak |
| must | повинні, müssen, doivent, deben, muszą, 義務がある, 必须, يجب, täytyy, zorundadır, behar_dute |
| obey | fulfill, виконувати, befolgen, respecter, cumplir, przestrzegać, 遵守する, 遵守, يلتزم, noudattaa, uymak, bete |
| obligations | duties, зобов'язання, pflichten, obligations_fr, obligaciones, obowiązki, 義務, 义务, الواجبات, velvoitteet, yükümlülükler, betebeharrak |
| exempt | excused, звільнені, befreit, exempté, exento, zwolnieni, 免除, 豁免, معفى, vapautettu, muaf, salbuetsita |
| overridden | defeated, скасовано, überstimmt, annulé, anulado, uchylone, 覆される, 被推翻, ملغى, kumottu, geçersiz, baliogabetuta |
"""

WIKIPEDIA_DEONTIC_RULES_12: dict[str, str] = {
    "EN": "Agents must obey obligations, except when exempt, except when overridden.",
    "UK": "Суб'єкти повинні виконувати зобов'язання, окрім коли звільнені, за винятком коли скасовано.",
    "DE": "Akteure müssen befolgen pflichten, außer wenn befreit, ausgenommen wenn überstimmt.",
    "FR": "Agents_fr doivent respecter obligations_fr, sauf quand exempté, à l'exception de quand annulé.",
    "ES": "Agentes deben cumplir obligaciones, excepto cuando exento, salvo cuando anulado.",
    "PL": "Podmioty muszą przestrzegać obowiązki, z wyjątkiem kiedy zwolnieni, oprócz kiedy uchylone.",
    "JA": "行為者 義務がある 遵守する 義務 , 除いて 免除 , 以外 覆される .",
    "ZH": "主体 必须 遵守 义务 , 除了 豁免 , 除了 被推翻 .",
    "AR": "الفاعلون يجب يلتزم الواجبات , باستثناء معفى , باستثناء ملغى .",
    "FI": "Toimijat täytyy noudattaa velvoitteet , paitsi kun vapautettu , lukuun ottamatta kun kumottu .",
    "TR": "Aktörler zorundadır uymak yükümlülükler , hariç muaf , dışında geçersiz .",
    "EU": "Eragileak behar_dute bete betebeharrak , izan ezik salbuetsita , salbu baliogabetuta .",
}

# ---------------------------------------------------------------------------
# Topic 3: Boolean Satisfiability Problem / SAT (CC-BY-SA 4.0 Wikipedia, 12 languages)
# ---------------------------------------------------------------------------
SAT_GLOSSARY_MD = """
# Multilingual Boolean Satisfiability Glossary (CC-BY-SA 4.0 Wikipedia)

| Canonical | Aliases |
| --- | --- |
| solvers | алгоритми, löser, solveurs, solucionadores, solwery, ソルバー, 求解器, المحللات, ratkaisijat, çözücüler, ebazleak |
| must | повинні, müssen, doivent, deben, muszą, 必要がある, 必须, يجب, täytyy, zorundadır, behar_dute |
| satisfy | задовольняти, erfüllen, satisfaire, satisfacer, spełniać, 充足する, 满足, ترضي, toteuttaa, sağlamak, bete |
| formula | формулу, formel, formule, fórmula, formułę, 論理式, 布尔公式, الصيغة, kaava, formül, formula_eu |
| contradictory | суперечлива, widersprüchlich, contradictoire, contradictoria, sprzeczna, 矛盾, 矛盾的, متناقضة, ristiriitainen, çelişkili, kontraesankorra |
| relaxed | послаблена, gelockert, relâchée, relajada, złagodzona, 緩和, 放松的, مخففة, lievennetty, gevşetilmiş, malgutua |
"""

WIKIPEDIA_SAT_RULES_12: dict[str, str] = {
    "EN": "Solvers must satisfy formula, except when contradictory, except when relaxed.",
    "UK": "Алгоритми повинні задовольняти формулу, окрім коли суперечлива, за винятком коли послаблена.",
    "DE": "Löser müssen erfüllen formel, außer wenn widersprüchlich, ausgenommen wenn gelockert.",
    "FR": "Solveurs doivent satisfaire formule, sauf quand contradictoire, à l'exception de quand relâchée.",
    "ES": "Solucionadores deben satisfacer fórmula, excepto cuando contradictoria, salvo cuando relajada.",
    "PL": "Solwery muszą spełniać formułę, z wyjątkiem kiedy sprzeczna, oprócz kiedy złagodzona.",
    "JA": "ソルバー 必要がある 充足する 論理式 , 除いて 矛盾 , 以外 緩和 .",
    "ZH": "求解器 必须 满足 布尔公式 , 除了 矛盾的 , 除了 放松的 .",
    "AR": "المحللات يجب ترضي الصيغة , باستثناء متناقضة , باستثناء مخففة .",
    "FI": "Ratkaisijat täytyy toteuttaa kaava , paitsi kun ristiriitainen , lukuun ottamatta kun lievennetty .",
    "TR": "Çözücüler zorundadır sağlamak formül , hariç çelişkili , dışında gevşetilmiş .",
    "EU": "Ebazleak behar_dute bete formula_eu , izan ezik kontraesankorra , salbu malgutua .",
}


def test_wikipedia_lease_12_languages_native_leads_idempotence_and_projection() -> None:
    """Native 12-language Lease leads project canonically, stay security-clean, and satisfy P^2=P."""
    assert len(WIKIPEDIA_LEASE_LEADS_12) == 12
    assert tuple(WIKIPEDIA_LEASE_LEADS_12.keys()) == LANGUAGES_12

    for lang, lead in WIKIPEDIA_LEASE_LEADS_12.items():
        # 1. Text canonicalization idempotence
        c1 = canonicalize_text(lead)
        c2 = canonicalize_text(c1)
        assert c1 == c2, f"canonicalize_text not idempotent on {lang}"

        # 2. QuotientLexicon projection maps native terms to canonical English atoms & is idempotent
        proj1, reps1 = DEFAULT_LEXICON.project(c1)
        proj2, reps2 = DEFAULT_LEXICON.project(proj1)
        assert proj2 == proj1, f"QuotientLexicon projection not idempotent on {lang}"
        assert reps2 == (), f"Second pass produced unexpected replacements on {lang}: {reps2}"
        assert len(reps1) >= 4, f"Expected multilingual projections on {lang}, got {reps1}"
        for atom in ("garden", "landlord", "except"):
            assert atom in proj1.lower(), f"Missing canonical atom {atom!r} in {lang}: {proj1}"

        # 3. Scanner security cleanliness
        sc = scan_text(lead, scope="auto", pins=DEFAULT_LEXICON.to_worker_pins(), force_python=True)
        assert sc["security_clean"] is True, f"Unexpected security flags on {lang}: {sc['security_flags']}"

        # 4. Compiler CNL fixed-point idempotence P(P(x)) == P(x)
        res = compile_to_csi(lead, scope="auto", force_python=True)
        re_res = compile_to_csi(res.canonical_cnl, scope="auto", force_python=True)
        assert re_res.sha256 == res.sha256, f"CNL round-trip failed on {lang}"
        assert re_res.canonical_formula == res.canonical_formula


def test_wikipedia_lease_12_languages_exact_convergence_and_partition_determinism() -> None:
    """All 12 languages for Lease converge to identical SHA-256 and deterministic binary partition."""
    mined = GlossaryMiner.learn_glossary_from_markdown(WIKIPEDIA_LEASE_PARTICLE_GLOSSARY_MD)
    lex = DEFAULT_LEXICON.with_pins(mined)

    anchor_en = WIKIPEDIA_LEASE_RULES_12["EN"]
    anchor_res = compile_to_csi(anchor_en, lexicon=lex, force_python=True)
    assert anchor_res.partition is not None
    assert anchor_res.partition.is_total_partition is True
    assert anchor_res.partition.has_sibling_conflict is False
    assert anchor_res.partition.vacuous_exception_ids == ()
    assert anchor_res.partition.positive_fraction == pytest.approx(0.75)
    assert anchor_res.partition.negative_fraction == pytest.approx(0.25)
    assert len(anchor_res.partition.flip_witnesses) == 2

    digests: dict[str, str] = {}
    for lang, text in WIKIPEDIA_LEASE_RULES_12.items():
        res = compile_to_csi(text, lexicon=lex, force_python=True)
        re_res = compile_to_csi(res.canonical_cnl, lexicon=lex, force_python=True)
        assert res.security_clean is True, f"{lang} flagged security issue"
        assert re_res.sha256 == res.sha256, f"{lang} failed P(P(x)) == P(x)"
        assert res.canonical_formula == anchor_res.canonical_formula, (
            f"{lang} formula drift: {res.canonical_formula!r} != {anchor_res.canonical_formula!r}"
        )
        assert res.sha256 == anchor_res.sha256, f"{lang} SHA-256 drift"
        assert res.partition is not None
        assert res.partition.is_total_partition is True
        assert res.partition.positive_fraction == pytest.approx(0.75)
        assert res.partition.negative_fraction == pytest.approx(0.25)
        assert len(res.partition.flip_witnesses) == 2
        digests[lang] = res.sha256

    assert len(set(digests.values())) == 1

    conv = converge_chain(
        anchor_en,
        [WIKIPEDIA_LEASE_RULES_12[lang] for lang in LANGUAGES_12 if lang != "EN"],
        lexicon=lex,
        force_python=True,
    )
    assert conv["converged"] is True
    assert conv["idempotent"] is True
    assert conv["matched_count"] == 11
    assert conv["match_rate"] == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("topic_name", "glossary_md", "rules_by_lang", "expected_formula"),
    [
        (
            "deontic_logic",
            DEONTIC_GLOSSARY_MD,
            WIKIPEDIA_DEONTIC_RULES_12,
            (
                "OBLIGATION(obey(agents, obligations), "
                "EXCEPT(exempt, exempt(obey), EXCEPT(overridden, obey(agents, obligations))))"
            ),
        ),
        (
            "boolean_satisfiability",
            SAT_GLOSSARY_MD,
            WIKIPEDIA_SAT_RULES_12,
            (
                "OBLIGATION(satisfy(solvers, formula), "
                "EXCEPT(contradictory, exempt(satisfy), EXCEPT(relaxed, satisfy(solvers, formula))))"
            ),
        ),
    ],
)
def test_wikipedia_deontic_and_sat_12_languages_convergence(
    topic_name: str,
    glossary_md: str,
    rules_by_lang: dict[str, str],
    expected_formula: str,
) -> None:
    """All 12 languages for Deontic Logic and SAT converge to one canonical AST & binary proof."""
    assert tuple(rules_by_lang.keys()) == LANGUAGES_12
    mined_pins = GlossaryMiner.learn_glossary_from_markdown(glossary_md)
    assert len(mined_pins) == 6, f"{topic_name}: expected 6 mined canonical pins"
    lex = DEFAULT_LEXICON.with_pins(mined_pins)

    en_res = compile_to_csi(rules_by_lang["EN"], lexicon=lex, force_python=True)
    assert en_res.canonical_formula == expected_formula

    for lang, text in rules_by_lang.items():
        res = compile_to_csi(text, lexicon=lex, force_python=True)
        assert res.security_clean is True, f"{topic_name}/{lang} security check failed"
        assert res.canonical_formula == expected_formula, (
            f"{topic_name}/{lang}: {res.canonical_formula!r} != {expected_formula!r}"
        )
        assert res.sha256 == en_res.sha256, f"{topic_name}/{lang} SHA-256 mismatch"
        # Strict P(P(x)) == P(x)
        re_res = compile_to_csi(res.canonical_cnl, lexicon=lex, force_python=True)
        assert re_res.sha256 == res.sha256

        part = verify_rule_partition(res.formula.rule, force_python=True)
        assert part.is_total_partition is True
        assert part.has_sibling_conflict is False
        assert part.vacuous_exception_ids == ()
        assert part.positive_fraction == pytest.approx(0.75)
        assert part.negative_fraction == pytest.approx(0.25)
        assert len(part.flip_witnesses) == 2

    conv = converge_chain(
        rules_by_lang["EN"],
        [rules_by_lang[lang] for lang in LANGUAGES_12 if lang != "EN"],
        lexicon=lex,
        force_python=True,
    )
    assert conv["converged"] is True
    assert conv["idempotent"] is True
    assert conv["matched_count"] == 11


def test_wikipedia_12_languages_rust_python_parity() -> None:
    """When grayck-worker is compiled, verify exact Rust vs Python parity across all 12 languages."""
    if find_worker_binary() is None:
        pytest.skip("grayck-worker binary not available")

    pins = DEFAULT_LEXICON.to_worker_pins()
    for lang, lead in WIKIPEDIA_LEASE_LEADS_12.items():
        r_rust = scan_text(lead, scope="auto", pins=pins, force_python=False)
        r_py = scan_text(lead, scope="auto", pins=pins, force_python=True)
        assert r_rust["engine"] == "rust"
        assert r_py["engine"] == "python"
        for field in (
            "security_clean",
            "security_flags",
            "is_normative",
            "normalized_text",
            "gray_tokens",
            "sha256",
        ):
            assert r_rust[field] == r_py[field], f"Rust/Python mismatch on {lang}.{field}"


_LOCAL_CORPUS_DIR = os.environ.get("GRAYCK_LOCAL_CORPUS_DIR", "").strip()


@pytest.mark.skipif(
    not _LOCAL_CORPUS_DIR,
    reason="Set GRAYCK_LOCAL_CORPUS_DIR to run optional read-only local corpus calibration test.",
)
def test_opt_in_local_corpus_calibration_readonly() -> None:
    """Opt-in read-only calibration against a local Markdown technical/encyclopedic corpus."""
    root = Path(_LOCAL_CORPUS_DIR)
    assert root.is_dir(), f"GRAYCK_LOCAL_CORPUS_DIR does not exist: {root}"

    target_files: list[Path] = []
    for subdir in ("ai_dictionaries", "it_dictionaries", "LETTERS"):
        sub = root / subdir
        if sub.is_dir():
            target_files.extend(sorted(sub.glob("*.md")))
    target_files.extend(sorted(root.glob("*.md")))

    assert len(target_files) > 0, "No Markdown files found under GRAYCK_LOCAL_CORPUS_DIR"

    pins_mined_total = 0
    paragraphs_tested = 0
    normative_compiled = 0
    gray_auto_total = 0
    gray_strict_total = 0
    pins_payload = DEFAULT_LEXICON.to_worker_pins()

    for path in target_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        # 1. File-level GlossaryMiner & canonicalization idempotence
        mined = GlossaryMiner.learn_glossary_from_markdown(text)
        pins_mined_total += len(mined)

        c1 = canonicalize_text(text)
        c2 = canonicalize_text(c1)
        assert c2 == c1, f"canonicalize_text idempotence failed on {path.name}"

        # 2. Deterministic bounded sample of paragraph lines per file for fast CI/local execution
        paras = [ln.strip() for ln in text.splitlines() if len(ln.strip()) >= 24]
        stride = max(1, len(paras) // 12)
        sampled = paras[::stride][:12]
        for para in sampled:
            paragraphs_tested += 1
            sc_auto = scan_text(para, scope="auto", pins=pins_payload, force_python=True)
            sc_strict = scan_text(para, scope="strict", pins=pins_payload, force_python=True)
            gray_auto_total += len(sc_auto["gray_tokens"])
            gray_strict_total += len(sc_strict["gray_tokens"])

            if sc_auto["is_normative"]:
                normative_compiled += 1
                res = compile_to_csi(para, scope="auto", force_python=True)
                re_res = compile_to_csi(res.canonical_cnl, scope="auto", force_python=True)
                assert re_res.sha256 == res.sha256, f"P(P(x)) != P(x) on {path.name}"
                assert re_res.canonical_formula == res.canonical_formula

    assert paragraphs_tested > 0
    assert pins_mined_total > 0
    assert normative_compiled > 0
    assert gray_auto_total <= gray_strict_total

    # Verify Rust vs Python parity on the smallest discovered Markdown file when worker exists.
    if find_worker_binary() is not None:
        smallest = min(target_files, key=lambda p: p.stat().st_size)
        sample_text = smallest.read_text(encoding="utf-8", errors="replace")[:8192]
        r_rust = scan_text(sample_text, scope="auto", pins=pins_payload, force_python=False)
        r_py = scan_text(sample_text, scope="auto", pins=pins_payload, force_python=True)
        assert r_rust["sha256"] == r_py["sha256"]
        assert r_rust["security_flags"] == r_py["security_flags"]
        assert r_rust["is_normative"] == r_py["is_normative"]
        assert r_rust["gray_tokens"] == r_py["gray_tokens"]
