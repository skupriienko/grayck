//! Security byte scanner, Quotient Lexicon Trie replacer, normative scope
//! detector, gray-token linter, and Damerau-Levenshtein advisor.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::canonical::{canonicalize_text, is_bidi_control, sha256_hex};

/// Normative modality markers (single-word lowercase forms).
const NORMATIVE_SINGLE_MARKERS: &[&str] = &[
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
    "pays",
    "responsible",
    "policy",
    "prohibition",
    "permission",
    "повинен",
    "заборонено",
    "окрім",
    "договір",
    "контракт",
];

/// Normative modality markers (multi-word lowercase phrases).
const NORMATIVE_PHRASE_MARKERS: &[&str] = &["за винятком"];

/// Scalar hedge words flagged as `GRAY-HEDGE` when unquantified.
const HEDGE_WORDS: &[&str] = &[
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
];

/// Clause-initial bare pronouns flagged as `GRAY-ANAPHORA`.
const ANAPHORA_PRONOUNS: &[&str] = &[
    "it", "this", "that", "they", "these", "those", "це", "воно", "вони",
];

/// Known shell commands for backtick command-substitution detection.
const SHELL_COMMANDS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "rm", "cat", "curl", "wget", "nc", "ncat", "netcat",
    "chmod", "chown", "sudo", "echo", "printf", "ls", "dir", "env", "eval", "exec", "python",
    "python3", "perl", "ruby", "node", "awk", "sed", "grep", "find", "xargs", "touch", "mkdir",
    "cp", "mv", "dd", "kill", "pkill", "head", "tail", "base64", "openssl", "uname", "whoami",
    "id", "tar", "gzip", "ssh", "scp",
];

/// Standalone single-word shell recon commands flagged inside backticks.
const STANDALONE_SHELL_COMMANDS: &[&str] = &[
    "whoami", "uname", "printenv", "ifconfig", "hostname", "netstat", "id", "ls", "pwd", "env",
    "ps", "sh", "bash", "cat", "rm", "date",
];

/// Record of a Quotient Lexicon (`pi`) alias-to-canonical substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub alias: String,
    pub canonical: String,
    pub offset: usize,
}

/// Diagnostic emitted by the `GrayToken` linter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrayToken {
    pub code: String,
    pub token: String,
    pub offset: usize,
    pub message: String,
}

/// Full output of `scan_text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub security_clean: bool,
    pub security_flags: Vec<String>,
    pub is_normative: bool,
    pub replacements: Vec<Replacement>,
    pub normalized_text: String,
    pub gray_tokens: Vec<GrayToken>,
    pub sha256: String,
}

/// Return true if `ch` is a Unicode word character (alphanumeric or underscore).
#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Return true if `ch` is in CJK script blocks where spaces do not delimit words.
#[inline]
fn is_cjk_char(ch: char) -> bool {
    let code = ch as u32;
    (0x3040..=0x30FF).contains(&code)
        || (0x3400..=0x4DBF).contains(&code)
        || (0x4E00..=0x9FFF).contains(&code)
        || (0xF900..=0xFAFF).contains(&code)
}

/// Perform security byte scanning on raw (pre-canonicalization) input text.
///
/// Detects:
/// - `"null_byte"` (`0x00`)
/// - `"bidi_control"` (`U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`)
/// - `"shell_injection"` (`$(...)`, backticks with shell commands, `bash -c` / `sh -c`)
#[must_use]
pub fn scan_security(raw: &str) -> Vec<String> {
    let mut flags = Vec::new();
    if raw.as_bytes().contains(&0) {
        flags.push("null_byte".to_string());
    }
    if raw.chars().any(is_bidi_control) {
        flags.push("bidi_control".to_string());
    }
    if detect_shell_injection(raw) {
        flags.push("shell_injection".to_string());
    }
    flags
}

fn detect_shell_injection(raw: &str) -> bool {
    has_dollar_command_subst(raw) || has_shell_dash_c(raw) || has_backtick_command(raw)
}

fn has_dollar_command_subst(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'(' {
            let mut j = i + 2;
            let mut has_non_ws = false;
            let mut found_close = false;
            while j < bytes.len() {
                if bytes[j] == b')' {
                    found_close = true;
                    if has_non_ws {
                        return true;
                    }
                    break;
                }
                if !bytes[j].is_ascii_whitespace() {
                    has_non_ws = true;
                }
                j += 1;
            }
            if !found_close {
                // No closing ')' anywhere in remaining input.
                return false;
            }
        }
        i += 1;
    }
    false
}

fn has_shell_dash_c(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let matched_len = if starts_with_ascii_ci_bytes(&bytes[i..], b"bash") {
            Some(4)
        } else if starts_with_ascii_ci_bytes(&bytes[i..], b"sh") {
            Some(2)
        } else {
            None
        };
        if let Some(cmd_len) = matched_len {
            // `bytes[i]` is ASCII ('b'/'B'/'s'/'S'), so `i` is guaranteed to be a UTF-8 char boundary.
            let left_ok = i == 0 || !is_word_byte_before(raw, i);
            if left_ok {
                let mut j = i + cmd_len;
                let ws_start = j;
                while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j > ws_start
                    && j + 1 < len
                    && bytes[j] == b'-'
                    && (bytes[j + 1] == b'c' || bytes[j + 1] == b'C')
                {
                    let right_ok = j + 2 == len || !is_word_byte_at(raw, j + 2);
                    if right_ok {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn is_word_byte_before(s: &str, idx: usize) -> bool {
    let b = s.as_bytes()[idx - 1];
    if b.is_ascii() {
        b.is_ascii_alphanumeric() || b == b'_'
    } else {
        s[..idx].chars().next_back().is_some_and(is_word_char)
    }
}

fn is_word_byte_at(s: &str, idx: usize) -> bool {
    let b = s.as_bytes()[idx];
    if b.is_ascii() {
        b.is_ascii_alphanumeric() || b == b'_'
    } else {
        s[idx..].chars().next().is_some_and(is_word_char)
    }
}

fn starts_with_ascii_ci_bytes(slice: &[u8], target: &[u8]) -> bool {
    if slice.len() < target.len() {
        return false;
    }
    slice[..target.len()]
        .iter()
        .zip(target)
        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
}

fn has_backtick_command(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'`' {
            // Skip fenced code block markers (```).
            if i + 2 < len && bytes[i + 1] == b'`' && bytes[i + 2] == b'`' {
                i += 3;
                continue;
            }
            let start = i + 1;
            let mut j = start;
            while j < len && bytes[j] != b'`' && bytes[j] != b'\n' {
                j += 1;
            }
            if j < len && bytes[j] == b'`' {
                let trimmed = raw[start..j].trim();
                if is_suspicious_backtick_payload(trimmed) {
                    return true;
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn is_suspicious_backtick_payload(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains(';')
        || trimmed.contains('|')
        || trimmed.contains("&&")
        || trimmed.contains('>')
        || trimmed.contains("/bin/")
        || trimmed.contains("/etc/passwd")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if STANDALONE_SHELL_COMMANDS.contains(&lower.as_str()) {
        return true;
    }
    let mut parts = lower.split_whitespace();
    if let (Some(first), Some(_second)) = (parts.next(), parts.next()) {
        if SHELL_COMMANDS.contains(&first) {
            return true;
        }
    }
    false
}

/// Default built-in multilingual Quotient Lexicon pins `(alias, canonical)`.
#[must_use]
pub fn default_pins() -> Vec<(String, String)> {
    const GROUPS: &[(&str, &[&str])] = &[
        (
            "flat",
            &[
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
            ],
        ),
        (
            "responsible",
            &[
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
            ],
        ),
        (
            "pay",
            &[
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
            ],
        ),
        (
            "landlord",
            &[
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
            ],
        ),
        (
            "repairs",
            &[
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
            ],
        ),
        (
            "garden",
            &[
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
            ],
        ),
        (
            "winter",
            &[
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
            ],
        ),
        (
            "small",
            &[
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
            ],
        ),
        (
            "rent",
            &[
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
            ],
        ),
        (
            "contract",
            &[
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
            ],
        ),
        (
            "except",
            &[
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
            ],
        ),
    ];

    let mut pins = Vec::new();
    for &(canonical, aliases) in GROUPS {
        for &alias in aliases {
            pins.push((alias.to_string(), canonical.to_string()));
        }
    }
    pins
}

#[derive(Debug, Clone, Default)]
struct TrieNode {
    children: BTreeMap<char, TrieNode>,
    terminal: Option<String>,
}

/// Longest-match-first Unicode word-boundary Quotient Lexicon (`pi`) Trie.
#[derive(Debug, Clone)]
pub struct QuotientTrie {
    root: TrieNode,
    ascii_first: [bool; 128],
}

static DEFAULT_TRIE: OnceLock<QuotientTrie> = OnceLock::new();

impl QuotientTrie {
    /// Return a cached reference to the default built-in Quotient Lexicon Trie.
    #[must_use]
    pub fn default_cached() -> &'static Self {
        DEFAULT_TRIE.get_or_init(|| Self::with_custom_pins(&[]))
    }

    /// Build a Trie combining default built-in pins with optional `custom_pins`.
    ///
    /// Custom pins override built-in mappings on colliding aliases, and transitive
    /// chains or canonical self-rewrites are normalized so `apply` is guaranteed
    /// idempotent (`f(f(x)) == f(x)`).
    #[must_use]
    pub fn with_custom_pins(custom_pins: &[(String, String)]) -> Self {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for (alias, canonical) in default_pins() {
            let key = alias.trim().to_lowercase();
            let val = canonical.trim().to_string();
            if !key.is_empty() && !val.is_empty() && key != val.to_lowercase() {
                map.insert(key, val);
            }
        }

        // Prevent built-in aliases from rewriting any explicitly chosen custom canonical.
        let mut custom_canonicals: BTreeSet<String> = BTreeSet::new();
        for (_, canonical) in custom_pins {
            let trimmed = canonical.trim();
            if !trimmed.is_empty() {
                custom_canonicals.insert(trimmed.to_lowercase());
            }
        }
        for c in &custom_canonicals {
            map.remove(c);
        }

        for (alias, canonical) in custom_pins {
            let key = alias.trim().to_lowercase();
            let val = canonical.trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                if key == val.to_lowercase() {
                    map.remove(&key);
                } else {
                    map.insert(key, val);
                }
            }
        }

        // Resolve transitive chains (a -> b -> c becomes a -> c), breaking cycles safely.
        let resolved = resolve_idempotent_map(&map);

        let mut root = TrieNode::default();
        let mut ascii_first = [false; 128];
        for (alias_lower, canonical) in resolved {
            if let Some(first) = alias_lower.chars().next() {
                if first.is_ascii() {
                    ascii_first[first as usize] = true;
                }
            }
            let mut node = &mut root;
            for ch in alias_lower.chars() {
                node = node.children.entry(ch).or_default();
            }
            node.terminal = Some(canonical);
        }
        Self { root, ascii_first }
    }

    /// Apply longest-match-first word-boundary substitutions to `input`.
    #[must_use]
    pub fn apply(&self, input: &str) -> (String, Vec<Replacement>) {
        let mut output = String::with_capacity(input.len());
        let mut replacements = Vec::new();
        let mut byte_pos: usize = 0;
        let mut char_idx: usize = 0;
        let mut copy_start: usize = 0;
        let mut prev_was_word = false;

        while byte_pos < input.len() {
            let rest = &input[byte_pos..];
            let Some(first_ch) = rest.chars().next() else {
                break;
            };
            let first_is_word = is_word_char(first_ch) && !is_cjk_char(first_ch);
            let left_boundary = !first_is_word || !prev_was_word;
            let can_start = left_boundary
                && (!first_ch.is_ascii()
                    || self.ascii_first[first_ch.to_ascii_lowercase() as usize]);

            let mut best: Option<(usize, usize, &str, bool)> = None;
            if can_start {
                let mut node = &self.root;
                let mut matched_chars: usize = 0;
                'walk: for (rel_byte, ch) in rest.char_indices() {
                    if ch.is_ascii() {
                        let lc = ch.to_ascii_lowercase();
                        match node.children.get(&lc) {
                            Some(next) => node = next,
                            None => break 'walk,
                        }
                    } else {
                        for lc in ch.to_lowercase() {
                            match node.children.get(&lc) {
                                Some(next) => node = next,
                                None => break 'walk,
                            }
                        }
                    }
                    matched_chars += 1;
                    let end_rel = rel_byte + ch.len_utf8();
                    if let Some(ref canonical) = node.terminal {
                        let last_is_word = is_word_char(ch) && !is_cjk_char(ch);
                        let right_boundary = !last_is_word
                            || !rest[end_rel..].chars().next().is_some_and(is_word_char);
                        if right_boundary {
                            best = Some((
                                byte_pos + end_rel,
                                matched_chars,
                                canonical.as_str(),
                                is_word_char(ch),
                            ));
                        }
                    }
                }
            }

            if let Some((end_byte, matched_chars, canonical, end_was_word)) = best {
                if byte_pos > copy_start {
                    output.push_str(&input[copy_start..byte_pos]);
                }
                let matched = &input[byte_pos..end_byte];
                if matched != canonical {
                    replacements.push(Replacement {
                        alias: matched.to_string(),
                        canonical: canonical.to_string(),
                        offset: char_idx,
                    });
                }
                output.push_str(canonical);
                byte_pos = end_byte;
                char_idx += matched_chars;
                copy_start = end_byte;
                prev_was_word = end_was_word;
            } else {
                prev_was_word = is_word_char(first_ch);
                byte_pos += first_ch.len_utf8();
                char_idx += 1;
            }
        }

        if copy_start < input.len() {
            output.push_str(&input[copy_start..]);
        }

        (output, replacements)
    }
}

fn resolve_idempotent_map(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut resolved = BTreeMap::new();
    for (k, v) in raw {
        let mut current = v.clone();
        let mut visited = BTreeSet::new();
        visited.insert(k.clone());
        for _ in 0..16 {
            let lower = current.to_lowercase();
            if visited.contains(&lower) {
                break;
            }
            visited.insert(lower.clone());
            if let Some(next) = raw.get(&lower) {
                current = next.clone();
            } else {
                break;
            }
        }
        if k != &current.to_lowercase() {
            resolved.insert(k.clone(), current);
        }
    }

    // Ensure no key appears as an exact token inside any canonical output.
    let canonical_tokens: BTreeSet<String> = resolved
        .values()
        .flat_map(|v| {
            extract_token_spans(v)
                .into_iter()
                .map(|sp| v[sp.byte_start..sp.byte_end].to_lowercase())
        })
        .collect();
    resolved.retain(|k, _| !canonical_tokens.contains(k));

    resolved
}

#[derive(Debug, Clone, Copy)]
struct TokenSpan {
    byte_start: usize,
    byte_end: usize,
    char_start: usize,
    starts_clause: bool,
    sentence_id: usize,
    has_digit: bool,
}

fn extract_token_spans(text: &str) -> Vec<TokenSpan> {
    let mut tokens = Vec::new();
    let mut at_clause_start = true;
    let mut sentence_id: usize = 0;
    let mut iter = text.char_indices().peekable();
    let mut char_idx: usize = 0;
    let mut prev_char: Option<char> = None;

    while let Some((byte_pos, ch)) = iter.next() {
        if is_word_char(ch) {
            let byte_start = byte_pos;
            let char_start = char_idx;
            let mut byte_end = byte_pos + ch.len_utf8();
            let mut has_digit = ch.is_ascii_digit();
            let mut last_ch = ch;
            char_idx += 1;

            while let Some(&(next_byte, next_ch)) = iter.peek() {
                if is_word_char(next_ch) {
                    let _ = iter.next();
                    byte_end = next_byte + next_ch.len_utf8();
                    has_digit |= next_ch.is_ascii_digit();
                    last_ch = next_ch;
                    char_idx += 1;
                } else if next_ch == '.' && last_ch.is_ascii_digit() {
                    let after_dot_byte = next_byte + 1;
                    let after_dot_digit = text[after_dot_byte..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_digit());
                    if after_dot_digit {
                        let _ = iter.next();
                        byte_end = after_dot_byte;
                        last_ch = '.';
                        char_idx += 1;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }

            tokens.push(TokenSpan {
                byte_start,
                byte_end,
                char_start,
                starts_clause: at_clause_start,
                sentence_id,
                has_digit,
            });
            at_clause_start = false;
            prev_char = Some(last_ch);
        } else {
            let next_char = iter.peek().map(|&(_, c)| c);
            let is_decimal_dot = ch == '.'
                && prev_char.is_some_and(|p| p.is_ascii_digit())
                && next_char.is_some_and(|n| n.is_ascii_digit());
            if matches!(ch, '!' | '?' | ';') || (ch == '.' && !is_decimal_dot) {
                at_clause_start = true;
                sentence_id += 1;
            }
            prev_char = Some(ch);
            char_idx += 1;
        }
    }
    tokens
}

fn matches_any_ci(word: &str, list: &[&str]) -> bool {
    if word.is_ascii() {
        list.iter()
            .any(|&cand| cand.is_ascii() && word.eq_ignore_ascii_case(cand))
    } else {
        let lower = word.to_lowercase();
        list.contains(&lower.as_str())
    }
}

fn detect_normative_from_spans(text: &str, spans: &[TokenSpan]) -> bool {
    for sp in spans {
        if matches_any_ci(&text[sp.byte_start..sp.byte_end], NORMATIVE_SINGLE_MARKERS) {
            return true;
        }
    }
    for phrase in NORMATIVE_PHRASE_MARKERS {
        let parts: Vec<&str> = phrase.split_whitespace().collect();
        if parts.len() >= 2 && spans.len() >= parts.len() {
            for window in spans.windows(parts.len()) {
                let same_sentence = window
                    .iter()
                    .all(|t| t.sentence_id == window[0].sentence_id);
                if same_sentence
                    && window.iter().zip(parts.iter()).all(|(t, &p)| {
                        let slice = &text[t.byte_start..t.byte_end];
                        if slice.is_ascii() && p.is_ascii() {
                            slice.eq_ignore_ascii_case(p)
                        } else {
                            slice.to_lowercase() == p
                        }
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Detect whether `text` contains any normative modality markers.
#[must_use]
pub fn detect_normative_markers(text: &str) -> bool {
    let spans = extract_token_spans(text);
    detect_normative_from_spans(text, &spans)
}

fn lint_gray_tokens_from_spans(text: &str, spans: &[TokenSpan]) -> Vec<GrayToken> {
    let mut diagnostics = Vec::new();

    for (idx, sp) in spans.iter().enumerate() {
        let word = &text[sp.byte_start..sp.byte_end];
        if sp.starts_clause && matches_any_ci(word, ANAPHORA_PRONOUNS) {
            diagnostics.push(GrayToken {
                code: "GRAY-ANAPHORA".to_string(),
                token: word.to_string(),
                offset: sp.char_start,
                message: format!(
                    "Clause-initial bare pronoun '{word}' lacks an explicit antecedent"
                ),
            });
        }

        if matches_any_ci(word, HEDGE_WORDS) {
            let lo = idx.saturating_sub(2);
            let hi = (idx + 2).min(spans.len().saturating_sub(1));
            let has_numeric_bound = (lo..=hi)
                .any(|j| j != idx && spans[j].sentence_id == sp.sentence_id && spans[j].has_digit);
            if !has_numeric_bound {
                diagnostics.push(GrayToken {
                    code: "GRAY-HEDGE".to_string(),
                    token: word.to_string(),
                    offset: sp.char_start,
                    message: format!(
                        "Unquantified scalar hedge '{word}' has no numeric bound within 2 tokens"
                    ),
                });
            }
        }
    }

    diagnostics
}

/// Run the `GrayToken` linter (`GRAY-HEDGE` and `GRAY-ANAPHORA`) on `text`.
#[must_use]
pub fn lint_gray_tokens(text: &str) -> Vec<GrayToken> {
    let spans = extract_token_spans(text);
    lint_gray_tokens_from_spans(text, &spans)
}

/// Run the complete scanning pipeline:
/// 1. Raw security byte scan (`null_byte`, `bidi_control`, `shell_injection`)
/// 2. Idempotent text canonicalization
/// 3. Quotient Lexicon (`pi`) longest-match-first substitution
/// 4. Normative scope detection (`"auto" | "normative" | "strict"`)
/// 5. Conditional `GrayToken` linting (`GRAY-HEDGE`, `GRAY-ANAPHORA`)
/// 6. SHA-256 digest of `normalized_text`
#[must_use]
pub fn scan_text(text: &str, scope: &str, custom_pins: &[(String, String)]) -> ScanReport {
    let security_flags = scan_security(text);
    let security_clean = security_flags.is_empty();

    let canonicalized = canonicalize_text(text);
    let (projected, replacements) = if custom_pins.is_empty() {
        QuotientTrie::default_cached().apply(&canonicalized)
    } else {
        QuotientTrie::with_custom_pins(custom_pins).apply(&canonicalized)
    };
    let normalized_text = canonicalize_text(&projected);

    let canonical_spans = extract_token_spans(&canonicalized);
    let is_normative = detect_normative_from_spans(&canonicalized, &canonical_spans)
        || detect_normative_markers(&normalized_text);
    let lint_active = scope == "strict" || scope == "normative" || is_normative;

    let gray_tokens = if lint_active {
        lint_gray_tokens_from_spans(&canonicalized, &canonical_spans)
    } else {
        Vec::new()
    };

    let sha256 = sha256_hex(normalized_text.as_bytes());

    ScanReport {
        security_clean,
        security_flags,
        is_normative,
        replacements,
        normalized_text,
        gray_tokens,
        sha256,
    }
}

/// Compute Optimal String Alignment (restricted Damerau-Levenshtein) edit distance
/// over Unicode scalar values.
#[must_use]
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut d = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }

    d[m][n]
}

/// Suggest the closest canonical term from `candidates` within Damerau-Levenshtein
/// distance `<= 2` (case-insensitive, deterministic lexicographical tie-breaking).
#[must_use]
pub fn suggest_canonical(word: &str, candidates: &[&str]) -> Option<String> {
    let target = word.trim().to_lowercase();
    if target.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &str)> = None;
    for &cand in candidates {
        let cand_trimmed = cand.trim();
        if cand_trimmed.is_empty() {
            continue;
        }
        let dist = damerau_levenshtein(&target, &cand_trimmed.to_lowercase());
        if dist <= 2 {
            match best {
                None => best = Some((dist, cand_trimmed)),
                Some((best_dist, best_str)) => {
                    if dist < best_dist || (dist == best_dist && cand_trimmed < best_str) {
                        best = Some((dist, cand_trimmed));
                    }
                }
            }
        }
    }
    best.map(|(_, s)| s.to_string())
}
