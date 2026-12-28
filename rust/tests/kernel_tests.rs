//! Integration tests for `grayck_core` and the `grayck-worker` JSON-over-stdio binary.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

use grayck_core::bdd::{
    verify_partition, verify_partition_bitset, verify_partition_robdd, ExceptionSpec,
};
use grayck_core::canonical::{canonicalize_text, fnv1a_64, sha256_hex};
use grayck_core::handle_json_line;
use grayck_core::scanner::{damerau_levenshtein, scan_security, scan_text, suggest_canonical};

// ============================================================================
// 1. Canonicalization & Hashing (NIST FIPS 180-4 + FNV-1a + Idempotence)
// ============================================================================

#[test]
fn test_sha256_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // Multi-block NIST vector (112 bytes).
    assert_eq!(
        sha256_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
}

#[test]
fn test_fnv1a_64_known_vectors() {
    assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
}

#[test]
fn test_canonicalize_text_cleaning_and_idempotence() {
    let dirty = "  \u{202E}Hello\0   ,\tworld ! \r\n\r\n\r\n\r\n  Second  line  ; ok ? \r\n ";
    let clean = canonicalize_text(dirty);
    assert_eq!(clean, "Hello, world!\n\n Second line; ok?");
    assert_eq!(canonicalize_text(&clean), clean);

    let cases = [
        "",
        "   \t\r\n\0\u{200E}\u{200F}\u{202A}\u{202E}\u{2066}\u{2069}  ",
        "a   ,  b  .  c  ;  d  !  e  ?",
        "line1\r\n\r\n\r\n\r\n\r\nline2",
        "line1\n   \n  \t \nline2",
        "Квартира  \u{202E}  ,  сад  !  Зима  .",
        "   ,.;!?   ",
        "a\rb\rc\r\r\rd",
    ];
    for input in cases {
        let once = canonicalize_text(input);
        let twice = canonicalize_text(&once);
        assert_eq!(once, twice, "idempotence violated for input: {input:?}");
        assert!(!once.contains('\0'));
        assert!(!once.contains('\r'));
        assert!(!once.contains('\u{202E}'));
        assert!(!once.contains("\n\n\n"));
    }
}

// ============================================================================
// 2. Scanner: Security, Quotient Lexicon Trie, Scope, Gray Tokens, Suggestions
// ============================================================================

#[test]
fn test_security_byte_scan() {
    assert!(scan_security("Your contract says you pay for repairs.").is_empty());
    assert!(scan_security("Set `audit_mode` to `true` in config.").is_empty());

    assert_eq!(scan_security("hello\0world"), vec!["null_byte"]);
    assert_eq!(scan_security("safe\u{202E}text"), vec!["bidi_control"]);
    assert_eq!(scan_security("run $(rm -rf /) now"), vec!["shell_injection"]);
    assert_eq!(scan_security("exec `cat /etc/passwd`"), vec!["shell_injection"]);
    assert_eq!(scan_security("use `whoami` check"), vec!["shell_injection"]);
    assert_eq!(scan_security("run bash -c 'id'"), vec!["shell_injection"]);
    assert_eq!(scan_security("run SH -c whoami"), vec!["shell_injection"]);

    // Combined threats detected on raw input before canonicalization strips them.
    let combined = "\0\u{2066}pay $(id)";
    let report = scan_text(combined, "auto", &[]);
    assert!(!report.security_clean);
    assert_eq!(
        report.security_flags,
        vec!["null_byte", "bidi_control", "shell_injection"]
    );
    assert!(!report.normalized_text.contains('\0'));
    assert!(!report.normalized_text.contains('\u{2066}'));
}

#[test]
fn test_quotient_lexicon_longest_match_boundaries_and_idempotence() {
    let text = "Suppose you rent an apartment with a little yardstick and yard. \
                The owner pays repair costs, except in winter, when it is a stumbling block.";
    let first = scan_text(text, "auto", &[]);
    assert!(first.normalized_text.contains("flat"));
    assert!(first.normalized_text.contains("small"));
    assert!(first.normalized_text.contains("yardstick")); // word boundary preserved!
    assert!(first.normalized_text.contains("garden"));
    assert!(first.normalized_text.contains("landlord"));
    assert!(first.normalized_text.contains("repairs"));
    assert!(first.normalized_text.contains("responsible"));
    assert!(!first.normalized_text.contains("stumbling block"));
    assert!(!first.normalized_text.contains("repair costs"));

    // Strictly idempotent: f(f(x)) == f(x) and zero further replacements.
    let second = scan_text(&first.normalized_text, "auto", &[]);
    assert_eq!(second.normalized_text, first.normalized_text);
    assert_eq!(second.sha256, first.sha256);
    assert!(second.replacements.is_empty());

    // Multilingual + custom pins idempotence.
    let uk_text = "Квартира має невеликий сад; орендодавець оплачувати ремонт, окрім взимку (проблема).";
    let custom = vec![("custom_alias".to_string(), "canonical_term".to_string())];
    let uk1 = scan_text(uk_text, "auto", &custom);
    let uk2 = scan_text(&uk1.normalized_text, "auto", &custom);
    assert_eq!(uk1.normalized_text, uk2.normalized_text);
    assert!(uk1.is_normative);
    assert!(uk1.normalized_text.contains("flat"));
    assert!(uk1.normalized_text.contains("small"));
    assert!(uk1.normalized_text.contains("garden"));
    assert!(uk1.normalized_text.contains("landlord"));
    assert!(uk1.normalized_text.contains("repairs"));
    assert!(uk1.normalized_text.contains("winter"));
    assert!(uk1.normalized_text.contains("responsible"));
}

#[test]
fn test_normative_scope_and_gray_token_linter() {
    // Non-normative prose in scope="auto" emits ZERO gray tokens.
    let narrative = "It was a sunny morning. Usually birds fly fast over the river.";
    let auto_rep = scan_text(narrative, "auto", &[]);
    assert!(!auto_rep.is_normative);
    assert!(auto_rep.gray_tokens.is_empty());

    // Same narrative in scope="strict" DOES lint gray tokens.
    let strict_rep = scan_text(narrative, "strict", &[]);
    assert!(!strict_rep.is_normative);
    let codes: Vec<&str> = strict_rep.gray_tokens.iter().map(|g| g.code.as_str()).collect();
    assert!(codes.contains(&"GRAY-ANAPHORA"));
    assert_eq!(
        codes.iter().filter(|&&c| c == "GRAY-HEDGE").count(),
        2,
        "expected GRAY-HEDGE for 'Usually' and 'fast'"
    );

    // Same narrative in scope="normative" lints while preserving truthful is_normative.
    let norm_rep = scan_text(narrative, "normative", &[]);
    assert!(!norm_rep.is_normative);
    assert!(!norm_rep.gray_tokens.is_empty());

    // Quantified hedges within 2 tokens are NOT flagged; unquantified ARE flagged.
    let quantified = "Services must respond fast (< 10ms) and arrive within approximately 5 days. \
                      Rule 1. Usually tenants must comply. It applies always.";
    let q_rep = scan_text(quantified, "auto", &[]);
    assert!(q_rep.is_normative);
    let flagged_tokens: Vec<(&str, &str)> = q_rep
        .gray_tokens
        .iter()
        .map(|g| (g.code.as_str(), g.token.as_str()))
        .collect();
    assert!(!flagged_tokens.contains(&("GRAY-HEDGE", "fast")));
    assert!(!flagged_tokens.contains(&("GRAY-HEDGE", "approximately")));
    assert!(flagged_tokens.contains(&("GRAY-HEDGE", "Usually")));
    assert!(flagged_tokens.contains(&("GRAY-ANAPHORA", "It")));

    // Ukrainian normative + hedge + anaphora detection.
    let uk_gray = "Орендар повинен платити швидко. Це заборонено за винятком зими.";
    let uk_rep = scan_text(uk_gray, "auto", &[]);
    assert!(uk_rep.is_normative);
    assert!(uk_rep
        .gray_tokens
        .iter()
        .any(|g| g.code == "GRAY-HEDGE" && g.token == "швидко"));
    assert!(uk_rep
        .gray_tokens
        .iter()
        .any(|g| g.code == "GRAY-ANAPHORA" && g.token == "Це"));
}

#[test]
fn test_damerau_levenshtein_and_suggest_canonical() {
    assert_eq!(damerau_levenshtein("garden", "garden"), 0);
    assert_eq!(damerau_levenshtein("gardne", "garden"), 1); // transposition
    assert_eq!(damerau_levenshtein("repars", "repairs"), 1); // deletion
    assert_eq!(damerau_levenshtein("landlrod", "landlord"), 1);
    assert_eq!(damerau_levenshtein("kitten", "sitting"), 3);

    let cands = ["flat", "garden", "landlord", "repairs", "winter", "responsible"];
    assert_eq!(suggest_canonical("gardne", &cands), Some("garden".to_string()));
    assert_eq!(suggest_canonical("LANDLROD", &cands), Some("landlord".to_string()));
    assert_eq!(suggest_canonical("wintr", &cands), Some("winter".to_string()));
    assert_eq!(suggest_canonical("completely_different", &cands), None);
}

// ============================================================================
// 3. Dual-Tier Binary Boolean Partition Engine (BitSet + ROBDD)
// ============================================================================

fn garden_winter_exceptions() -> (Vec<String>, Vec<ExceptionSpec>) {
    let vars = vec!["garden".to_string(), "winter".to_string()];
    let excs = vec![
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1]], // garden
            polarity: 0,              // landlord pays (NEGATIVE)
        },
        ExceptionSpec {
            id: 2,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![2]], // winter
            polarity: 1,              // tenant pays (POSITIVE)
        },
    ];
    (vars, excs)
}

#[test]
fn test_garden_winter_bitset_and_robdd_parity() {
    let (vars, excs) = garden_winter_exceptions();
    let res = verify_partition(2, &vars, 1, &excs).expect("garden-winter must verify");

    assert_eq!(res.tier_used, "bitset");
    assert!(res.is_total_partition);
    assert!(!res.has_sibling_conflict);
    assert!(res.conflict_witness.is_none());
    assert!(res.vacuous_exception_ids.is_empty());
    assert!((res.positive_fraction - 0.75).abs() < 1e-12);
    assert!((res.negative_fraction - 0.25).abs() < 1e-12);
    assert_eq!(res.bdd_nodes, 0);
    assert_eq!(res.flip_witnesses.len(), 2);

    // Witness 1: garden flips from false -> true with winter=false (1 -> 0).
    let w1 = &res.flip_witnesses[0];
    assert_eq!(w1.exception_id, 1);
    assert_eq!(w1.depth, 1);
    assert_eq!(w1.flipped_var, "garden");
    assert_eq!(w1.base_state.get("garden"), Some(&false));
    assert_eq!(w1.base_state.get("winter"), Some(&false));
    assert_eq!(w1.flipped_state.get("garden"), Some(&true));
    assert_eq!(w1.flipped_state.get("winter"), Some(&false));
    assert_eq!(w1.polarity_before, 1);
    assert_eq!(w1.polarity_after, 0);

    // Witness 2: winter flips from false -> true with garden=true (0 -> 1).
    let w2 = &res.flip_witnesses[1];
    assert_eq!(w2.exception_id, 2);
    assert_eq!(w2.depth, 2);
    assert_eq!(w2.flipped_var, "winter");
    assert_eq!(w2.base_state.get("garden"), Some(&true));
    assert_eq!(w2.base_state.get("winter"), Some(&false));
    assert_eq!(w2.flipped_state.get("garden"), Some(&true));
    assert_eq!(w2.flipped_state.get("winter"), Some(&true));
    assert_eq!(w2.polarity_before, 0);
    assert_eq!(w2.polarity_after, 1);

    // Exact Tier A == Tier B parity check!
    let robdd = verify_partition_robdd(2, &vars, 1, &excs).expect("robdd verify");
    assert_eq!(robdd.tier_used, "robdd");
    assert!(robdd.bdd_nodes > 0);
    assert_eq!(robdd.is_total_partition, res.is_total_partition);
    assert_eq!(robdd.has_sibling_conflict, res.has_sibling_conflict);
    assert_eq!(robdd.conflict_witness, res.conflict_witness);
    assert_eq!(robdd.vacuous_exception_ids, res.vacuous_exception_ids);
    assert!((robdd.positive_fraction - res.positive_fraction).abs() < 1e-12);
    assert!((robdd.negative_fraction - res.negative_fraction).abs() < 1e-12);
    assert_eq!(robdd.flip_witnesses, res.flip_witnesses);
}

#[test]
fn test_sibling_conflict_and_agreeing_siblings_parity() {
    let vars = vec!["garden".to_string(), "winter".to_string(), "holiday".to_string()];

    // Case 1: Overlapping siblings with OPPOSITE effective polarities -> conflict!
    let conflicting = vec![
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1]], // garden -> 0
            polarity: 0,
        },
        ExceptionSpec {
            id: 2,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![2]], // winter -> 1
            polarity: 1,
        },
    ];
    let bs = verify_partition_bitset(3, &vars, 1, &conflicting).expect("bitset");
    let bd = verify_partition_robdd(3, &vars, 1, &conflicting).expect("robdd");
    assert!(bs.has_sibling_conflict);
    assert!(!bs.is_total_partition);
    let expected_witness: BTreeMap<String, bool> = [
        ("garden".to_string(), true),
        ("winter".to_string(), true),
        ("holiday".to_string(), false),
    ]
    .into_iter()
    .collect();
    assert_eq!(bs.conflict_witness, Some(expected_witness.clone()));
    assert_eq!(bd.conflict_witness, Some(expected_witness));
    assert_eq!(bs.has_sibling_conflict, bd.has_sibling_conflict);

    // Case 2: Overlapping siblings with SAME effective polarity -> NO conflict!
    let agreeing = vec![
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1]], // garden -> 0
            polarity: 0,
        },
        ExceptionSpec {
            id: 2,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![2]], // winter -> 0
            polarity: 0,
        },
    ];
    let bs2 = verify_partition_bitset(3, &vars, 1, &agreeing).expect("bitset");
    let bd2 = verify_partition_robdd(3, &vars, 1, &agreeing).expect("robdd");
    assert!(!bs2.has_sibling_conflict);
    assert!(bs2.is_total_partition);
    assert!((bs2.positive_fraction - 0.25).abs() < 1e-12);
    assert_eq!(bs2.flip_witnesses, bd2.flip_witnesses);
    assert_eq!(bs2.vacuous_exception_ids, bd2.vacuous_exception_ids);
}

#[test]
fn test_vacuous_exceptions_and_negative_dnf_parity() {
    let vars = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    let excs = vec![
        // Real override: (a AND !b) OR c -> 0
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1, -2], vec![3]],
            polarity: 0,
        },
        // Vacuous: unreachable because parent requires a & !b | c while guard is !a & !c
        ExceptionSpec {
            id: 2,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![-1, -3]],
            polarity: 1,
        },
        // Vacuous: same polarity as parent (0 -> 0)
        ExceptionSpec {
            id: 3,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![2]],
            polarity: 0,
        },
        // Vacuous: empty DNF (constant FALSE)
        ExceptionSpec {
            id: 4,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![],
            polarity: 0,
        },
    ];
    let bs = verify_partition_bitset(3, &vars, 1, &excs).expect("bitset");
    let bd = verify_partition_robdd(3, &vars, 1, &excs).expect("robdd");
    assert_eq!(bs.vacuous_exception_ids, vec![2, 3, 4]);
    assert_eq!(bd.vacuous_exception_ids, vec![2, 3, 4]);
    assert_eq!(bs.flip_witnesses.len(), 1);
    assert_eq!(bs.flip_witnesses, bd.flip_witnesses);

    // Verify Hamming distance == 1 on the witness.
    let w = &bs.flip_witnesses[0];
    let diff_count = w
        .base_state
        .iter()
        .filter(|(k, &v)| w.flipped_state.get(*k) != Some(&v))
        .count();
    assert_eq!(diff_count, 1);
    assert_ne!(w.polarity_before, w.polarity_after);
}

#[test]
fn test_robdd_scaling_24_40_and_64_vars() {
    // 24-variable chain of 8 alternating nested exceptions.
    let vars24: Vec<String> = (0..24).map(|i| format!("x{i}")).collect();
    let excs24: Vec<ExceptionSpec> = (1..=8)
        .map(|d| ExceptionSpec {
            id: d,
            depth: d,
            parent_id: if d == 1 { None } else { Some(d - 1) },
            guard_dnf: vec![vec![d as i32]],
            polarity: u8::from(d % 2 == 0),
        })
        .collect();
    let t24 = Instant::now();
    let r24 = verify_partition(24, &vars24, 1, &excs24).expect("24-var ROBDD");
    let elapsed24 = t24.elapsed();
    assert_eq!(r24.tier_used, "robdd");
    assert!(r24.is_total_partition);
    assert!(r24.vacuous_exception_ids.is_empty());
    assert!(r24.bdd_nodes > 0);
    assert_eq!(r24.flip_witnesses.len(), 8);
    assert!(
        elapsed24.as_secs_f64() < 2.0,
        "24-var ROBDD took too long: {elapsed24:?}"
    );
    // Exact alternating sum: 1 - 1/2 + 1/4 - 1/8 + 1/16 - 1/32 + 1/64 - 1/128 + 1/256 = 171/256
    assert!((r24.positive_fraction - (171.0 / 256.0)).abs() < 1e-12);

    // 40-variable chain of 12 alternating nested exceptions + 1 vacuous branch.
    let vars40: Vec<String> = (0..40).map(|i| format!("p{i}")).collect();
    let mut excs40: Vec<ExceptionSpec> = (1..=12)
        .map(|d| ExceptionSpec {
            id: d,
            depth: d,
            parent_id: if d == 1 { None } else { Some(d - 1) },
            guard_dnf: vec![vec![(d * 3) as i32]],
            polarity: u8::from(d % 2 == 0),
        })
        .collect();
    // Contradictory child of exception 1 (requires p3 AND !p3) -> vacuous!
    excs40.push(ExceptionSpec {
        id: 99,
        depth: 2,
        parent_id: Some(1),
        guard_dnf: vec![vec![-3]],
        polarity: 1,
    });
    let t40 = Instant::now();
    let r40 = verify_partition(40, &vars40, 1, &excs40).expect("40-var ROBDD");
    let elapsed40 = t40.elapsed();
    assert_eq!(r40.tier_used, "robdd");
    assert!(r40.is_total_partition);
    assert_eq!(r40.vacuous_exception_ids, vec![99]);
    assert_eq!(r40.flip_witnesses.len(), 12);
    assert!(r40.bdd_nodes > 0);
    assert!(
        elapsed40.as_secs_f64() < 2.0,
        "40-var ROBDD took too long: {elapsed40:?}"
    );
    for w in &r40.flip_witnesses {
        assert_eq!(w.base_state.len(), 40);
        assert_eq!(w.flipped_state.len(), 40);
        let hd = w
            .base_state
            .iter()
            .filter(|(k, &v)| w.flipped_state.get(*k) != Some(&v))
            .count();
        assert_eq!(hd, 1, "expected Hamming distance 1 for exception {}", w.exception_id);
        assert_ne!(w.polarity_before, w.polarity_after);
    }

    // 64-variable ROBDD ceiling check (no overflow!).
    let vars64: Vec<String> = (0..64).map(|i| format!("b{i}")).collect();
    let excs64 = vec![
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1, 64]],
            polarity: 0,
        },
        ExceptionSpec {
            id: 2,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![32]],
            polarity: 1,
        },
    ];
    let t64 = Instant::now();
    let r64 = verify_partition(64, &vars64, 1, &excs64).expect("64-var ROBDD");
    let elapsed64 = t64.elapsed();
    assert_eq!(r64.tier_used, "robdd");
    assert!(r64.is_total_partition);
    // Negative only when b0=T & b63=T & b31=F => 1/8 = 0.125, Positive = 0.875.
    assert!((r64.negative_fraction - 0.125).abs() < 1e-12);
    assert!((r64.positive_fraction - 0.875).abs() < 1e-12);
    assert_eq!(r64.flip_witnesses.len(), 2);
    eprintln!(
        "ROBDD timings: 24-var(8 exc)={:?} ({} nodes), 40-var(13 exc)={:?} ({} nodes), 64-var(2 exc)={:?} ({} nodes)",
        elapsed24, r24.bdd_nodes, elapsed40, r40.bdd_nodes, elapsed64, r64.bdd_nodes
    );
}

#[test]
fn test_partition_validation_errors_and_zero_vars() {
    // 0 vars with tautology exception [[]] works cleanly.
    let zero_res = verify_partition(
        0,
        &[],
        1,
        &[ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![]],
            polarity: 0,
        }],
    )
    .expect("0-var partition");
    assert_eq!(zero_res.tier_used, "bitset");
    assert!((zero_res.positive_fraction - 0.0).abs() < 1e-12);
    assert!((zero_res.negative_fraction - 1.0).abs() < 1e-12);

    // > 64 vars rejected.
    assert!(verify_partition(65, &[], 1, &[]).is_err());
    // Invalid literal 0 rejected.
    assert!(verify_partition(
        2,
        &[],
        1,
        &[ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![0]],
            polarity: 0,
        }]
    )
    .is_err());
    // Cycle in parent_id rejected.
    assert!(verify_partition(
        2,
        &[],
        1,
        &[
            ExceptionSpec {
                id: 1,
                depth: 1,
                parent_id: Some(2),
                guard_dnf: vec![vec![1]],
                polarity: 0,
            },
            ExceptionSpec {
                id: 2,
                depth: 2,
                parent_id: Some(1),
                guard_dnf: vec![vec![2]],
                polarity: 1,
            },
        ]
    )
    .is_err());
}

// ============================================================================
// 4. JSON-over-Stdio Dispatcher & Subprocess Worker Round-Trips
// ============================================================================

#[test]
fn test_json_dispatcher_all_ops_and_errors() {
    let ping = handle_json_line(r#"{"op":"ping"}"#);
    assert_eq!(
        ping,
        r#"{"ok":true,"engine":"grayck-worker","version":"0.1.0","unsafe_code":"forbidden"}"#
    );

    let sha = handle_json_line(r#"{"op":"sha256","text":"abc"}"#);
    assert!(sha.contains(r#""ok":true"#));
    assert!(sha.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert!(sha.contains(r#""fnv1a64":"#));

    // Unicode \uXXXX escape + BiDi \u202e + custom pins!
    let scan_req = r#"{"op":"scan","text":"Your contract says \u043a\u0432\u0430\u0440\u0442\u0438\u0440\u0430 \u202e usually foo.","scope":"auto","pins":[{"alias":"foo","canonical":"bar"}]}"#;
    let scan_resp = handle_json_line(scan_req);
    assert!(scan_resp.contains(r#""ok":true"#));
    assert!(scan_resp.contains(r#""security_clean":false"#));
    assert!(scan_resp.contains(r#""bidi_control""#));
    assert!(scan_resp.contains(r#""is_normative":true"#));
    assert!(scan_resp.contains(r#""GRAY-HEDGE""#));
    assert!(scan_resp.contains("Your contract says flat usually bar."));

    let part_req = r#"{"op":"verify_partition","num_vars":2,"var_names":["garden","winter"],"base_polarity":1,"exceptions":[{"id":1,"depth":1,"parent_id":null,"guard_dnf":[[1]],"polarity":0},{"id":2,"depth":2,"parent_id":1,"guard_dnf":[[2]],"polarity":1}]}"#;
    let part_resp = handle_json_line(part_req);
    assert!(part_resp.contains(r#""ok":true"#));
    assert!(part_resp.contains(r#""tier_used":"bitset""#));
    assert!(part_resp.contains(r#""is_total_partition":true"#));
    assert!(part_resp.contains(r#""positive_fraction":0.75"#));
    assert!(part_resp.contains(r#""negative_fraction":0.25"#));

    // Malformed JSON and unknown ops return {"ok":false,"error":...} without panicking.
    for bad in [
        "",
        "{not valid json",
        "[]",
        "{}",
        r#"{"op":"nonexistent"}"#,
        r#"{"op":"sha256","text":123}"#,
        r#"{"op":"verify_partition","num_vars":99,"base_polarity":1,"exceptions":[]}"#,
    ] {
        let resp = handle_json_line(bad);
        assert!(
            resp.starts_with(r#"{"ok":false,"error":"#),
            "expected error JSON for {bad:?}, got {resp}"
        );
    }
}

#[test]
fn test_worker_binary_stdio_batch_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_grayck-worker");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grayck-worker");

    let batch = concat!(
        "{\"op\":\"ping\"}\n",
        "{\"op\":\"sha256\",\"text\":\"\"}\n",
        "{\"op\":\"scan\",\"text\":\"Usually it works.\",\"scope\":\"auto\"}\n",
        "{\"op\":\"verify_partition\",\"num_vars\":17,\"base_polarity\":1,\"exceptions\":[{\"id\":1,\"depth\":1,\"parent_id\":null,\"guard_dnf\":[[1]],\"polarity\":0}]}\n",
        "{malformed\n"
    );

    {
        let stdin = child.stdin.as_mut().expect("worker stdin");
        stdin.write_all(batch.as_bytes()).expect("write batch");
    }

    let output = child.wait_with_output().expect("wait worker");
    assert!(output.status.success(), "worker exited with {:?}", output.status);
    let stdout = String::from_utf8(output.stdout).expect("valid utf8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 5, "expected 5 JSON response lines, got: {stdout}");
    assert!(lines[0].contains(r#""engine":"grayck-worker""#));
    assert!(lines[1].contains("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    assert!(lines[2].contains(r#""is_normative":false"#));
    assert!(lines[2].contains(r#""gray_tokens":[]"#));
    assert!(lines[3].contains(r#""tier_used":"robdd""#));
    assert!(lines[3].contains(r#""positive_fraction":0.5"#));
    assert!(lines[4].starts_with(r#"{"ok":false,"error":"#));
}

#[test]
fn test_16_var_bitset_vs_robdd_exact_parity() {
    let vars: Vec<String> = (0..16).map(|i| format!("v{i}")).collect();
    let excs = vec![
        ExceptionSpec {
            id: 1,
            depth: 1,
            parent_id: None,
            guard_dnf: vec![vec![1, -2], vec![16]],
            polarity: 0,
        },
        ExceptionSpec {
            id: 2,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![8, 9]],
            polarity: 1,
        },
        ExceptionSpec {
            id: 3,
            depth: 2,
            parent_id: Some(1),
            guard_dnf: vec![vec![-1, -16]], // impossible under parent -> vacuous!
            polarity: 1,
        },
    ];
    let bs = verify_partition_bitset(16, &vars, 1, &excs).expect("16-var bitset");
    let bd = verify_partition_robdd(16, &vars, 1, &excs).expect("16-var robdd");
    assert_eq!(bs.tier_used, "bitset");
    assert_eq!(bd.tier_used, "robdd");
    assert_eq!(bs.is_total_partition, bd.is_total_partition);
    assert_eq!(bs.has_sibling_conflict, bd.has_sibling_conflict);
    assert_eq!(bs.conflict_witness, bd.conflict_witness);
    assert_eq!(bs.vacuous_exception_ids, vec![3]);
    assert_eq!(bs.vacuous_exception_ids, bd.vacuous_exception_ids);
    assert!((bs.positive_fraction - bd.positive_fraction).abs() < 1e-12);
    assert!((bs.negative_fraction - bd.negative_fraction).abs() < 1e-12);
    assert_eq!(bs.flip_witnesses, bd.flip_witnesses);
}

#[test]
fn test_multilingual_cjk_and_surrogate_json_roundtrip() {
    // Japanese & Chinese CJK without spaces between words.
    let ja = scan_text("小さなアパートと庭の修理費は家主が負担する。冬季は問題。", "auto", &[]);
    assert!(ja.normalized_text.contains("small"));
    assert!(ja.normalized_text.contains("flat"));
    assert!(ja.normalized_text.contains("garden"));
    assert!(ja.normalized_text.contains("repairs"));
    assert!(ja.normalized_text.contains("landlord"));
    assert!(ja.normalized_text.contains("winter"));
    assert!(ja.normalized_text.contains("responsible"));
    // Idempotent on second pass.
    let ja2 = scan_text(&ja.normalized_text, "auto", &[]);
    assert_eq!(ja2.normalized_text, ja.normalized_text);
    assert!(ja2.replacements.is_empty());

    // UTF-16 surrogate pair + null escape in JSON input.
    let resp = handle_json_line(
        r#"{"op":"scan","text":"Contract \uD83D\uDE00 \u0000 apartment.","scope":"auto"}"#,
    );
    assert!(resp.contains(r#""ok":true"#));
    assert!(resp.contains(r#""null_byte""#));
    assert!(resp.contains("Contract \u{1F600} flat."));
}

#[test]
fn test_large_2mb_json_scan_linear_performance() {
    // Regression guard against O(N^2) JSON string parsing or scanning on multi-MB docs.
    let unit = "Your contract says you pay for repairs in the apartment, except in the garden, where the landlord pays, except in winter, when the garden is your problem again. Квартира має невеликий сад. ";
    let repeats = (2 * 1024 * 1024) / unit.len();
    let mut big_text = String::with_capacity(repeats * unit.len());
    for _ in 0..repeats {
        big_text.push_str(unit);
    }
    let req = format!(r#"{{"op":"scan","text":"{big_text}","scope":"auto"}}"#);
    let t0 = Instant::now();
    let resp = handle_json_line(&req);
    let elapsed = t0.elapsed();
    assert!(resp.starts_with(r#"{"ok":true,"#));
    assert!(resp.contains(r#""is_normative":true"#));
    let max_secs = if cfg!(debug_assertions) { 15.0 } else { 1.0 };
    assert!(
        elapsed.as_secs_f64() < max_secs,
        "2 MB JSON scan exceeded linear perf budget ({max_secs:.1}s): {elapsed:?}"
    );
    eprintln!(
        "2 MB JSON scan timing: {:?} ({:.1} MB/s)",
        elapsed,
        (big_text.len() as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-9)
    );
}


