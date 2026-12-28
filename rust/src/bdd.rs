//! Dual-tier binary Boolean partition verification engine (`0` = NEGATIVE, `1` = POSITIVE).
//!
//! - Tier A (`num_vars <= 16`): Packed `u64` bitset truth-table evaluator over `2^num_vars` states.
//! - Tier B (`17 <= num_vars <= 64`): Hash-consed Reduced Ordered Binary Decision Diagram (ROBDD)
//!   with `UniqueTable`, `ComputedCache`, exact probability-space `sat_fraction`, vacuity checking,
//!   sibling-conflict detection, and Boolean-derivative Hamming-distance-1 `FlipWitness` synthesis.

use std::collections::{BTreeMap, HashMap, VecDeque};

/// Specification of one defeasible exception node in the exception hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionSpec {
    pub id: usize,
    pub depth: usize,
    pub parent_id: Option<usize>,
    pub guard_dnf: Vec<Vec<i32>>,
    pub polarity: u8,
}

/// Minimal Hamming-distance-1 witness demonstrating that an exception flips the
/// effective binary partition across a single guard boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlipWitness {
    pub exception_id: usize,
    pub depth: usize,
    pub flipped_var: String,
    pub base_state: BTreeMap<String, bool>,
    pub flipped_state: BTreeMap<String, bool>,
    pub polarity_before: u8,
    pub polarity_after: u8,
}

/// Verification report produced by `verify_partition`.
#[derive(Debug, Clone, PartialEq)]
pub struct PartitionResult {
    pub tier_used: &'static str,
    pub is_total_partition: bool,
    pub has_sibling_conflict: bool,
    pub conflict_witness: Option<BTreeMap<String, bool>>,
    pub vacuous_exception_ids: Vec<usize>,
    pub positive_fraction: f64,
    pub negative_fraction: f64,
    pub bdd_nodes: usize,
    pub flip_witnesses: Vec<FlipWitness>,
}

/// Validated exception tree ready for evaluation by either Tier A or Tier B.
struct ValidatedTree {
    num_vars: usize,
    var_names: Vec<String>,
    base_polarity: u8,
    exceptions: Vec<ExceptionSpec>,
    parent_idx: Vec<Option<usize>>,
    root_children: Vec<usize>,
    children: Vec<Vec<usize>>,
    topo_order: Vec<usize>,
}

fn validate_and_build_tree(
    num_vars: usize,
    var_names: &[String],
    base_polarity: u8,
    exceptions: &[ExceptionSpec],
) -> Result<ValidatedTree, String> {
    if num_vars > 64 {
        return Err(format!("num_vars ({num_vars}) exceeds maximum supported 64"));
    }
    if base_polarity > 1 {
        return Err(format!(
            "base_polarity ({base_polarity}) must be 0 (NEGATIVE) or 1 (POSITIVE)"
        ));
    }

    let resolved_names: Vec<String> = if var_names.is_empty() {
        (0..num_vars).map(|i| format!("v{i}")).collect()
    } else if var_names.len() == num_vars {
        var_names.to_vec()
    } else {
        return Err(format!(
            "var_names length ({}) must match num_vars ({num_vars})",
            var_names.len()
        ));
    };

    let mut id_to_idx: HashMap<usize, usize> = HashMap::with_capacity(exceptions.len());
    for (idx, exc) in exceptions.iter().enumerate() {
        if exc.polarity > 1 {
            return Err(format!(
                "exception {} polarity ({}) must be 0 or 1",
                exc.id, exc.polarity
            ));
        }
        if id_to_idx.insert(exc.id, idx).is_some() {
            return Err(format!("duplicate exception id {}", exc.id));
        }
        for clause in &exc.guard_dnf {
            for &lit in clause {
                if lit == 0 {
                    return Err(format!(
                        "exception {} has invalid zero literal in guard_dnf",
                        exc.id
                    ));
                }
                let var_1based = lit.unsigned_abs() as usize;
                if var_1based > num_vars {
                    return Err(format!(
                        "exception {} literal {lit} references variable {var_1based} > num_vars ({num_vars})",
                        exc.id
                    ));
                }
            }
        }
    }

    let n = exceptions.len();
    let mut parent_idx = vec![None; n];
    let mut root_children = Vec::new();
    let mut children = vec![Vec::new(); n];

    for (idx, exc) in exceptions.iter().enumerate() {
        match exc.parent_id {
            None => root_children.push(idx),
            Some(pid) => {
                let Some(&p_idx) = id_to_idx.get(&pid) else {
                    return Err(format!(
                        "exception {} references unknown parent_id {pid}",
                        exc.id
                    ));
                };
                if p_idx == idx {
                    return Err(format!("exception {} cannot be its own parent", exc.id));
                }
                parent_idx[idx] = Some(p_idx);
                children[p_idx].push(idx);
            }
        }
    }

    // BFS topological sort (parents before children) + cycle check.
    let mut topo_order = Vec::with_capacity(n);
    let mut queue: VecDeque<usize> = root_children.iter().copied().collect();
    while let Some(u) = queue.pop_front() {
        topo_order.push(u);
        for &child in &children[u] {
            queue.push_back(child);
        }
    }
    if topo_order.len() != n {
        return Err("cycle detected in exception parent_id hierarchy".to_string());
    }

    Ok(ValidatedTree {
        num_vars,
        var_names: resolved_names,
        base_polarity,
        exceptions: exceptions.to_vec(),
        parent_idx,
        root_children,
        children,
        topo_order,
    })
}

fn guard_candidate_vars(guard_dnf: &[Vec<i32>]) -> Vec<usize> {
    let mut vars = Vec::new();
    for clause in guard_dnf {
        for &lit in clause {
            let v = (lit.unsigned_abs() as usize) - 1;
            if !vars.contains(&v) {
                vars.push(v);
            }
        }
    }
    vars
}

fn assignment_to_map(assignment: &[bool], var_names: &[String]) -> BTreeMap<String, bool> {
    var_names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.clone(), assignment[i]))
        .collect()
}

/// Verify total binary Boolean partitioning, sibling conflicts, vacuity,
/// and Hamming-1 flip witnesses using Tier A (`num_vars <= 16`) or Tier B (`17..=64`).
///
/// # Errors
/// Returns an `Err(String)` if `num_vars > 64`, polarities are outside `0..=1`,
/// literals are out of range, exception IDs collide, or `parent_id` forms a cycle.
pub fn verify_partition(
    num_vars: usize,
    var_names: &[String],
    base_polarity: u8,
    exceptions: &[ExceptionSpec],
) -> Result<PartitionResult, String> {
    let tree = validate_and_build_tree(num_vars, var_names, base_polarity, exceptions)?;
    if num_vars <= 16 {
        Ok(verify_bitset_inner(&tree))
    } else {
        Ok(verify_robdd_inner(&tree))
    }
}

/// Force Tier A (packed `u64` bitset) verification (`num_vars <= 16`).
///
/// # Errors
/// Returns an error if `num_vars > 16` or input validation fails.
pub fn verify_partition_bitset(
    num_vars: usize,
    var_names: &[String],
    base_polarity: u8,
    exceptions: &[ExceptionSpec],
) -> Result<PartitionResult, String> {
    if num_vars > 16 {
        return Err(format!(
            "bitset tier supports at most 16 variables, got {num_vars}"
        ));
    }
    let tree = validate_and_build_tree(num_vars, var_names, base_polarity, exceptions)?;
    Ok(verify_bitset_inner(&tree))
}

/// Force Tier B (hash-consed ROBDD) verification for any `num_vars <= 64`.
///
/// # Errors
/// Returns an error if input validation fails.
pub fn verify_partition_robdd(
    num_vars: usize,
    var_names: &[String],
    base_polarity: u8,
    exceptions: &[ExceptionSpec],
) -> Result<PartitionResult, String> {
    let tree = validate_and_build_tree(num_vars, var_names, base_polarity, exceptions)?;
    Ok(verify_robdd_inner(&tree))
}

// ============================================================================
// Tier A: Packed u64 BitSet Evaluator (num_vars <= 16)
// ============================================================================

#[derive(Clone)]
struct BitSet {
    words: Vec<u64>,
    n_states: usize,
}

impl BitSet {
    fn last_word_mask(n_states: usize) -> u64 {
        let rem = n_states % 64;
        if rem == 0 {
            !0u64
        } else {
            (1u64 << rem) - 1
        }
    }

    fn constant(n_states: usize, value: bool) -> Self {
        let n_words = n_states.div_ceil(64);
        let fill = if value { !0u64 } else { 0u64 };
        let mut words = vec![fill; n_words];
        if value && !words.is_empty() {
            let last = words.len() - 1;
            words[last] &= Self::last_word_mask(n_states);
        }
        Self { words, n_states }
    }

    /// Build bitset for `var_idx == true`.
    /// Variable 0 corresponds to the MSB (`num_vars - 1`) so state index order
    /// matches ROBDD lexicographical variable order (`0 < 1 < ... < num_vars - 1`).
    fn for_var(num_vars: usize, var_idx: usize) -> Self {
        let n_states = 1usize << num_vars;
        let bit_pos = num_vars - 1 - var_idx;
        let n_words = n_states.div_ceil(64);
        let mut words = vec![0u64; n_words];

        if bit_pos < 6 {
            let mut pattern = 0u64;
            for b in 0..64 {
                if ((b >> bit_pos) & 1) != 0 {
                    pattern |= 1u64 << b;
                }
            }
            words.fill(pattern);
        } else {
            let word_stride = 1usize << (bit_pos - 6);
            for (wi, w) in words.iter_mut().enumerate() {
                if (wi / word_stride) % 2 == 1 {
                    *w = !0u64;
                }
            }
        }
        if !words.is_empty() {
            let last = words.len() - 1;
            words[last] &= Self::last_word_mask(n_states);
        }
        Self { words, n_states }
    }

    fn and(&self, other: &Self) -> Self {
        let words = self
            .words
            .iter()
            .zip(&other.words)
            .map(|(&a, &b)| a & b)
            .collect();
        Self {
            words,
            n_states: self.n_states,
        }
    }

    fn and_assign(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            *a &= b;
        }
    }

    fn and_not_assign(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            *a &= !b;
        }
    }

    fn or_assign(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            *a |= b;
        }
    }

    fn xor(&self, other: &Self) -> Self {
        let words = self
            .words
            .iter()
            .zip(&other.words)
            .map(|(&a, &b)| a ^ b)
            .collect();
        Self {
            words,
            n_states: self.n_states,
        }
    }

    fn ite(cond: &Self, then_bs: &Self, else_bs: &Self) -> Self {
        let words = cond
            .words
            .iter()
            .zip(&then_bs.words)
            .zip(&else_bs.words)
            .map(|((&c, &t), &e)| (c & t) | ((!c) & e))
            .collect();
        let mut out = Self {
            words,
            n_states: cond.n_states,
        };
        if !out.words.is_empty() {
            let last = out.words.len() - 1;
            out.words[last] &= Self::last_word_mask(out.n_states);
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    fn popcount(&self) -> u64 {
        self.words.iter().map(|w| u64::from(w.count_ones())).sum()
    }

    fn first_set_bit(&self) -> Option<usize> {
        for (wi, &w) in self.words.iter().enumerate() {
            if w != 0 {
                return Some(wi * 64 + w.trailing_zeros() as usize);
            }
        }
        None
    }

    #[inline]
    fn get_bit(&self, idx: usize) -> bool {
        ((self.words[idx / 64] >> (idx % 64)) & 1) != 0
    }
}

fn bitset_state_to_assignment(state: usize, num_vars: usize) -> Vec<bool> {
    (0..num_vars)
        .map(|v| {
            let bit_pos = num_vars - 1 - v;
            ((state >> bit_pos) & 1) != 0
        })
        .collect()
}

fn eval_dnf_bitset(guard_dnf: &[Vec<i32>], var_masks: &[BitSet], n_states: usize) -> BitSet {
    let mut acc = BitSet::constant(n_states, false);
    for clause in guard_dnf {
        let mut c = BitSet::constant(n_states, true);
        for &lit in clause {
            let v = (lit.unsigned_abs() as usize) - 1;
            if lit > 0 {
                c.and_assign(&var_masks[v]);
            } else {
                c.and_not_assign(&var_masks[v]);
            }
        }
        acc.or_assign(&c);
    }
    acc
}

fn combine_children_bitset(
    own_polarity: u8,
    kids: &[usize],
    skip_idx: Option<usize>,
    active: &[BitSet],
    eff: &[BitSet],
    n_states: usize,
) -> (BitSet, BitSet) {
    let mut seen_active = BitSet::constant(n_states, false);
    let mut kid_pol = BitSet::constant(n_states, false);
    let mut conflict = BitSet::constant(n_states, false);

    for &kid in kids {
        if Some(kid) == skip_idx {
            continue;
        }
        let overlap = seen_active.and(&active[kid]);
        if !overlap.is_empty() {
            let disagree = overlap.and(&kid_pol.xor(&eff[kid]));
            conflict.or_assign(&disagree);
        }
        kid_pol = BitSet::ite(&active[kid], &eff[kid], &kid_pol);
        seen_active.or_assign(&active[kid]);
    }

    let own = BitSet::constant(n_states, own_polarity == 1);
    let combined = BitSet::ite(&seen_active, &kid_pol, &own);
    (combined, conflict)
}

fn verify_bitset_inner(tree: &ValidatedTree) -> PartitionResult {
    let n_states = 1usize << tree.num_vars;
    let var_masks: Vec<BitSet> = (0..tree.num_vars)
        .map(|v| BitSet::for_var(tree.num_vars, v))
        .collect();

    let n_exc = tree.exceptions.len();
    let mut active: Vec<BitSet> = vec![BitSet::constant(n_states, false); n_exc];
    for &idx in &tree.topo_order {
        let guard = eval_dnf_bitset(&tree.exceptions[idx].guard_dnf, &var_masks, n_states);
        active[idx] = match tree.parent_idx[idx] {
            None => guard,
            Some(p_idx) => active[p_idx].and(&guard),
        };
    }

    let mut eff: Vec<BitSet> = vec![BitSet::constant(n_states, false); n_exc];
    let mut total_conflict = BitSet::constant(n_states, false);

    for &idx in tree.topo_order.iter().rev() {
        let (node_eff, local_conflict) = combine_children_bitset(
            tree.exceptions[idx].polarity,
            &tree.children[idx],
            None,
            &active,
            &eff,
            n_states,
        );
        eff[idx] = node_eff;
        total_conflict.or_assign(&local_conflict);
    }

    let (root_eff, root_conflict) = combine_children_bitset(
        tree.base_polarity,
        &tree.root_children,
        None,
        &active,
        &eff,
        n_states,
    );
    total_conflict.or_assign(&root_conflict);

    let has_sibling_conflict = !total_conflict.is_empty();
    let conflict_witness = total_conflict.first_set_bit().map(|s| {
        let assign = bitset_state_to_assignment(s, tree.num_vars);
        assignment_to_map(&assign, &tree.var_names)
    });

    let positive_count = root_eff.popcount();
    let positive_fraction = (positive_count as f64) / (n_states as f64);
    let negative_fraction = 1.0 - positive_fraction;

    // Vacuity check and Hamming-1 flip witness synthesis per exception.
    let mut vacuous_exception_ids = Vec::new();
    let mut flip_witnesses = Vec::new();

    let mut exc_order: Vec<usize> = (0..n_exc).collect();
    exc_order.sort_by_key(|&i| (tree.exceptions[i].depth, tree.exceptions[i].id));

    for idx in exc_order {
        let root_without = compute_root_without_bitset(tree, idx, &active, &eff, n_states);
        let diff = active[idx].and(&root_eff.xor(&root_without));

        if diff.is_empty() {
            vacuous_exception_ids.push(tree.exceptions[idx].id);
            continue;
        }

        if let Some(witness) =
            extract_flip_witness_bitset(tree, idx, &diff, &active[idx], &root_eff)
        {
            flip_witnesses.push(witness);
        }
    }

    vacuous_exception_ids.sort_unstable();

    PartitionResult {
        tier_used: "bitset",
        is_total_partition: !has_sibling_conflict,
        has_sibling_conflict,
        conflict_witness,
        vacuous_exception_ids,
        positive_fraction,
        negative_fraction,
        bdd_nodes: 0,
        flip_witnesses,
    }
}

fn compute_root_without_bitset(
    tree: &ValidatedTree,
    skip_idx: usize,
    active: &[BitSet],
    eff: &[BitSet],
    n_states: usize,
) -> BitSet {
    let mut overrides: HashMap<usize, BitSet> = HashMap::new();
    let mut cur_skip = Some(skip_idx);
    let mut cur_parent = tree.parent_idx[skip_idx];

    while let Some(p_idx) = cur_parent {
        let mut seen_active = BitSet::constant(n_states, false);
        let mut kid_pol = BitSet::constant(n_states, false);
        for &kid in &tree.children[p_idx] {
            if Some(kid) == cur_skip {
                continue;
            }
            let kid_eff = overrides.get(&kid).unwrap_or(&eff[kid]);
            kid_pol = BitSet::ite(&active[kid], kid_eff, &kid_pol);
            seen_active.or_assign(&active[kid]);
        }
        let own = BitSet::constant(n_states, tree.exceptions[p_idx].polarity == 1);
        let new_eff = BitSet::ite(&seen_active, &kid_pol, &own);
        overrides.insert(p_idx, new_eff);
        cur_skip = None;
        cur_parent = tree.parent_idx[p_idx];
    }

    let mut seen_active = BitSet::constant(n_states, false);
    let mut kid_pol = BitSet::constant(n_states, false);
    for &kid in &tree.root_children {
        if Some(kid) == cur_skip {
            continue;
        }
        let kid_eff = overrides.get(&kid).unwrap_or(&eff[kid]);
        kid_pol = BitSet::ite(&active[kid], kid_eff, &kid_pol);
        seen_active.or_assign(&active[kid]);
    }
    let own = BitSet::constant(n_states, tree.base_polarity == 1);
    BitSet::ite(&seen_active, &kid_pol, &own)
}

fn extract_flip_witness_bitset(
    tree: &ValidatedTree,
    idx: usize,
    diff: &BitSet,
    exc_active: &BitSet,
    root_eff: &BitSet,
) -> Option<FlipWitness> {
    if tree.num_vars == 0 {
        return None;
    }
    let exc = &tree.exceptions[idx];
    let guard_vars = guard_candidate_vars(&exc.guard_dnf);

    // Phase 1: try flipping a guard variable so active(e) toggles and output polarity flips.
    for &v in &guard_vars {
        if let Some(w) = find_bitset_flip_for_var(tree, idx, v, diff, Some(exc_active), root_eff) {
            return Some(w);
        }
    }
    // Phase 2: fallback over all variables (e.g. constant `[[]]` guard inheriting parent).
    for v in 0..tree.num_vars {
        if let Some(w) = find_bitset_flip_for_var(tree, idx, v, diff, Some(exc_active), root_eff) {
            return Some(w);
        }
    }
    for v in 0..tree.num_vars {
        if let Some(w) = find_bitset_flip_for_var(tree, idx, v, diff, None, root_eff) {
            return Some(w);
        }
    }
    None
}

fn find_bitset_flip_for_var(
    tree: &ValidatedTree,
    idx: usize,
    var_idx: usize,
    diff: &BitSet,
    require_inactive_before: Option<&BitSet>,
    root_eff: &BitSet,
) -> Option<FlipWitness> {
    let bit_pos = tree.num_vars - 1 - var_idx;
    let flip_mask = 1usize << bit_pos;

    for (wi, &word_init) in diff.words.iter().enumerate() {
        let mut word = word_init;
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            let s1 = wi * 64 + tz;
            let s0 = s1 ^ flip_mask;
            let c1 = root_eff.get_bit(s1);
            let c0 = root_eff.get_bit(s0);
            let inactive_ok = match require_inactive_before {
                Some(act) => !act.get_bit(s0),
                None => true,
            };
            if c0 != c1 && inactive_ok {
                let exc = &tree.exceptions[idx];
                let a0 = bitset_state_to_assignment(s0, tree.num_vars);
                let a1 = bitset_state_to_assignment(s1, tree.num_vars);
                return Some(FlipWitness {
                    exception_id: exc.id,
                    depth: exc.depth,
                    flipped_var: tree.var_names[var_idx].clone(),
                    base_state: assignment_to_map(&a0, &tree.var_names),
                    flipped_state: assignment_to_map(&a1, &tree.var_names),
                    polarity_before: u8::from(c0),
                    polarity_after: u8::from(c1),
                });
            }
            word &= word - 1;
        }
    }
    None
}

// ============================================================================
// Tier B: Hash-Consed ROBDD Evaluator (17 <= num_vars <= 64, works for 0..=64)
// ============================================================================

/// Identifier for a node inside `BddManager`.
/// `0` = FALSE terminal, `1` = TRUE terminal, `>= 2` = unique decision nodes.
pub type BddNode = u32;

const BDD_FALSE: BddNode = 0;
const BDD_TRUE: BddNode = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NodeTriple {
    var: u8,
    low: BddNode,
    high: BddNode,
}

/// Pure safe Rust Reduced Ordered Binary Decision Diagram (ROBDD) manager.
pub struct BddManager {
    nodes: Vec<NodeTriple>,
    unique_table: HashMap<NodeTriple, BddNode>,
    ite_cache: HashMap<(BddNode, BddNode, BddNode), BddNode>,
    not_cache: HashMap<BddNode, BddNode>,
    restrict_cache: HashMap<(BddNode, u8, bool), BddNode>,
}

impl Default for BddManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BddManager {
    /// Create a fresh ROBDD manager initialized with `FALSE` (0) and `TRUE` (1) terminals.
    #[must_use]
    pub fn new() -> Self {
        let nodes = vec![
            NodeTriple {
                var: u8::MAX,
                low: BDD_FALSE,
                high: BDD_FALSE,
            },
            NodeTriple {
                var: u8::MAX,
                low: BDD_TRUE,
                high: BDD_TRUE,
            },
        ];
        Self {
            nodes,
            unique_table: HashMap::new(),
            ite_cache: HashMap::new(),
            not_cache: HashMap::new(),
            restrict_cache: HashMap::new(),
        }
    }

    /// Total number of nodes allocated in the ROBDD manager (terminals + unique internal nodes).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Return the constant terminal BDD for `val`.
    #[must_use]
    pub const fn constant(val: bool) -> BddNode {
        if val {
            BDD_TRUE
        } else {
            BDD_FALSE
        }
    }

    /// Hash-consed `mk(var, low, high)` enforcing ROBDD reduction & uniqueness.
    pub fn mk(&mut self, var: u8, low: BddNode, high: BddNode) -> BddNode {
        if low == high {
            return low;
        }
        let key = NodeTriple { var, low, high };
        if let Some(&id) = self.unique_table.get(&key) {
            return id;
        }
        let id = self.nodes.len() as BddNode;
        self.nodes.push(key);
        self.unique_table.insert(key, id);
        id
    }

    /// Create the positive literal BDD for variable `var` (`0..64`).
    pub fn var(&mut self, var: u8) -> BddNode {
        self.mk(var, BDD_FALSE, BDD_TRUE)
    }

    /// Compute logical negation `!f`.
    pub fn not(&mut self, f: BddNode) -> BddNode {
        if f == BDD_FALSE {
            return BDD_TRUE;
        }
        if f == BDD_TRUE {
            return BDD_FALSE;
        }
        if let Some(&cached) = self.not_cache.get(&f) {
            return cached;
        }
        let node = self.nodes[f as usize];
        let low = self.not(node.low);
        let high = self.not(node.high);
        let res = self.mk(node.var, low, high);
        self.not_cache.insert(f, res);
        res
    }

    /// Compute Bryant `ite(f, g, h) = (f & g) | (!f & h)` with computed cache.
    pub fn ite(&mut self, f: BddNode, g: BddNode, h: BddNode) -> BddNode {
        if f == BDD_TRUE {
            return g;
        }
        if f == BDD_FALSE {
            return h;
        }
        if g == h {
            return g;
        }
        if g == BDD_TRUE && h == BDD_FALSE {
            return f;
        }
        if g == BDD_FALSE && h == BDD_TRUE {
            return self.not(f);
        }

        // Canonicalize identical arguments to improve computed-cache hit rate.
        let g = if g == f { BDD_TRUE } else { g };
        let h = if h == f { BDD_FALSE } else { h };
        if g == h {
            return g;
        }
        if g == BDD_TRUE && h == BDD_FALSE {
            return f;
        }

        let key = (f, g, h);
        if let Some(&cached) = self.ite_cache.get(&key) {
            return cached;
        }

        let nf = self.nodes[f as usize];
        let ng = self.nodes[g as usize];
        let nh = self.nodes[h as usize];
        let top_var = nf.var.min(ng.var).min(nh.var);

        let (f0, f1) = if nf.var == top_var {
            (nf.low, nf.high)
        } else {
            (f, f)
        };
        let (g0, g1) = if ng.var == top_var {
            (ng.low, ng.high)
        } else {
            (g, g)
        };
        let (h0, h1) = if nh.var == top_var {
            (nh.low, nh.high)
        } else {
            (h, h)
        };

        let low = self.ite(f0, g0, h0);
        let high = self.ite(f1, g1, h1);
        let res = self.mk(top_var, low, high);
        self.ite_cache.insert(key, res);
        res
    }

    /// Compute logical conjunction `f & g`.
    pub fn and(&mut self, f: BddNode, g: BddNode) -> BddNode {
        if f == BDD_FALSE || g == BDD_FALSE {
            return BDD_FALSE;
        }
        if f == BDD_TRUE {
            return g;
        }
        if g == BDD_TRUE || f == g {
            return f;
        }
        self.ite(f, g, BDD_FALSE)
    }

    /// Compute logical disjunction `f | g`.
    pub fn or(&mut self, f: BddNode, g: BddNode) -> BddNode {
        if f == BDD_TRUE || g == BDD_TRUE {
            return BDD_TRUE;
        }
        if f == BDD_FALSE {
            return g;
        }
        if g == BDD_FALSE || f == g {
            return f;
        }
        self.ite(f, BDD_TRUE, g)
    }

    /// Compute logical exclusive-OR `f ^ g`.
    pub fn xor(&mut self, f: BddNode, g: BddNode) -> BddNode {
        if f == BDD_FALSE {
            return g;
        }
        if g == BDD_FALSE {
            return f;
        }
        if f == BDD_TRUE {
            return self.not(g);
        }
        if g == BDD_TRUE {
            return self.not(f);
        }
        if f == g {
            return BDD_FALSE;
        }
        let ng = self.not(g);
        self.ite(f, ng, g)
    }

    /// Compute cofactor `f|_{target_var = val}`.
    pub fn restrict(&mut self, f: BddNode, target_var: u8, val: bool) -> BddNode {
        if f <= BDD_TRUE {
            return f;
        }
        let node = self.nodes[f as usize];
        if node.var > target_var {
            return f;
        }
        if node.var == target_var {
            return if val { node.high } else { node.low };
        }
        let key = (f, target_var, val);
        if let Some(&cached) = self.restrict_cache.get(&key) {
            return cached;
        }
        let low = self.restrict(node.low, target_var, val);
        let high = self.restrict(node.high, target_var, val);
        let res = self.mk(node.var, low, high);
        self.restrict_cache.insert(key, res);
        res
    }

    /// Return the lexicographically minimal satisfying assignment of `f`
    /// (preferring `false` for all decision and don't-care variables).
    #[must_use]
    pub fn any_sat(&self, f: BddNode, num_vars: usize) -> Option<Vec<bool>> {
        if f == BDD_FALSE {
            return None;
        }
        let mut assignment = vec![false; num_vars];
        let mut curr = f;
        while curr != BDD_TRUE {
            let node = self.nodes[curr as usize];
            if node.low != BDD_FALSE {
                assignment[node.var as usize] = false;
                curr = node.low;
            } else {
                assignment[node.var as usize] = true;
                curr = node.high;
            }
        }
        Some(assignment)
    }

    /// Evaluate `f` on a complete truth assignment.
    #[must_use]
    pub fn eval(&self, f: BddNode, assignment: &[bool]) -> bool {
        let mut curr = f;
        while curr > BDD_TRUE {
            let node = self.nodes[curr as usize];
            curr = if assignment[node.var as usize] {
                node.high
            } else {
                node.low
            };
        }
        curr == BDD_TRUE
    }

    /// Compute the exact fraction of `2^num_vars` states satisfying `f`.
    #[must_use]
    pub fn sat_fraction(&self, f: BddNode) -> f64 {
        let mut memo = HashMap::new();
        self.sat_fraction_rec(f, &mut memo)
    }

    fn sat_fraction_rec(&self, f: BddNode, memo: &mut HashMap<BddNode, f64>) -> f64 {
        if f == BDD_FALSE {
            return 0.0;
        }
        if f == BDD_TRUE {
            return 1.0;
        }
        if let Some(&p) = memo.get(&f) {
            return p;
        }
        let node = self.nodes[f as usize];
        let p = 0.5 * self.sat_fraction_rec(node.low, memo)
            + 0.5 * self.sat_fraction_rec(node.high, memo);
        memo.insert(f, p);
        p
    }
}

fn eval_dnf_bdd(mgr: &mut BddManager, guard_dnf: &[Vec<i32>], var_bdds: &[BddNode]) -> BddNode {
    let mut acc = BDD_FALSE;
    for clause in guard_dnf {
        let mut c = BDD_TRUE;
        for &lit in clause {
            let v = (lit.unsigned_abs() as usize) - 1;
            let lit_bdd = if lit > 0 {
                var_bdds[v]
            } else {
                mgr.not(var_bdds[v])
            };
            c = mgr.and(c, lit_bdd);
            if c == BDD_FALSE {
                break;
            }
        }
        acc = mgr.or(acc, c);
        if acc == BDD_TRUE {
            break;
        }
    }
    acc
}

fn combine_children_bdd(
    mgr: &mut BddManager,
    own_polarity: u8,
    kids: &[usize],
    skip_idx: Option<usize>,
    active: &[BddNode],
    eff: &[BddNode],
) -> (BddNode, BddNode) {
    let mut seen_active = BDD_FALSE;
    let mut kid_pol = BDD_FALSE;
    let mut conflict = BDD_FALSE;

    for &kid in kids {
        if Some(kid) == skip_idx {
            continue;
        }
        let overlap = mgr.and(seen_active, active[kid]);
        if overlap != BDD_FALSE {
            let diff_pol = mgr.xor(kid_pol, eff[kid]);
            let disagree = mgr.and(overlap, diff_pol);
            conflict = mgr.or(conflict, disagree);
        }
        kid_pol = mgr.ite(active[kid], eff[kid], kid_pol);
        seen_active = mgr.or(seen_active, active[kid]);
    }

    let own = BddManager::constant(own_polarity == 1);
    let combined = mgr.ite(seen_active, kid_pol, own);
    (combined, conflict)
}

fn compute_root_without_bdd(
    mgr: &mut BddManager,
    tree: &ValidatedTree,
    skip_idx: usize,
    active: &[BddNode],
    eff: &[BddNode],
) -> BddNode {
    let mut overrides: HashMap<usize, BddNode> = HashMap::new();
    let mut cur_skip = Some(skip_idx);
    let mut cur_parent = tree.parent_idx[skip_idx];

    while let Some(p_idx) = cur_parent {
        let mut seen_active = BDD_FALSE;
        let mut kid_pol = BDD_FALSE;
        for &kid in &tree.children[p_idx] {
            if Some(kid) == cur_skip {
                continue;
            }
            let kid_eff = *overrides.get(&kid).unwrap_or(&eff[kid]);
            kid_pol = mgr.ite(active[kid], kid_eff, kid_pol);
            seen_active = mgr.or(seen_active, active[kid]);
        }
        let own = BddManager::constant(tree.exceptions[p_idx].polarity == 1);
        let new_eff = mgr.ite(seen_active, kid_pol, own);
        overrides.insert(p_idx, new_eff);
        cur_skip = None;
        cur_parent = tree.parent_idx[p_idx];
    }

    let mut seen_active = BDD_FALSE;
    let mut kid_pol = BDD_FALSE;
    for &kid in &tree.root_children {
        if Some(kid) == cur_skip {
            continue;
        }
        let kid_eff = *overrides.get(&kid).unwrap_or(&eff[kid]);
        kid_pol = mgr.ite(active[kid], kid_eff, kid_pol);
        seen_active = mgr.or(seen_active, active[kid]);
    }
    let own = BddManager::constant(tree.base_polarity == 1);
    mgr.ite(seen_active, kid_pol, own)
}

fn verify_robdd_inner(tree: &ValidatedTree) -> PartitionResult {
    let mut mgr = BddManager::new();
    let var_bdds: Vec<BddNode> = (0..tree.num_vars).map(|v| mgr.var(v as u8)).collect();

    let n_exc = tree.exceptions.len();
    let mut active: Vec<BddNode> = vec![BDD_FALSE; n_exc];
    for &idx in &tree.topo_order {
        let guard = eval_dnf_bdd(&mut mgr, &tree.exceptions[idx].guard_dnf, &var_bdds);
        active[idx] = match tree.parent_idx[idx] {
            None => guard,
            Some(p_idx) => mgr.and(active[p_idx], guard),
        };
    }

    let mut eff: Vec<BddNode> = vec![BDD_FALSE; n_exc];
    let mut total_conflict = BDD_FALSE;

    for &idx in tree.topo_order.iter().rev() {
        let (node_eff, local_conflict) = combine_children_bdd(
            &mut mgr,
            tree.exceptions[idx].polarity,
            &tree.children[idx],
            None,
            &active,
            &eff,
        );
        eff[idx] = node_eff;
        total_conflict = mgr.or(total_conflict, local_conflict);
    }

    let (root_eff, root_conflict) = combine_children_bdd(
        &mut mgr,
        tree.base_polarity,
        &tree.root_children,
        None,
        &active,
        &eff,
    );
    total_conflict = mgr.or(total_conflict, root_conflict);

    let has_sibling_conflict = total_conflict != BDD_FALSE;
    let conflict_witness = mgr
        .any_sat(total_conflict, tree.num_vars)
        .map(|assign| assignment_to_map(&assign, &tree.var_names));

    let positive_fraction = mgr.sat_fraction(root_eff);
    let negative_fraction = 1.0 - positive_fraction;

    // Vacuity check & Boolean-derivative Hamming-1 FlipWitness extraction.
    let mut vacuous_exception_ids = Vec::new();
    let mut flip_witnesses = Vec::new();

    let mut exc_order: Vec<usize> = (0..n_exc).collect();
    exc_order.sort_by_key(|&i| (tree.exceptions[i].depth, tree.exceptions[i].id));

    for idx in exc_order {
        let root_without = compute_root_without_bdd(&mut mgr, tree, idx, &active, &eff);
        let xor_diff = mgr.xor(root_eff, root_without);
        let diff = mgr.and(active[idx], xor_diff);

        if diff == BDD_FALSE {
            vacuous_exception_ids.push(tree.exceptions[idx].id);
            continue;
        }

        if let Some(witness) =
            extract_flip_witness_bdd(&mut mgr, tree, idx, diff, active[idx], root_eff)
        {
            flip_witnesses.push(witness);
        }
    }

    vacuous_exception_ids.sort_unstable();
    let bdd_nodes = mgr.node_count();

    PartitionResult {
        tier_used: "robdd",
        is_total_partition: !has_sibling_conflict,
        has_sibling_conflict,
        conflict_witness,
        vacuous_exception_ids,
        positive_fraction,
        negative_fraction,
        bdd_nodes,
        flip_witnesses,
    }
}

fn extract_flip_witness_bdd(
    mgr: &mut BddManager,
    tree: &ValidatedTree,
    idx: usize,
    diff: BddNode,
    exc_active: BddNode,
    root_eff: BddNode,
) -> Option<FlipWitness> {
    if tree.num_vars == 0 {
        return None;
    }
    let exc = &tree.exceptions[idx];
    let guard_vars = guard_candidate_vars(&exc.guard_dnf);

    // Phase 1: guard variables with active(e) toggling from inactive -> active.
    for &v in &guard_vars {
        if let Some(w) =
            find_bdd_flip_for_var(mgr, tree, idx, v, diff, Some(exc_active), root_eff)
        {
            return Some(w);
        }
    }
    // Phase 2: any variable toggling active(e) and root_eff.
    for v in 0..tree.num_vars {
        if let Some(w) =
            find_bdd_flip_for_var(mgr, tree, idx, v, diff, Some(exc_active), root_eff)
        {
            return Some(w);
        }
    }
    // Phase 3: any variable toggling root_eff.
    for v in 0..tree.num_vars {
        if let Some(w) = find_bdd_flip_for_var(mgr, tree, idx, v, diff, None, root_eff) {
            return Some(w);
        }
    }
    None
}

fn find_bdd_flip_for_var(
    mgr: &mut BddManager,
    tree: &ValidatedTree,
    idx: usize,
    var_idx: usize,
    diff: BddNode,
    require_active_toggle: Option<BddNode>,
    root_eff: BddNode,
) -> Option<FlipWitness> {
    let v = var_idx as u8;
    let f0 = mgr.restrict(root_eff, v, false);
    let f1 = mgr.restrict(root_eff, v, true);
    let df = mgr.xor(f0, f1);
    let mut cand = mgr.and(diff, df);

    if let Some(act) = require_active_toggle {
        let a0 = mgr.restrict(act, v, false);
        let a1 = mgr.restrict(act, v, true);
        let da = mgr.xor(a0, a1);
        cand = mgr.and(cand, da);
    }

    let s1 = mgr.any_sat(cand, tree.num_vars)?;
    let mut s0 = s1.clone();
    s0[var_idx] = !s1[var_idx];

    let c0 = mgr.eval(root_eff, &s0);
    let c1 = mgr.eval(root_eff, &s1);
    let exc = &tree.exceptions[idx];

    Some(FlipWitness {
        exception_id: exc.id,
        depth: exc.depth,
        flipped_var: tree.var_names[var_idx].clone(),
        base_state: assignment_to_map(&s0, &tree.var_names),
        flipped_state: assignment_to_map(&s1, &tree.var_names),
        polarity_before: u8::from(c0),
        polarity_after: u8::from(c1),
    })
}
