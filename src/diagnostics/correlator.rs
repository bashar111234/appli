use crate::diagnostics::models::{Verdict, VerdictDelta};
use crate::diagnostics::topology::TopologyTree;
use chrono::Utc;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default)]
pub struct CorrelationEngine {
    pub open_verdicts: HashMap<String, Verdict>,
    pub clean_cycles: HashMap<String, u32>,
}

impl CorrelationEngine {
    /// Applies 4-level Tree Root-Cause Suppression and 2-clean-cycle RESOLVED lifecycle.
    /// Returns (active_verdicts, suppressed_verdicts, persistence_deltas).
    pub fn correlate(
        &mut self,
        raw: Vec<Verdict>,
        topo: &TopologyTree,
        mt_rebooted_only: bool,
    ) -> (Vec<Verdict>, Vec<Verdict>, Vec<VerdictDelta>) {
        let now_utc = Utc::now().to_rfc3339();
        let mut working = raw;

        if mt_rebooted_only {
            working.retain(|v| v.module_id != "M1_POWER" && v.module_id != "M2_SWITCH");
        }

        // Identify Level-0 and Level-1 root causes
        let level0: Vec<Verdict> = working.iter().filter(|v| v.level() == 0).cloned().collect();
        let level1: Vec<Verdict> = working.iter().filter(|v| v.level() == 1).cloned().collect();

        let mut active = Vec::new();
        let mut suppressed = Vec::new();

        for mut v in working {
            let mut sup_by: Option<String> = None;

            if v.level() > 0 {
                // Level-0 suppresses all downstream alerts on same branch (or globally if MIKROTIK scope)
                for l0 in &level0 {
                    if l0.scope == "MIKROTIK" || (l0.branch.is_some() && l0.branch == v.branch) {
                        sup_by = Some(format!("{}:{}", l0.fault_code, l0.target_id));
                        break;
                    }
                }
            }

            if sup_by.is_none() && v.level() > 1 {
                // Level-1 suppresses Level-2/3 alerts on same branch OR descendant box in TopologyTree
                for l1 in &level1 {
                    let same_branch = l1.branch.is_some() && l1.branch == v.branch;
                    let tree_match = match (&l1.box_id, &v.box_id) {
                        (Some(a), Some(b)) => topo.is_ancestor(a, b),
                        _ => false,
                    };
                    if tree_match || (l1.box_id.is_none() && same_branch) {
                        sup_by = Some(format!("{}:{}", l1.fault_code, l1.target_id));
                        break;
                    }
                }
            }

            if let Some(parent_ref) = sup_by {
                v.suppressed_by = Some(parent_ref);
                suppressed.push(v);
            } else {
                v.suppressed_by = None;
                active.push(v);
            }
        }

        // Lifecycle tracking & zero-flash-wear delta emission
        let mut deltas = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();

        for v in active.iter().chain(suppressed.iter()) {
            let k = v.key();
            seen_keys.insert(k.clone());
            self.clean_cycles.insert(k.clone(), 0);
            if !self.open_verdicts.contains_key(&k) {
                let ev = if v.suppressed_by.is_some() {
                    "OPEN_SUPPRESSED"
                } else {
                    "OPEN_ACTIVE"
                };
                self.open_verdicts.insert(k, v.clone());
                deltas.push(VerdictDelta {
                    event: ev.into(),
                    verdict: v.clone(),
                    ts_utc: now_utc.clone(),
                });
            } else {
                self.open_verdicts.insert(k, v.clone());
            }
        }

        // Auto-resolve any open verdict after 2 consecutive clean cycles
        let open_keys: Vec<String> = self.open_verdicts.keys().cloned().collect();
        for k in open_keys {
            if !seen_keys.contains(&k) {
                let cnt = self.clean_cycles.entry(k.clone()).or_insert(0);
                *cnt += 1;
                if *cnt >= 2 {
                    if let Some(old_v) = self.open_verdicts.remove(&k) {
                        self.clean_cycles.remove(&k);
                        deltas.push(VerdictDelta {
                            event: "RESOLVED".into(),
                            verdict: old_v,
                            ts_utc: now_utc.clone(),
                        });
                    }
                }
            }
        }

        (active, suppressed, deltas)
    }
}
