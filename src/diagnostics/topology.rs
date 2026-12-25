use crate::diagnostics::models::{BoxNode, TopologyInput};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct TopologyTree {
    pub boxes: HashMap<String, BoxNode>,
    pub children: HashMap<String, Vec<String>>,
    pub roots: Vec<String>,
    pub ap_to_box: HashMap<String, String>,
    pub box_to_aps: HashMap<String, Vec<String>>,
    pub whitelist_macs: HashSet<String>,
}

impl TopologyTree {
    pub fn build(input: TopologyInput) -> Self {
        let mut tree = TopologyTree {
            whitelist_macs: input
                .whitelist_macs
                .into_iter()
                .map(|m| m.to_uppercase())
                .collect(),
            ..Default::default()
        };

        for b in input.boxes {
            tree.boxes.insert(b.id.clone(), b);
        }

        let mut box_ids: Vec<String> = tree.boxes.keys().cloned().collect();
        box_ids.sort();

        for bid in &box_ids {
            if let Some(node) = tree.boxes.get(bid) {
                match &node.parent_box_id {
                    Some(pid) if tree.boxes.contains_key(pid) && pid != bid => {
                        tree.children.entry(pid.clone()).or_default().push(bid.clone());
                    }
                    _ => {
                        tree.roots.push(bid.clone());
                    }
                }
            }
        }

        for (ip, bid) in input.ap_to_box {
            if tree.boxes.contains_key(&bid) {
                tree.ap_to_box.insert(ip.clone(), bid.clone());
                tree.box_to_aps.entry(bid).or_default().push(ip);
            }
        }
        for ips in tree.box_to_aps.values_mut() {
            ips.sort();
        }
        tree
    }

    pub fn box_of(&self, ip: &str) -> Option<&BoxNode> {
        self.ap_to_box.get(ip).and_then(|bid| self.boxes.get(bid))
    }

    pub fn branch_of(&self, ip: &str, fallback_port: Option<&str>) -> String {
        if let Some(b) = self.box_of(ip) {
            if !b.line_name.is_empty() {
                return b.line_name.clone();
            }
            if !b.bridge_port.is_empty() {
                return b.bridge_port.clone();
            }
        }
        fallback_port.unwrap_or("UNKNOWN").to_string()
    }

    pub fn is_in_maintenance(&self, ip: &str, now_epoch: i64) -> bool {
        if let Some(b) = self.box_of(ip) {
            if b.maintenance_until > now_epoch {
                return true;
            }
            // Inherit maintenance from any ancestor box
            let mut cur = b.parent_box_id.as_deref();
            let mut depth = 0;
            while let Some(pid) = cur {
                if depth > 32 {
                    break;
                }
                depth += 1;
                if let Some(pb) = self.boxes.get(pid) {
                    if pb.maintenance_until > now_epoch {
                        return true;
                    }
                    cur = pb.parent_box_id.as_deref();
                } else {
                    break;
                }
            }
        }
        false
    }

    pub fn is_ancestor(&self, ancestor_id: &str, candidate_id: &str) -> bool {
        if ancestor_id == candidate_id {
            return true;
        }
        let mut cur = self
            .boxes
            .get(candidate_id)
            .and_then(|b| b.parent_box_id.as_deref());
        let mut depth = 0;
        while let Some(pid) = cur {
            if depth > 32 {
                break;
            }
            depth += 1;
            if pid == ancestor_id {
                return true;
            }
            cur = self.boxes.get(pid).and_then(|b| b.parent_box_id.as_deref());
        }
        false
    }

    /// Collect all APs inside `box_id` and all its descendant boxes.
    pub fn subtree_aps(&self, box_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![box_id.to_string()];
        let mut visited = HashSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(aps) = self.box_to_aps.get(&cur) {
                out.extend(aps.iter().cloned());
            }
            if let Some(kids) = self.children.get(&cur) {
                for k in kids {
                    stack.push(k.clone());
                }
            }
        }
        out.sort();
        out
    }

    /// Tree Root-Cause Cut Finder:
    /// Given a set of affected AP IPs (offline or simultaneous reboot), find the highest
    /// box nodes where >= 2 affected APs (or all child branches) collapsed together,
    /// without blaming a parent box whose other child branches remain healthy.
    pub fn find_root_cut_boxes(&self, affected_aps: &HashSet<String>) -> Vec<(String, Vec<String>)> {
        if affected_aps.is_empty() || self.boxes.is_empty() {
            return Vec::new();
        }

        // A box is considered "down" if all its assigned APs are affected (when it has APs),
        // OR if it has no APs directly assigned but all its non-empty child branches are down.
        let mut box_down: HashMap<String, bool> = HashMap::new();
        for bid in self.boxes.keys() {
            let direct = self.box_to_aps.get(bid);
            if let Some(aps) = direct {
                if !aps.is_empty() {
                    let all_hit = aps.iter().all(|ip| affected_aps.contains(ip));
                    box_down.insert(bid.clone(), all_hit);
                    continue;
                }
            }
            box_down.insert(bid.clone(), false);
        }

        // Propagate upward for junction boxes: if a box has >= 2 child boxes and ALL child
        // boxes with tracked APs are down, mark the junction box itself as the common cut point.
        let mut changed = true;
        let mut guard = 0;
        while changed && guard < 32 {
            changed = false;
            guard += 1;
            for (bid, kids) in &self.children {
                if *box_down.get(bid).unwrap_or(&false) {
                    continue;
                }
                let active_kids: Vec<&String> = kids
                    .iter()
                    .filter(|k| !self.subtree_aps(k).is_empty())
                    .collect();
                if active_kids.len() >= 2
                    && active_kids
                        .iter()
                        .all(|k| *box_down.get(k.as_str()).unwrap_or(&false))
                {
                    box_down.insert(bid.clone(), true);
                    changed = true;
                }
            }
        }

        // Emit highest down boxes (parent is NOT down) whose subtree contains >= 2 affected APs
        let mut cuts: Vec<(String, Vec<String>)> = Vec::new();
        let mut sorted_ids: Vec<String> = self.boxes.keys().cloned().collect();
        sorted_ids.sort();
        for bid in sorted_ids {
            if !*box_down.get(&bid).unwrap_or(&false) {
                continue;
            }
            let parent_down = self
                .boxes
                .get(&bid)
                .and_then(|b| b.parent_box_id.as_ref())
                .map(|pid| *box_down.get(pid).unwrap_or(&false))
                .unwrap_or(false);
            if parent_down {
                continue;
            }
            let sub: Vec<String> = self
                .subtree_aps(&bid)
                .into_iter()
                .filter(|ip| affected_aps.contains(ip))
                .collect();
            if sub.len() >= 2 {
                cuts.push((bid, sub));
            }
        }
        cuts
    }

    /// Automatic peer_ip resolution for AP Agent:
    /// Priority 1: another AP in the same box.
    /// Priority 2: an AP in any direct child box (never a sibling branch).
    pub fn resolve_peer_ip(&self, ap_ip: &str) -> Option<String> {
        let bid = self.ap_to_box.get(ap_ip)?;
        if let Some(same_box) = self.box_to_aps.get(bid) {
            for peer in same_box {
                if peer != ap_ip {
                    return Some(peer.clone());
                }
            }
        }
        if let Some(kids) = self.children.get(bid) {
            for kid in kids {
                if let Some(kid_aps) = self.box_to_aps.get(kid) {
                    if let Some(first) = kid_aps.first() {
                        return Some(first.clone());
                    }
                }
            }
        }
        None
    }
}
