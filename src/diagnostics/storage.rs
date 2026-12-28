use crate::diagnostics::models::{ApDiagState, BoxNode, TopologyInput, VerdictDelta};
use chrono::Utc;
use rusqlite::{params, Connection};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct ApBaselineRow {
    pub baseline_eth_speed: Option<i32>,
    pub baseline_cfg_hash: Option<String>,
    pub baseline_ssh_host_key: Option<String>,
    pub ram_agent_mode: bool,
    pub avg_client_count: f64,
    pub client_count_samples: u64,
    pub power_reboots_24h: Vec<(i64, bool, bool, bool)>,
    pub pre_outage_issues: Vec<(i64, String)>,
}

pub fn init_diag_tables(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS diag_topology_boxes (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            location_note TEXT NOT NULL DEFAULT '',
            line_name TEXT NOT NULL DEFAULT '',
            bridge_port TEXT NOT NULL DEFAULT '',
            parent_box_id TEXT,
            maintenance_until INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS diag_topology_ap_map (
            ap_ip TEXT PRIMARY KEY,
            box_id TEXT NOT NULL,
            baseline_eth_speed INTEGER,
            baseline_cfg_hash TEXT
        );

        CREATE TABLE IF NOT EXISTS diag_whitelist (
            mac TEXT PRIMARY KEY,
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS diag_verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            verdict_key TEXT NOT NULL,
            event TEXT NOT NULL,
            fault_code TEXT NOT NULL,
            module_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            scope TEXT NOT NULL,
            target_id TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            suppressed_by TEXT,
            evidence_json TEXT NOT NULL,
            action TEXT NOT NULL,
            ts_utc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_diag_verdicts_ts ON diag_verdicts(id DESC);

        CREATE TABLE IF NOT EXISTS diag_ap_baselines (
            ap_ip TEXT PRIMARY KEY,
            baseline_eth_speed INTEGER,
            baseline_cfg_hash TEXT,
            baseline_ssh_host_key TEXT,
            ram_agent_mode INTEGER NOT NULL DEFAULT 0,
            avg_client_count REAL NOT NULL DEFAULT 0,
            client_count_samples INTEGER NOT NULL DEFAULT 0,
            power_reboots_json TEXT NOT NULL DEFAULT '[]',
            pre_outage_json TEXT NOT NULL DEFAULT '[]'
        );
        "#,
    )
    .map_err(|e| format!("init_diag_tables failed: {}", e))
}

/// Wipes all diagnostic topology & verdict state cleanly on Engineer Portable Network Reset.
pub fn wipe_diag_tables(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        r#"
        DELETE FROM diag_topology_boxes;
        DELETE FROM diag_topology_ap_map;
        DELETE FROM diag_whitelist;
        DELETE FROM diag_verdicts;
        DELETE FROM diag_ap_baselines;
        "#,
    )
    .map_err(|e| format!("wipe_diag_tables failed: {}", e))
}

pub fn load_topology_input(conn: &Connection) -> Result<TopologyInput, String> {
    let mut boxes = Vec::new();
    {
        let mut st = conn
            .prepare("SELECT id, name, location_note, line_name, bridge_port, parent_box_id, maintenance_until FROM diag_topology_boxes")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(BoxNode {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    location_note: r.get(2)?,
                    line_name: r.get(3)?,
                    bridge_port: r.get(4)?,
                    parent_box_id: r.get(5)?,
                    maintenance_until: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows.flatten() {
            boxes.push(row);
        }
    }

    let mut ap_to_box = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT ap_ip, box_id FROM diag_topology_ap_map")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        for row in rows.flatten() {
            ap_to_box.insert(row.0, row.1);
        }
    }

    let mut whitelist_macs = HashSet::new();
    {
        let mut st = conn
            .prepare("SELECT mac FROM diag_whitelist")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        for row in rows.flatten() {
            whitelist_macs.insert(row.to_uppercase());
        }
    }

    Ok(TopologyInput {
        boxes,
        ap_to_box,
        whitelist_macs,
    })
}

pub fn upsert_box(conn: &Connection, b: &BoxNode) -> Result<(), String> {
    conn.execute(
        r#"
        INSERT INTO diag_topology_boxes (id, name, location_note, line_name, bridge_port, parent_box_id, maintenance_until)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(id) DO UPDATE SET
            name=excluded.name,
            location_note=excluded.location_note,
            line_name=excluded.line_name,
            bridge_port=excluded.bridge_port,
            parent_box_id=excluded.parent_box_id,
            maintenance_until=excluded.maintenance_until
        "#,
        params![
            b.id,
            b.name,
            b.location_note,
            b.line_name,
            b.bridge_port,
            b.parent_box_id,
            b.maintenance_until
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn assign_ap_to_box(conn: &Connection, ap_ip: &str, box_id: &str) -> Result<(), String> {
    conn.execute(
        r#"
        INSERT INTO diag_topology_ap_map (ap_ip, box_id)
        VALUES (?1, ?2)
        ON CONFLICT(ap_ip) DO UPDATE SET box_id=excluded.box_id
        "#,
        params![ap_ip, box_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn add_whitelist_mac(conn: &Connection, mac: &str, label: &str) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO diag_whitelist (mac, label, created_at) VALUES (?1, ?2, ?3)",
        params![mac.to_uppercase(), label, Utc::now().to_rfc3339()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Persists ONLY verdict state transitions (rolling cap = last 500 rows to protect NAND flash).
pub fn persist_verdict_deltas(conn: &Connection, deltas: &[VerdictDelta]) -> Result<(), String> {
    if deltas.is_empty() {
        return Ok(());
    }
    for d in deltas {
        conn.execute(
            r#"
            INSERT INTO diag_verdicts
            (verdict_key, event, fault_code, module_id, severity, scope, target_id, confidence, suppressed_by, evidence_json, action, ts_utc)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                d.verdict.key(),
                d.event,
                d.verdict.fault_code,
                d.verdict.module_id,
                d.verdict.severity,
                d.verdict.scope,
                d.verdict.target_id,
                d.verdict.confidence,
                d.verdict.suppressed_by,
                d.verdict.evidence.to_string(),
                d.verdict.action,
                d.ts_utc,
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    // Keep rolling cap of last 500 rows
    conn.execute(
        "DELETE FROM diag_verdicts WHERE id NOT IN (SELECT id FROM diag_verdicts ORDER BY id DESC LIMIT 500)",
        [],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn delete_box(conn: &Connection, box_id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM diag_topology_ap_map WHERE box_id = ?1", params![box_id])
        .map_err(|e| e.to_string())?;
    conn.execute("UPDATE diag_topology_boxes SET parent_box_id = NULL WHERE parent_box_id = ?1", params![box_id])
        .map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM diag_topology_boxes WHERE id = ?1", params![box_id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn replace_box_aps(conn: &Connection, box_id: &str, ap_ips: &[String]) -> Result<(), String> {
    conn.execute("DELETE FROM diag_topology_ap_map WHERE box_id = ?1", params![box_id])
        .map_err(|e| e.to_string())?;
    for ip in ap_ips {
        let trimmed = ip.trim();
        if !trimmed.is_empty() {
            assign_ap_to_box(conn, trimmed, box_id)?;
        }
    }
    Ok(())
}

pub fn set_box_maintenance(conn: &Connection, box_id: &str, until_epoch: i64) -> Result<(), String> {
    conn.execute(
        "UPDATE diag_topology_boxes SET maintenance_until = ?1 WHERE id = ?2",
        params![until_epoch, box_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_whitelist(conn: &Connection) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    let mut st = conn
        .prepare("SELECT mac, label, created_at FROM diag_whitelist ORDER BY created_at DESC")
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|e| e.to_string())?;
    for row in rows.flatten() {
        out.push(row);
    }
    Ok(out)
}

pub fn remove_whitelist_mac(conn: &Connection, mac: &str) -> Result<(), String> {
    conn.execute("DELETE FROM diag_whitelist WHERE mac = ?1", params![mac.to_uppercase()])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_recent_verdicts(conn: &Connection, limit: i64) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    let mut st = conn
        .prepare(
            "SELECT event, fault_code, module_id, severity, scope, target_id, confidence, suppressed_by, evidence_json, action, ts_utc \
             FROM diag_verdicts ORDER BY id DESC LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map(params![limit], |r| {
            let ev_raw: String = r.get(8)?;
            let ev_val: serde_json::Value = serde_json::from_str(&ev_raw).unwrap_or(serde_json::json!({}));
            Ok(serde_json::json!({
                "event": r.get::<_, String>(0)?,
                "fault_code": r.get::<_, String>(1)?,
                "module_id": r.get::<_, String>(2)?,
                "severity": r.get::<_, String>(3)?,
                "scope": r.get::<_, String>(4)?,
                "target_id": r.get::<_, String>(5)?,
                "confidence": r.get::<_, i32>(6)?,
                "suppressed_by": r.get::<_, Option<String>>(7)?,
                "evidence": ev_val,
                "action": r.get::<_, String>(9)?,
                "ts_utc": r.get::<_, String>(10)?,
            }))
        })
        .map_err(|e| e.to_string())?;
    for row in rows.flatten() {
        out.push(row);
    }
    Ok(out)
}

pub fn load_ap_baselines(conn: &Connection) -> HashMap<String, ApBaselineRow> {
    let mut map = HashMap::new();
    let Ok(mut st) = conn.prepare(
        "SELECT ap_ip, baseline_eth_speed, baseline_cfg_hash, baseline_ssh_host_key, ram_agent_mode, avg_client_count, client_count_samples, power_reboots_json, COALESCE(pre_outage_json, '[]') FROM diag_ap_baselines",
    ) else {
        return map;
    };
    let Ok(rows) = st.query_map([], |r| {
        let pjson: String = r.get(7)?;
        let preb: Vec<(i64, bool, bool, bool)> = serde_json::from_str(&pjson).unwrap_or_default();
        let pre_json: String = r.get(8)?;
        let pre_issues: Vec<(i64, String)> = serde_json::from_str(&pre_json).unwrap_or_default();
        Ok((
            r.get::<_, String>(0)?,
            ApBaselineRow {
                baseline_eth_speed: r.get(1)?,
                baseline_cfg_hash: r.get(2)?,
                baseline_ssh_host_key: r.get(3)?,
                ram_agent_mode: r.get::<_, i64>(4)? > 0,
                avg_client_count: r.get(5)?,
                client_count_samples: r.get::<_, i64>(6)?.max(0) as u64,
                power_reboots_24h: preb,
                pre_outage_issues: pre_issues,
            },
        ))
    }) else {
        return map;
    };
    for (ip, row) in rows.flatten() {
        map.insert(ip, row);
    }
    map
}

pub fn upsert_ap_baseline(conn: &Connection, ap: &ApDiagState) -> Result<(), String> {
    let pjson = serde_json::to_string(&ap.power_reboots_24h).unwrap_or_else(|_| "[]".to_string());
    let pre_json = serde_json::to_string(&ap.pre_outage_issues).unwrap_or_else(|_| "[]".to_string());
    conn.execute(
        r#"
        INSERT INTO diag_ap_baselines
        (ap_ip, baseline_eth_speed, baseline_cfg_hash, baseline_ssh_host_key, ram_agent_mode, avg_client_count, client_count_samples, power_reboots_json, pre_outage_json)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(ap_ip) DO UPDATE SET
            baseline_eth_speed=COALESCE(excluded.baseline_eth_speed, diag_ap_baselines.baseline_eth_speed),
            baseline_cfg_hash=excluded.baseline_cfg_hash,
            baseline_ssh_host_key=COALESCE(excluded.baseline_ssh_host_key, diag_ap_baselines.baseline_ssh_host_key),
            ram_agent_mode=excluded.ram_agent_mode,
            avg_client_count=excluded.avg_client_count,
            client_count_samples=excluded.client_count_samples,
            power_reboots_json=excluded.power_reboots_json,
            pre_outage_json=excluded.pre_outage_json
        "#,
        params![
            ap.ip,
            ap.baseline_eth_speed,
            ap.baseline_cfg_hash,
            ap.baseline_ssh_host_key_hash,
            if ap.ram_agent_mode { 1i64 } else { 0i64 },
            ap.avg_client_count,
            ap.client_count_samples as i64,
            pjson,
            pre_json,
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn set_ap_ram_agent_mode(conn: &Connection, ap_ip: &str, ram_mode: bool) -> Result<(), String> {
    conn.execute(
        r#"
        INSERT INTO diag_ap_baselines (ap_ip, ram_agent_mode)
        VALUES (?1, ?2)
        ON CONFLICT(ap_ip) DO UPDATE SET ram_agent_mode=excluded.ram_agent_mode
        "#,
        params![ap_ip, if ram_mode { 1i64 } else { 0i64 }],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}
