use crate::config::FIXED_REPORT_FOOTER;
use serde_json::Value;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn build_fleet_html(brand_name: &str, ts: &str, devices: &[Value], is_root: bool) -> String {
    build_fleet_html_with_meta(brand_name, ts, "تقرير حالة أسطول الشبكة", devices, is_root)
}

pub fn build_fleet_html_with_meta(
    brand_name: &str,
    ts: &str,
    subtitle: &str,
    devices: &[Value],
    is_root: bool,
) -> String {
    let title = if brand_name.trim().is_empty() {
        subtitle.to_string()
    } else {
        format!("{} — {}", brand_name.trim(), subtitle)
    };
    let mut rows = String::new();
    let mut on_cnt = 0usize;
    let mut off_cnt = 0usize;
    let mut ok_health = 0usize;
    let mut warn_health = 0usize;
    let mut crit_health = 0usize;
    let mut skipped_cnt = 0usize;

    for d in devices {
        let ip = d.get("ip").and_then(|v| v.as_str()).unwrap_or("-");
        let name = d
            .get("custom_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| d.get("hostname").and_then(|v| v.as_str()))
            .unwrap_or("-");
        let online = d.get("online").and_then(|v| v.as_bool());
        let st_txt = match online {
            Some(true) => {
                on_cnt += 1;
                "<span class=\"b b-ok\">متصل ✓</span>"
            }
            Some(false) => {
                off_cnt += 1;
                "<span class=\"b b-crit\">منقطع ✕</span>"
            }
            None => "<span class=\"b b-muted\">بانتظار القراءة</span>",
        };

        let audit_status = d.get("audit_status").and_then(|v| v.as_str()).unwrap_or("");
        let skip_reason = d.get("skip_reason").and_then(|v| v.as_str()).unwrap_or("");
        let findings_arr = d.get("findings").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let health_raw = d.get("health").and_then(|v| v.as_str()).unwrap_or("");
        let health_eff = if audit_status == "skipped" {
            "skipped"
        } else if !health_raw.is_empty() && health_raw != "unknown" {
            health_raw
        } else if findings_arr.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("crit")) {
            "critical"
        } else if findings_arr.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("warn")) {
            "warning"
        } else if !findings_arr.is_empty() {
            "healthy"
        } else {
            ""
        };

        let health_badge = match health_eff {
            "skipped" => {
                skipped_cnt += 1;
                "<span class=\"b b-muted\">تعذر الفحص</span>"
            }
            "critical" => {
                crit_health += 1;
                "<span class=\"b b-crit\">حرج ✕</span>"
            }
            "warning" => {
                warn_health += 1;
                "<span class=\"b b-warn\">تحذير ⚠</span>"
            }
            "healthy" | "ok" => {
                ok_health += 1;
                "<span class=\"b b-ok\">سليم ✓</span>"
            }
            _ => "<span class=\"b b-muted\">غير مفحوص</span>",
        };

        let cpu = d.get("cpu_pct").and_then(|v| v.as_i64()).map(|n| format!("{}%", n)).unwrap_or_else(|| "-".into());
        let ram = d.get("ram_used_pct").and_then(|v| v.as_i64()).map(|n| format!("{}%", n)).unwrap_or_else(|| "-".into());
        let cli = d.get("clients_total").and_then(|v| v.as_i64()).unwrap_or(0);
        let rx = d.get("rx_mbps").and_then(|v| v.as_f64()).map(|n| format!("{:.2}", n)).unwrap_or_else(|| "-".into());
        let tx = d.get("tx_mbps").and_then(|v| v.as_f64()).map(|n| format!("{:.2}", n)).unwrap_or_else(|| "-".into());

        let notes_html = if health_eff == "skipped" && !skip_reason.is_empty() {
            let sr = if is_root { skip_reason.to_string() } else { crate::sanitize::sanitize_text(skip_reason) };
            format!("⏭️ <b>سبب عدم الفحص:</b> {}", esc(&sr))
        } else if !findings_arr.is_empty() {
            findings_arr
                .iter()
                .map(|f| {
                    let lvl = f.get("level").and_then(|v| v.as_str()).unwrap_or("info");
                    let area = f.get("area").and_then(|v| v.as_str()).unwrap_or("");
                    let msg_raw = f.get("msg").and_then(|v| v.as_str()).unwrap_or("");
                    let clean_msg = if is_root {
                        msg_raw.to_string()
                    } else {
                        crate::sanitize::sanitize_text(msg_raw)
                    };
                    let icon = if lvl == "crit" { "🔴" } else if lvl == "warn" { "🟠" } else { "ℹ️" };
                    if area.is_empty() {
                        format!("{} {}", icon, esc(&clean_msg))
                    } else {
                        format!("{} <b>{}</b>: {}", icon, esc(area), esc(&clean_msg))
                    }
                })
                .collect::<Vec<_>>()
                .join("<br>")
        } else {
            let note_raw = d.get("note").and_then(|v| v.as_str()).unwrap_or("");
            let note = if is_root {
                note_raw.to_string()
            } else {
                crate::sanitize::sanitize_text(note_raw)
            };
            if note.is_empty() && matches!(health_eff, "healthy" | "ok") {
                "لا توجد أعطال ✓".into()
            } else {
                esc(&note)
            }
        };

        rows.push_str(&format!(
            "<tr><td dir=\"ltr\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td dir=\"ltr\">↓{} / ↑{} Mbps</td><td>{}</td></tr>\n",
            esc(ip), esc(name), st_txt, health_badge, cpu, ram, cli, rx, tx, notes_html
        ));
    }

    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#f8fafc;color:#0f172a;margin:20px}}
h1{{margin:0 0 4px;font-size:20px;color:#0369a1}}
.meta{{font-size:12px;color:#475569;margin-bottom:14px}}
.kpis{{display:flex;gap:12px;margin-bottom:14px;flex-wrap:wrap}}
.kpi{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:10px 16px;min-width:110px}}
.kpi b{{font-size:18px;display:block}}
.b{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}}
.b-ok{{background:#dcfce7;color:#166534;border:1px solid #86efac}}
.b-warn{{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}}
.b-crit{{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}}
.b-muted{{background:#e2e8f0;color:#475569;border:1px solid #cbd5e1}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:12px}}
th,td{{border:1px solid #cbd5e1;padding:7px 8px;text-align:right;vertical-align:top}}
th{{background:#e2e8f0;color:#0f172a}}
.noprint{{margin-bottom:12px}}
.footer{{margin-top:18px;text-align:center;font-size:11px;color:#475569}}
@media print{{.noprint{{display:none}}body{{background:#fff;margin:6mm}}}}
</style></head><body>
<div class="noprint"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;background:#0284c7;color:#fff;border:0;border-radius:6px;font-weight:bold">🖨️ طباعة / حفظ PDF</button></div>
<h1>{title}</h1>
<div class="meta">التاريخ: {ts} | إجمالي المكتشفة: {total} | مفحوصة: {audited_cnt} | تعذر فحصها: {skipped_cnt} | متصل: {on_cnt} | منقطع: {off_cnt}</div>
<div class="kpis">
<div class="kpi"><b>{total}</b><div>إجمالي الأجهزة المكتشفة</div></div>
<div class="kpi" style="border-color:#38bdf8"><b>{audited_cnt}</b><div>تم فحصها</div></div>
<div class="kpi" style="border-color:#94a3b8"><b>{skipped_cnt}</b><div>تعذر فحصها</div></div>
<div class="kpi" style="border-color:#86efac"><b>{ok_health}</b><div>سليم</div></div>
<div class="kpi" style="border-color:#fcd34d"><b>{warn_health}</b><div>تحذير</div></div>
<div class="kpi" style="border-color:#fca5a5"><b>{crit_health}</b><div>حرج</div></div>
<div class="kpi"><b>{on_cnt}</b><div>متصل الآن</div></div>
<div class="kpi"><b>{off_cnt}</b><div>منقطع</div></div>
</div>
<table><thead><tr><th>العنوان</th><th>الاسم</th><th>الاتصال</th><th>نتيجة الفحص</th><th>المعالج</th><th>الذاكرة</th><th>المتصلون</th><th>الحركة</th><th>الملاحظات وتفاصيل الفحص</th></tr></thead>
<tbody>{rows}</tbody></table>
<div class="footer">{footer}</div>
</body></html>"#,
        title = esc(&title),
        ts = esc(ts),
        total = devices.len(),
        audited_cnt = devices.len().saturating_sub(skipped_cnt),
        skipped_cnt = skipped_cnt,
        on_cnt = on_cnt,
        off_cnt = off_cnt,
        ok_health = ok_health,
        warn_health = warn_health,
        crit_health = crit_health,
        rows = rows,
        footer = esc(FIXED_REPORT_FOOTER),
    )
}

pub fn build_customer_guide_html(brand_name: &str, ts: &str) -> String {
    let title = if brand_name.trim().is_empty() {
        "الدليل التعليمي لاستخدام النظام"
    } else {
        brand_name.trim()
    };
    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#f8fafc;color:#0f172a;max-width:860px;margin:24px auto;padding:0 16px;line-height:1.8}}
.card{{background:#fff;border:1px solid #cbd5e1;border-radius:12px;padding:18px 22px;margin-bottom:14px}}
h1{{color:#0369a1;margin:0 0 6px}} h2{{color:#0f172a;font-size:16px;border-right:4px solid #0284c7;padding-right:10px;margin-top:0}}
.footer{{text-align:center;font-size:12px;color:#475569;margin-top:20px}}
@media print{{.noprint{{display:none}}body{{background:#fff}}}}
</style></head><body>
<div class="noprint" style="margin-bottom:12px"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;background:#0284c7;color:#fff;border:0;border-radius:6px;font-weight:bold">🖨️ طباعة / حفظ PDF</button></div>
<div class="card"><h1>{title} — دليل المشغّل</h1><div style="color:#475569;font-size:12px">إصدار تجريبي (Rust Appliance) — {ts}</div></div>
<div class="card"><h2>1. شاشة المراقبة الحية</h2><p>تعرض حالة نقاط البث والأداء (المعالج، الذاكرة، استهلاك الإنترنت، عدد المتصلين، وإشغال الترددات) وتنبيهات الانقطاع والتداخل في مكان واحد.</p></div>
<div class="card"><h2>2. معالج الإعداد وإعادة الضبط</h2><p>يمكنك إعادة فتح معالج الإعداد في أي وقت لتعديل هوية الشبكة، إضافة راوترات دمج متعددة، تحديد فيلانات الاستراحة المجانية، ضبط مكان التخزين (ذاكرة داخلية أو فلاشة خارجية)، وتفعيل تنبيهات تليجرام.</p></div>
<div class="card"><h2>3. التقارير والطباعة</h2><p>جميع التقارير تُولَّد بصيغة قابلة للطباعة والحفظ مباشرةً كملف PDF من المتصفح عبر زر «طباعة / حفظ PDF» بخفة عالية دون استهلاك موارد الجهاز.</p></div>
<div class="footer">{footer}</div>
</body></html>"#,
        title = esc(title),
        ts = esc(ts),
        footer = esc(FIXED_REPORT_FOOTER),
    )
}

pub fn build_engineer_guide_html(ts: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>دليل المهندس (root فقط)</title>
<style>body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#0f172a;color:#e2e8f0;max-width:860px;margin:24px auto;padding:0 16px;line-height:1.8}}.card{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px;margin-bottom:14px}}code{{background:#0b1120;padding:2px 6px;border-radius:4px;color:#38bdf8}}</style>
</head><body>
<div class="card"><h1>دليل المهندس — ALQANAS OS (Rust Lab MVP)</h1><div>تاريخ العرض: {ts}</div></div>
<div class="card"><h2>مكونات النسخة التجريبية الحالية</h2><ul>
<li>محرك SNMPv2c غير متزامن مدمج بلغة Rust (بدون عمليات خارجية <code>snmpget/snmpwalk</code>)</li>
<li>عميل RouterOS Binary API مدمج (v6.43+/v7 + legacy MD5)</li>
<li>دعم <code>alqanas_stats.sh</code> عبر OID <code>.1.3.6.1.4.1.8072.1.3.2.3.1.1.7.97.108.113.97.110.97.115</code></li>
<li>مؤشر قياس الأداء الحي: <code>GET /api/health</code> (RAM RSS / MemAvail / Arch / Storage)</li>
<li>مؤجل للمرحلة 2: نقل <code>engine.py</code> (SSH/ubus unlock + patches) و<code>remediator.py</code></li>
<li>مؤجل للمرحلة 3: طبقات الأمان الـ 7 + Signed Strategy Packs + WireGuard + صورة OpenWrt نظيفة</li>
</ul></div></body></html>"#,
        ts = esc(ts),
    )
}
