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

pub fn build_promo_html(brand: &Value, ts: &str, stats: &Value) -> String {
    let brand_name = brand
        .get("network_name")
        .or_else(|| brand.get("brand_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("شبكة الإنترنت");
    let phone = brand
        .get("support_phone")
        .or_else(|| brand.get("brand_phone"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let logo = brand
        .get("logo_url")
        .or_else(|| brand.get("brand_logo"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    let total_aps = stats.get("total_aps").and_then(|v| v.as_u64()).unwrap_or(0);
    let online_aps = stats.get("online_aps").and_then(|v| v.as_u64()).unwrap_or(0);
    let healthy_aps = stats.get("healthy_aps").and_then(|v| v.as_u64()).unwrap_or(0);
    let active_clients = stats.get("active_clients").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_dl_mbps = stats.get("total_dl_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let uptime_pct = if total_aps > 0 {
        ((online_aps as f64 / total_aps as f64) * 100.0).round() as u64
    } else {
        100
    };
    let health_pct = if total_aps > 0 {
        ((healthy_aps as f64 / total_aps as f64) * 100.0).round() as u64
    } else {
        100
    };

    let logo_html = if !logo.is_empty() {
        format!(
            r#"<img src="/uploads/{}" alt="logo" style="width:68px;height:68px;object-fit:contain;border-radius:14px;background:#fff;padding:4px;border:1px solid #cbd5e1">"#,
            esc(logo)
        )
    } else {
        r#"<div style="width:64px;height:64px;border-radius:14px;background:linear-gradient(135deg,#0284c7,#0ea5e9);color:#fff;display:flex;align-items:center;justify-content:center;font-size:28px;font-weight:900">📡</div>"#.to_string()
    };

    let phone_html = if !phone.is_empty() {
        format!(r#"<div style="font-size:13px;color:#0369a1;font-weight:700;margin-top:4px">للتواصل والاشتراك: <span dir="ltr">{}</span></div>"#, esc(phone))
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>التقرير التعريفي لجودة الشبكة — {brand}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#f8fafc;color:#0f172a;max-width:860px;margin:20px auto;padding:0 16px;line-height:1.75}}
.hero{{background:linear-gradient(135deg,#0f172a,#0369a1);color:#fff;border-radius:16px;padding:24px;display:flex;align-items:center;gap:18px;margin-bottom:18px}}
.hero h1{{margin:0;font-size:24px}}
.hero .sub{{opacity:.9;font-size:13px;margin-top:4px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}}
.stat{{background:#fff;border:1px solid #cbd5e1;border-radius:12px;padding:16px;text-align:center}}
.stat .num{{font-size:28px;font-weight:900;color:#0369a1;line-height:1.2}}
.stat .lbl{{font-size:12px;color:#475569;margin-top:4px}}
.card{{background:#fff;border:1px solid #cbd5e1;border-radius:12px;padding:18px 22px;margin-bottom:14px}}
.card h2{{margin:0 0 10px;font-size:16px;color:#0369a1;border-right:4px solid #0284c7;padding-right:10px}}
.features{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;padding:0;list-style:none;margin:0}}
.features li{{background:#f1f5f9;border-radius:10px;padding:10px 12px;font-size:13px}}
.noprint{{margin-bottom:12px}}
.footer{{margin-top:20px;text-align:center;font-size:11px;color:#475569}}
@media print{{.noprint{{display:none}}body{{background:#fff;margin:0;max-width:none}}.hero{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}}}
</style></head><body>
<div class="noprint"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;background:#0284c7;color:#fff;border:0;border-radius:8px;font-weight:bold">🖨️ طباعة / حفظ PDF ترويجي</button></div>
<div class="hero">
  {logo_html}
  <div>
    <h1>{brand}</h1>
    <div class="sub">تقرير جودة الخدمة واستقرار البنية التحتية — بتاريخ {ts}</div>
    {phone_html}
  </div>
</div>
<div class="grid">
  <div class="stat"><div class="num">{uptime_pct}%</div><div class="lbl">نسبة الجاهزية والاستقرار</div></div>
  <div class="stat"><div class="num">{total_aps}</div><div class="lbl">نقاط التغطية المراقَبة آلياً</div></div>
  <div class="stat"><div class="num">{health_pct}%</div><div class="lbl">كفاءة جودة البث والأداء</div></div>
  <div class="stat"><div class="num">{active_clients}</div><div class="lbl">متصلون نشطون لحظياً</div></div>
  <div class="stat"><div class="num" dir="ltr">{dl_str} Mbps</div><div class="lbl">السعة المستخدمة حالياً</div></div>
</div>
<div class="card">
  <h2>معايير الجودة المطبّقة على الشبكة</h2>
  <ul class="features">
    <li>✅ مراقبة ذكية على مدار الساعة لجميع نقاط البث وجودة الإشارة.</li>
    <li>✅ رصد استباقي للتداخلات الهوائية والأحمال العالية قبل تأثر المشتركين.</li>
    <li>✅ موازنة واستقرار مستمر لخطوط الإنترنت لتقديم أفضل تجربة تصفح وألعاب.</li>
    <li>✅ إشعارات فورية لفريق الصيانة لضمان سرعة الاستجابة ومعالجة أي خلل.</li>
  </ul>
</div>
<div class="footer">{footer}</div>
</body></html>"#,
        brand = esc(brand_name),
        ts = esc(ts),
        logo_html = logo_html,
        phone_html = phone_html,
        uptime_pct = uptime_pct,
        total_aps = total_aps,
        health_pct = health_pct,
        active_clients = active_clients,
        dl_str = format!("{:.1}", total_dl_mbps),
        footer = esc(FIXED_REPORT_FOOTER),
    )
}

pub fn build_usage_report_html(brand_name: &str, ts: &str, usage: &Value, is_root: bool) -> String {
    let label = usage.get("label").and_then(|v| v.as_str()).unwrap_or("تقرير الاستهلاك");
    let start_ts = usage.get("start_ts").and_then(|v| v.as_str()).unwrap_or("");
    let end_ts = usage.get("end_ts").and_then(|v| v.as_str()).unwrap_or("");
    let ip_filter = usage.get("ip_filter").and_then(|v| v.as_str()).unwrap_or("");
    let subtitle = if ip_filter.is_empty() {
        format!("تقرير الاستخدام والأداء الفعلي — {}", label)
    } else {
        format!("تقرير الاستخدام والأداء للجهاز {} — {}", ip_filter, label)
    };
    let title = if brand_name.trim().is_empty() {
        subtitle.clone()
    } else {
        format!("{} — {}", brand_name.trim(), subtitle)
    };

    let ap_dl_gb = usage.get("ap_total_dl_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let ap_ul_gb = usage.get("ap_total_ul_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let ap_tot_gb = usage.get("ap_total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);

    let mt = usage.get("mikrotik").cloned().unwrap_or_else(|| serde_json::json!({}));
    let lb_tot = mt.get("lb_total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let net_vlan = mt.get("vlan_net_internet_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let est_gb = mt.get("estiraha_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let adm_gb = mt.get("admin_total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let loss_gb = mt
        .get("diff_gb")
        .or_else(|| mt.get("real_loss_gb"))
        .or_else(|| mt.get("loss_gb"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let loss_pct = mt
        .get("diff_pct")
        .or_else(|| mt.get("real_loss_pct"))
        .or_else(|| mt.get("loss_pct"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let loss_lbl = if loss_gb < -0.05 { "فائض محلي / ازدواجية" } else { "الفاقد في الشبكة" };
    let loss_color = if loss_gb < -0.05 { "#d97706" } else { "#0f172a" };

    let mut ap_rows_html = String::new();
    let ap_rows = usage.get("ap_rows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    for r in &ap_rows {
        let ip = r.get("ip").and_then(|v| v.as_str()).unwrap_or("-");
        let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("-");
        let model = r.get("model").and_then(|v| v.as_str()).unwrap_or("");
        let par = r.get("parent_ap_ip").and_then(|v| v.as_str()).unwrap_or("");
        let rep_cnt = r.get("repeater_cnt").and_then(|v| v.as_u64()).unwrap_or(0);
        let ded_gb = r.get("deducted_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let dl_gb = r.get("dl_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let ul_gb = r.get("ul_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let tot_gb = r.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let avg_rx = r.get("avg_rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let avg_tx = r.get("avg_tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let pk_rx = r.get("peak_rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let max_cli = r.get("max_clients").and_then(|v| v.as_i64()).unwrap_or(0);
        let up_pct = r.get("uptime_pct").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let out_cnt = r.get("outages_cnt").and_then(|v| v.as_i64()).unwrap_or(0);
        let out_min = r.get("outage_minutes").and_then(|v| v.as_i64()).unwrap_or(0);
        let avg_cpu = r.get("avg_cpu").and_then(|v| v.as_f64()).map(|n| format!("{:.0}%", n)).unwrap_or_else(|| "-".into());
        let avg_ram = r.get("avg_ram").and_then(|v| v.as_f64()).map(|n| format!("{:.0}%", n)).unwrap_or_else(|| "-".into());

        let rel_note = if !par.is_empty() {
            format!("<span class=\"b b-info\">استقبال ← {}</span>", esc(par))
        } else if rep_cnt > 0 {
            format!("<span class=\"b b-warn\">مرسل (خُصم {:.2} GB لـ {})</span>", ded_gb, rep_cnt)
        } else {
            "<span class=\"b b-muted\">مستقل</span>".to_string()
        };
        let up_cls = if up_pct >= 98.0 { "b-ok" } else if up_pct >= 90.0 { "b-warn" } else { "b-crit" };
        let mod_html = if is_root && !model.is_empty() {
            format!("<div style=\"font-size:10.5px;color:#475569\">{}</div>", esc(model))
        } else {
            String::new()
        };

        ap_rows_html.push_str(&format!(
            "<tr><td dir=\"ltr\"><b>{ip}</b></td><td>{name}{mod_html}</td><td>{rel_note}</td>\
             <td dir=\"ltr\">{dl_gb:.2}</td><td dir=\"ltr\">{ul_gb:.2}</td><td dir=\"ltr\"><b>{tot_gb:.2} GB</b></td>\
             <td dir=\"ltr\">↓{avg_rx:.2} / ↑{avg_tx:.2}</td><td dir=\"ltr\">{pk_rx:.2} Mbps</td>\
             <td>{max_cli}</td><td><span class=\"b {up_cls}\">{up_pct:.1}%</span></td>\
             <td>{out_cnt} ({out_min}د)</td><td dir=\"ltr\">{avg_cpu} / {avg_ram}</td></tr>\n",
            ip = esc(ip),
            name = esc(name),
            mod_html = mod_html,
            rel_note = rel_note,
            dl_gb = dl_gb,
            ul_gb = ul_gb,
            tot_gb = tot_gb,
            avg_rx = avg_rx,
            avg_tx = avg_tx,
            pk_rx = pk_rx,
            max_cli = max_cli,
            up_cls = up_cls,
            up_pct = up_pct,
            out_cnt = out_cnt,
            out_min = out_min,
            avg_cpu = esc(&avg_cpu),
            avg_ram = esc(&avg_ram),
        ));
    }
    if ap_rows_html.is_empty() {
        ap_rows_html = "<tr><td colspan=\"12\" style=\"text-align:center;color:#64748b;padding:18px\">لا توجد بيانات استخدام مسجلة في هذه الفترة بعد.</td></tr>".to_string();
    }

    let mut wan_rows_html = String::new();
    for w in mt.get("wan_lines").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
        let nm = w.get("iface_name").and_then(|v| v.as_str()).unwrap_or("-");
        let w_dl = w.get("dl_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let w_ul = w.get("ul_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let w_tot = w.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let w_avg = w.get("avg_dl_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let w_max = w.get("max_dl_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let w_drops = w.get("drops").and_then(|v| v.as_i64()).unwrap_or(0);
        let w_up = w.get("uptime_pct").and_then(|v| v.as_f64()).unwrap_or(100.0);
        wan_rows_html.push_str(&format!(
            "<tr><td dir=\"ltr\"><b>{nm}</b></td><td dir=\"ltr\">{w_dl:.2}</td><td dir=\"ltr\">{w_ul:.2}</td>\
             <td dir=\"ltr\"><b>{w_tot:.2} GB</b></td><td dir=\"ltr\">{w_avg:.2} / {w_max:.2} Mbps</td>\
             <td>{w_drops}</td><td>{w_up:.1}%</td></tr>\n",
            nm = esc(nm),
        ));
    }

    let mt_section = if ip_filter.is_empty() && (!wan_rows_html.is_empty() || lb_tot > 0.0) {
        format!(
            r#"<h2 style="font-size:15px;color:#0369a1;margin:18px 0 8px">تفصيل خطوط الدمج والمايكروتيك خلال الفترة</h2>
            <table><thead><tr><th>الخط</th><th>تحميل (GB)</th><th>رفع (GB)</th><th>الإجمالي (GB)</th><th>متوسط / ذروة التحميل</th><th>الانقطاعات</th><th>الثبات</th></tr></thead>
            <tbody>{wan_rows}</tbody></table>"#,
            wan_rows = if wan_rows_html.is_empty() {
                "<tr><td colspan=\"7\" style=\"text-align:center;color:#64748b\">لا توجد قراءات خطوط دمج لهذه الفترة</td></tr>".to_string()
            } else {
                wan_rows_html
            }
        )
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#f8fafc;color:#0f172a;margin:18px}}
h1{{margin:0 0 4px;font-size:20px;color:#0369a1}}
.meta{{font-size:12px;color:#475569;margin-bottom:14px}}
.kpis{{display:flex;gap:10px;margin-bottom:14px;flex-wrap:wrap}}
.kpi{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:9px 14px;min-width:125px}}
.kpi b{{font-size:17px;display:block;direction:ltr}}
.b{{display:inline-block;padding:2px 7px;border-radius:999px;font-size:10.5px;font-weight:700;white-space:nowrap}}
.b-ok{{background:#dcfce7;color:#166534;border:1px solid #86efac}}
.b-warn{{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}}
.b-crit{{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}}
.b-info{{background:#e0f2fe;color:#075985;border:1px solid #7dd3fc}}
.b-muted{{background:#e2e8f0;color:#475569;border:1px solid #cbd5e1}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:11.5px;margin-bottom:12px}}
th,td{{border:1px solid #cbd5e1;padding:6px 7px;text-align:right;vertical-align:middle}}
th{{background:#e2e8f0;color:#0f172a}}
.noprint{{margin-bottom:12px}}
.footer{{margin-top:16px;text-align:center;font-size:11px;color:#475569}}
@media print{{.noprint{{display:none}}body{{background:#fff;margin:5mm}}}}
</style></head><body>
<div class="noprint"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;background:#0284c7;color:#fff;border:0;border-radius:6px;font-weight:bold">🖨️ طباعة / حفظ PDF</button></div>
<h1>{title}</h1>
<div class="meta">النطاق الزمني: <span dir="ltr">{start_ts}</span> ← <span dir="ltr">{end_ts}</span> | تاريخ الإصدار: <span dir="ltr">{ts}</span></div>
<div class="kpis">
  <div class="kpi"><b>{ap_tot_gb:.2} GB</b><div>صافي استخدام الأكسسات (↓{ap_dl_gb:.2} / ↑{ap_ul_gb:.2})</div></div>
  <div class="kpi"><b>{lb_tot:.2} GB</b><div>إجمالي سحب خطوط الدمج</div></div>
  <div class="kpi"><b>{net_vlan:.2} GB</b><div>صافي استهلاك الفيلانات</div></div>
  <div class="kpi"><b>{est_gb:.2} GB</b><div>الاستراحة المجانية</div></div>
  <div class="kpi"><b>{adm_gb:.2} GB</b><div>أجهزة الإدارة</div></div>
  <div class="kpi"><b style="color:{loss_color}">{loss_gb:.2} GB ({loss_pct:.1}%)</b><div>{loss_lbl}</div></div>
</div>
<table>
  <thead><tr><th>العنوان</th><th>الجهاز</th><th>الدور / الخصم</th><th>تحميل (GB)</th><th>رفع (GB)</th><th>الإجمالي (GB)</th><th>متوسط Mbps</th><th>الذروة</th><th>أقصى عملاء</th><th>التوافر</th><th>الانقطاعات</th><th>CPU / RAM</th></tr></thead>
  <tbody>{ap_rows_html}</tbody>
</table>
{mt_section}
<div class="footer">{footer}</div>
</body></html>"#,
        title = esc(&title),
        start_ts = esc(start_ts),
        end_ts = esc(end_ts),
        ts = esc(ts),
        ap_tot_gb = ap_tot_gb,
        ap_dl_gb = ap_dl_gb,
        ap_ul_gb = ap_ul_gb,
        lb_tot = lb_tot,
        net_vlan = net_vlan,
        est_gb = est_gb,
        adm_gb = adm_gb,
        loss_gb = loss_gb,
        loss_pct = loss_pct,
        loss_lbl = loss_lbl,
        loss_color = loss_color,
        ap_rows_html = ap_rows_html,
        mt_section = mt_section,
        footer = esc(FIXED_REPORT_FOOTER),
    )
}
