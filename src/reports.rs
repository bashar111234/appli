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
    let title = if brand_name.trim().is_empty() {
        "تقرير حالة أسطول الشبكة"
    } else {
        brand_name.trim()
    };
    let mut rows = String::new();
    let mut on_cnt = 0usize;
    let mut off_cnt = 0usize;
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
                "متصل ✓"
            }
            Some(false) => {
                off_cnt += 1;
                "منقطع"
            }
            None => "بانتظار القراءة",
        };
        let cpu = d.get("cpu_pct").and_then(|v| v.as_i64()).map(|n| format!("{}%", n)).unwrap_or_else(|| "-".into());
        let ram = d.get("ram_used_pct").and_then(|v| v.as_i64()).map(|n| format!("{}%", n)).unwrap_or_else(|| "-".into());
        let cli = d.get("clients_total").and_then(|v| v.as_i64()).unwrap_or(0);
        let rx = d.get("rx_mbps").and_then(|v| v.as_f64()).map(|n| format!("{:.2}", n)).unwrap_or_else(|| "-".into());
        let tx = d.get("tx_mbps").and_then(|v| v.as_f64()).map(|n| format!("{:.2}", n)).unwrap_or_else(|| "-".into());
        let note_raw = d.get("note").and_then(|v| v.as_str()).unwrap_or("");
        let note = if is_root {
            note_raw.to_string()
        } else {
            crate::sanitize::sanitize_text(note_raw)
        };
        rows.push_str(&format!(
            "<tr><td dir=\"ltr\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td dir=\"ltr\">↓{} / ↑{} Mbps</td><td>{}</td></tr>\n",
            esc(ip), esc(name), st_txt, cpu, ram, cli, rx, tx, esc(&note)
        ));
    }

    format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#f8fafc;color:#0f172a;margin:20px}}
h1{{margin:0 0 4px;font-size:20px;color:#0369a1}}
.meta{{font-size:12px;color:#475569;margin-bottom:14px}}
.kpis{{display:flex;gap:12px;margin-bottom:14px;flex-wrap:wrap}}
.kpi{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:10px 16px;min-width:120px}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:12px}}
th,td{{border:1px solid #cbd5e1;padding:7px 8px;text-align:right}}
th{{background:#e2e8f0;color:#0f172a}}
.noprint{{margin-bottom:12px}}
.footer{{margin-top:18px;text-align:center;font-size:11px;color:#475569}}
@media print{{.noprint{{display:none}}body{{background:#fff;margin:6mm}}}}
</style></head><body>
<div class="noprint"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;background:#0284c7;color:#fff;border:0;border-radius:6px;font-weight:bold">🖨️ طباعة / حفظ PDF</button></div>
<h1>{title}</h1>
<div class="meta">التاريخ: {ts} | إجمالي الأجهزة: {total} | متصل: {on_cnt} | منقطع: {off_cnt}</div>
<div class="kpis">
<div class="kpi"><b>{total}</b><div>إجمالي الأجهزة</div></div>
<div class="kpi"><b>{on_cnt}</b><div>متصل</div></div>
<div class="kpi"><b>{off_cnt}</b><div>منقطع</div></div>
</div>
<table><thead><tr><th>العنوان</th><th>الاسم</th><th>الحالة</th><th>المعالج</th><th>الذاكرة</th><th>المتصلون</th><th>الحركة</th><th>ملاحظات</th></tr></thead>
<tbody>{rows}</tbody></table>
<div class="footer">{footer}</div>
</body></html>"#,
        title = esc(title),
        ts = esc(ts),
        total = devices.len(),
        on_cnt = on_cnt,
        off_cnt = off_cnt,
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
