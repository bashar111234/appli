use crate::config::validate_ipv4;
use regex::{Captures, Regex};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

const MAX_REQ_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESP_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ProxyTarget {
    pub raw: String,
    pub ip: String,
    pub port: Option<u16>,
}

/// Validates and parses `<ip>` or `<ip>--<port>`, rejecting loopback/link-local/unspecified targets.
pub fn parse_proxy_target(raw: &str) -> Option<ProxyTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let (ip_part, port_part) = if let Some((ip_s, p_s)) = trimmed.split_once("--") {
        let p = p_s.parse::<u16>().ok().filter(|&v| v >= 1)?;
        (ip_s, Some(p))
    } else if let Some((ip_s, p_s)) = trimmed.split_once(':') {
        let p = p_s.parse::<u16>().ok().filter(|&v| v >= 1)?;
        (ip_s, Some(p))
    } else {
        (trimmed, None)
    };
    if !validate_ipv4(ip_part) {
        return None;
    }
    let addr = Ipv4Addr::from_str(ip_part).ok()?;
    if addr.is_loopback()
        || addr.is_unspecified()
        || addr.is_link_local()
        || addr.is_multicast()
        || addr.is_broadcast()
    {
        return None;
    }
    let norm_raw = match port_part {
        Some(p) if p != 80 => format!("{}--{}", ip_part, p),
        _ => ip_part.to_string(),
    };
    Some(ProxyTarget {
        raw: norm_raw,
        ip: ip_part.to_string(),
        port: port_part,
    })
}

/// Extracts `/p/<target>/...` target token from a browser Referer header for root-relative XHR fallback.
pub fn extract_target_from_referer(referer: &str) -> Option<ProxyTarget> {
    let pos = referer.find("/p/")?;
    let after = &referer[pos + 3..];
    let seg = after.split(&['/', '?', '#'][..]).next()?;
    parse_proxy_target(seg)
}

/// Rewrites `Location` redirect targets pointing to the upstream device or `/` back inside `/p/<target>/`.
pub fn rewrite_location(loc: &str, target: &ProxyTarget) -> String {
    let l = loc.trim();
    let prefix = format!("/p/{}", target.raw);
    if l.starts_with(&prefix) {
        return l.to_string();
    }
    for scheme in ["http://", "https://"] {
        if let Some(rest) = l.strip_prefix(scheme) {
            let (host_port, tail) = match rest.find(&['/', '?', '#'][..]) {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/"),
            };
            let host_only = host_port.split(':').next().unwrap_or("");
            if host_only == target.ip {
                if tail.starts_with('/') {
                    return format!("{}{}", prefix, tail);
                }
                return format!("{}/{}", prefix, tail);
            }
        }
    }
    if l.starts_with('/') && !l.starts_with("//") {
        return format!("{}{}", prefix, l);
    }
    l.to_string()
}

/// Scopes `Set-Cookie` headers to `/p/<target>/` and strips `Domain=` so proxied sessions stay isolated.
pub fn rewrite_set_cookie(raw_cookie: &str, target: &ProxyTarget) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut saw_path = false;
    for seg in raw_cookie.split(';') {
        let t = seg.trim();
        let low = t.to_ascii_lowercase();
        if low.starts_with("domain=") || low == "secure" {
            continue;
        }
        if low.starts_with("path=") {
            saw_path = true;
            parts.push(format!("Path=/p/{}/", target.raw));
            continue;
        }
        if !t.is_empty() {
            parts.push(t.to_string());
        }
    }
    if !saw_path {
        parts.push(format!("Path=/p/{}/", target.raw));
    }
    parts.join("; ")
}

/// Strips ALQANAS session cookies before forwarding Cookie header to an upstream AP or router.
pub fn filter_upstream_cookies(cookie_hdr: &str) -> String {
    let mut out = Vec::new();
    for seg in cookie_hdr.split(';') {
        let t = seg.trim();
        if t.is_empty() {
            continue;
        }
        let name = t.split('=').next().unwrap_or("").trim();
        if name == "alqanas_sess" || name == "alqanas_rs_sess" || name == "alqanas_csrf" {
            continue;
        }
        out.push(t);
    }
    out.join("; ")
}

fn attr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(href|src|action|data-url)\s*=\s*(["'])(/[^/"'][^"']*)(["'])"#)
            .unwrap()
    })
}

fn attr_root_slash_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\b(href|src|action|data-url)\s*=\s*(["'])/(?:["'])"#).unwrap())
}

fn css_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)url\(\s*(['"]?)(/[^/)'"\s][^)'"]*?)(['"]?)\s*\)"#).unwrap())
}

fn head_tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)<head(\s[^>]*)?>"#).unwrap())
}

/// Rewrites CSS `url(/...)` asset paths so external stylesheets load through `/p/<target>/`.
pub fn rewrite_css(css: &str, target: &ProxyTarget) -> String {
    let prefix = format!("/p/{}", target.raw);
    let existing = format!("/p/{}/", target.raw);
    css_url_regex()
        .replace_all(css, |caps: &Captures| {
            let q1 = &caps[1];
            let p = &caps[2];
            let q2 = &caps[3];
            if p.starts_with(&existing) || p == prefix {
                format!("url({}{}{})", q1, p, q2)
            } else {
                format!("url({}{}{}{})", q1, prefix, p, q2)
            }
        })
        .into_owned()
}

/// Rewrites well-known OpenWrt/MikroTik root literals in proxied JS bundles cleanly.
pub fn rewrite_js_paths(js: &str, target: &ProxyTarget) -> String {
    let p = format!("/p/{}", target.raw);
    let mut out = js.to_string();
    for (pat, rep_suffix) in [
        ("\"/cgi-bin/", "/cgi-bin/"),
        ("'/cgi-bin/", "/cgi-bin/"),
        ("\"/luci-static/", "/luci-static/"),
        ("'/luci-static/", "/luci-static/"),
        ("\"/ubus\"", "/ubus"),
        ("'/ubus'", "/ubus"),
        ("\"/webfig/", "/webfig/"),
        ("'/webfig/", "/webfig/"),
        ("\"/jsproxy", "/jsproxy"),
        ("'/jsproxy", "/jsproxy"),
        ("\"/userman", "/userman"),
        ("'/userman", "/userman"),
        ("\"/um5", "/um5"),
        ("'/um5", "/um5"),
    ] {
        let q = &pat[0..1];
        let end_q = if pat.ends_with(q) { q } else { "" };
        let repl = format!("{}{}{}{}", q, p, rep_suffix, end_q);
        // Skip already rewritten `/p/<target>` prefixes
        let already = format!("{}/p/{}", q, target.raw);
        if !out.contains(&already) || out.contains(pat) {
            out = out.replace(pat, &repl);
            if !already.is_empty() {
                let dbl = format!("{}{}", p, p);
                let single = p.clone();
                if out.contains(&dbl) {
                    out = out.replace(&dbl, &single);
                }
            }
        }
    }
    out
}

/// Injects client-side `fetch`/`XHR` root-prefix hook + rewrites root-relative attributes inside HTML.
pub fn rewrite_html(html: &str, target: &ProxyTarget) -> String {
    let prefix = format!("/p/{}", target.raw);
    let existing = format!("/p/{}/", target.raw);

    let step1 = attr_root_slash_regex().replace_all(html, |caps: &Captures| {
        format!("{}={}{}/{}{}", &caps[1], &caps[2], prefix, &caps[2], "")
    });

    let step2 = attr_regex()
        .replace_all(&step1, |caps: &Captures| {
            let attr = &caps[1];
            let q1 = &caps[2];
            let path = &caps[3];
            let q2 = &caps[4];
            if path.starts_with(&existing) || path == prefix {
                format!("{}={}{}{}", attr, q1, path, q2)
            } else {
                format!("{}={}{}{}{}", attr, q1, prefix, path, q2)
            }
        })
        .into_owned();

    let step3 = rewrite_css(&step2, target);

    let hook = format!(
        r#"<script>(function(){{var P={prefix_json};function rw(u){{if(typeof u!=='string')return u;if(u.indexOf(P+'/')===0||u===P)return u;if(u.charAt(0)==='/'&&u.charAt(1)!=='/')return P+u;return u;}}if(window.fetch){{var _f=window.fetch;window.fetch=function(i,n){{if(typeof i==='string')i=rw(i);else if(i&&typeof i.url==='string'){{try{{i=new Request(rw(i.url),i);}}catch(_e){{}}}}return _f.call(this,i,n);}};}}if(window.XMLHttpRequest){{var _o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){{var a=Array.prototype.slice.call(arguments);if(typeof u==='string')a[1]=rw(u);return _o.apply(this,a);}};}}}})();</script>"#,
        prefix_json = serde_json::to_string(&prefix).unwrap_or_else(|_| format!("\"{}\"", prefix)),
    );

    if let Some(m) = head_tag_regex().find(&step3) {
        let mut out = String::with_capacity(step3.len() + hook.len() + 4);
        out.push_str(&step3[..m.end()]);
        out.push_str(&hook);
        out.push_str(&step3[m.end()..]);
        out
    } else {
        format!("{}{}", hook, step3)
    }
}

pub struct UpstreamResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Executes one blocking HTTP proxy hop via `ureq` with redirect suppression and bounded body size.
pub fn execute_upstream_http(
    method: &str,
    upstream_url: &str,
    req_headers: Vec<(String, String)>,
    req_body: Vec<u8>,
) -> Result<UpstreamResp, String> {
    if req_body.len() > MAX_REQ_BYTES {
        return Err("حجم الطلب يتجاوز الحد المسموح".to_string());
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(12))
        .timeout_write(Duration::from_secs(8))
        .redirects(0)
        .build();

    let mut req = agent.request(method, upstream_url);
    req = req.set("Accept-Encoding", "identity");
    for (k, v) in req_headers {
        req = req.set(&k, &v);
    }

    let resp_res = if req_body.is_empty() && !matches!(method, "POST" | "PUT" | "PATCH") {
        req.call()
    } else {
        req.send_bytes(&req_body)
    };

    let resp = match resp_res {
        Ok(r) => r,
        Err(ureq::Error::Status(_code, r)) => r,
        Err(ureq::Error::Transport(t)) => {
            return Err(format!("تعذر الاتصال بواجهة الجهاز ({}): {}", upstream_url, t));
        }
    };

    let status = resp.status();
    let mut out_headers = Vec::new();
    for name in resp.headers_names() {
        for val in resp.all(&name) {
            out_headers.push((name.clone(), val.to_string()));
        }
    }

    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match std::io::Read::read(&mut reader, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_RESP_BYTES {
                    return Err("حجم استجابة الجهاز يتجاوز 4 ميجابايت".to_string());
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(format!("خطأ قراءة استجابة الجهاز: {}", e)),
        }
    }

    Ok(UpstreamResp {
        status,
        headers: out_headers,
        body: buf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_target_blocks_ssrf() {
        assert!(parse_proxy_target("127.0.0.1").is_none());
        assert!(parse_proxy_target("169.254.169.254").is_none());
        assert!(parse_proxy_target("0.0.0.0").is_none());
        assert!(parse_proxy_target("not-an-ip").is_none());
        let ok = parse_proxy_target("10.0.2.84").unwrap();
        assert_eq!(ok.ip, "10.0.2.84");
        assert_eq!(ok.port, None);
        let wp = parse_proxy_target("192.168.254.1--8080").unwrap();
        assert_eq!(wp.ip, "192.168.254.1");
        assert_eq!(wp.port, Some(8080));
        assert_eq!(wp.raw, "192.168.254.1--8080");
    }

    #[test]
    fn test_rewrite_html_and_location() {
        let tgt = parse_proxy_target("10.0.2.84").unwrap();
        assert_eq!(
            rewrite_location("http://10.0.2.84/cgi-bin/luci", &tgt),
            "/p/10.0.2.84/cgi-bin/luci"
        );
        assert_eq!(
            rewrite_location("/webfig/", &tgt),
            "/p/10.0.2.84/webfig/"
        );
        let html = "<html><head><link rel=\"stylesheet\" href=\"/luci-static/style.css\"></head><body><form action=\"/\"></form></body></html>";
        let rw = rewrite_html(html, &tgt);
        assert!(rw.contains("href=\"/p/10.0.2.84/luci-static/style.css\""));
        assert!(rw.contains("action=\"/p/10.0.2.84/\""));
        assert!(rw.contains("window.XMLHttpRequest"));
    }

    #[test]
    fn test_cookie_and_referer() {
        let tgt = parse_proxy_target("192.168.254.10").unwrap();
        let sc = rewrite_set_cookie("sysauth=abc123; Path=/; HttpOnly; Domain=192.168.254.10", &tgt);
        assert!(sc.contains("Path=/p/192.168.254.10/"));
        assert!(!sc.contains("Domain="));
        assert_eq!(
            filter_upstream_cookies("alqanas_sess=xyz; sysauth=123; alqanas_csrf=foo"),
            "sysauth=123"
        );
        let rt = extract_target_from_referer("https://lab.alqanasnet.cc.cd/p/192.168.254.10/um5/").unwrap();
        assert_eq!(rt.ip, "192.168.254.10");
    }
}
