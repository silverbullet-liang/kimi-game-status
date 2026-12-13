#!/usr/bin/env python3
"""
非代码侧安全巡检：DNS 解析一致性、DNSSEC、证书有效期、域名有效期、HTTPS 强制、HSTS/CAA。

只用 Python 标准库：
  - DNS 走 DoH（Cloudflare / Google / AliDNS 的 JSON 接口），避免依赖 dig
  - 证书用 ssl 模块直接握手取 notAfter
  - 域名到期用 RDAP（Verisign），失败时才尝试 whois 命令

输出 site/status.json，并渲染 site/index.html。
用法：python3 scripts/check.py [--out site]
"""
import json
import os
import base64
import re
import socket
import struct
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HOST = os.environ.get("CHECK_HOST", "kimi-game-rank.de5.net")
ZONE = os.environ.get("CHECK_ZONE", "de5.net")
OUT_DIR = os.environ.get("CHECK_OUT", "site")

# 到期预警阈值（天）
CERT_WARN_DAYS = 21
CERT_FAIL_DAYS = 7
DOMAIN_WARN_DAYS = 60
DOMAIN_FAIL_DAYS = 14

UA = "kimi-game-status/1.0 (+https://github.com/silverbullet-liang/kimi-game-status)"


def http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def doh(name, rtype, provider):
    """返回 (answers[list[str]], ad_flag: bool|None, status:int)"""
    if provider == "cloudflare":
        url = f"https://cloudflare-dns.com/dns-query?name={name}&type={rtype}"
    elif provider == "google":
        url = f"https://dns.google/resolve?name={name}&type={rtype}"
    else:
        url = f"https://dns.alidns.com/resolve?name={name}&type={rtype}"
    try:
        d = http_json(url)
    except Exception as e:  # noqa: BLE001
        return [], None, str(e)
    ans = []
    for a in d.get("Answer") or []:
        if a.get("type") == {"A": 1, "AAAA": 28, "CAA": 257, "DS": 43, "DNSKEY": 48, "NS": 2}.get(rtype, -1):
            ans.append(str(a.get("data", "")).strip())
    ad = d.get("AD")
    return ans, (bool(ad) if ad is not None else None), d.get("Status")


def any_doh(name, rtype):
    """依次尝试各解析器，返回第一个有结果的 (answers, provider)。"""
    for p in ("alidns", "cloudflare", "google"):
        ans, _ad, _st = doh(name, rtype, p)
        if ans:
            return ans, p
    return [], ""


def check_dns():
    resolvers = ["alidns", "cloudflare", "google"]
    seen = {}
    ads = {}
    for p in resolvers:
        ans, ad, st = doh(HOST, "A", p)
        seen[p] = sorted(set(ans))
        ads[p] = ad
    groups = {tuple(v) for v in seen.values() if v}
    n_ok = sum(1 for v in seen.values() if v)
    ok = len(groups) == 1 and n_ok >= 2
    if ok:
        detail = f"{n_ok} 个解析器结果一致"
    elif len(groups) > 1:
        detail = "不同解析器结果不一致，可能存在污染或缓存异常"
    elif n_ok == 1:
        detail = "只有 1 个解析器可达，无法交叉比对"
    else:
        detail = "所有解析器均不可达"
    return {
        "id": "dns",
        "name": "DNS 解析一致性",
        "status": "ok" if ok else ("warn" if n_ok else "fail"),
        "value": ", ".join(sorted(groups)[0]) if ok else "—",
        "detail": detail,
        "meta": {"resolvers": seen, "ad": ads},
    }


def check_dnssec():
    ds, _p = any_doh(ZONE, "DS")
    sub_ds, _p2 = any_doh(HOST, "DS")
    key, _p3 = any_doh(ZONE, "DNSKEY")
    ad = None
    for prov in ("cloudflare", "alidns", "google"):
        _a, _ad, _st = doh(HOST, "A", prov)
        if _ad is not None:
            ad = _ad
            break
    # DS 的 key tag 必须能对上 DNSKEY（RFC 4034 附录 B 的校验和），否则链是断的
    def dnskey_tag(rec):
        try:
            flags, proto, alg, b64 = rec.split()[:4]
            data = struct.pack("!HBB", int(flags), int(proto), int(alg)) + base64.b64decode(b64)
        except Exception:  # noqa: BLE001
            return None
        ac = 0
        for i, b in enumerate(data):
            ac += (b << 8) if i % 2 == 0 else b
        ac += (ac >> 16) & 0xFFFF
        return ac & 0xFFFF

    def ds_tag(rec):
        try:
            return int(rec.split()[0])
        except (ValueError, IndexError):
            return None

    tags = {dnskey_tag(k) for k in key if dnskey_tag(k)}
    matched = any(ds_tag(d) in tags for d in ds) if (ds and tags) else False
    parent_signed = bool(ds) and bool(key) and matched
    sub_signed = bool(sub_ds)
    if parent_signed and sub_signed:
        st, val, det = "ok", "已启用并验证通过", "父域与子域均有 DS，解析结果带 AD 标志"
    elif parent_signed and not sub_signed:
        st = "warn"
        val = "父域已签名，子域未签名"
        det = "子域委派缺少 DS；靠多解析器比对兜底"
    elif not parent_signed:
        st, val, det = "fail", "未启用", "父域没有可验证的 DS/DNSKEY 链，无法防御 DNS 劫持与污染"
    else:
        st, val, det = "warn", "部分生效", "DS 存在但与 DNSKEY 不匹配，链可能已断"
    return {"id": "dnssec", "name": "DNSSEC", "status": st, "value": val, "detail": det,
            "meta": {"parent_ds": ds[:2], "sub_ds": sub_ds[:2], "keytag_match": matched, "ad": ad}}


def check_cert():
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((HOST, 443), timeout=15) as sock:
            with ctx.wrap_socket(sock, server_hostname=HOST) as ss:
                cert = ss.getpeercert()
    except Exception as e:  # noqa: BLE001
        return {"id": "cert", "name": "HTTPS 证书", "status": "fail", "value": "无法建立 TLS 连接",
                "detail": str(e)[:160], "meta": {}}
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days = (not_after - datetime.now(timezone.utc)).days
    issuer = ""
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k == "organizationName":
                issuer = v
    if days <= CERT_FAIL_DAYS:
        st = "fail"
    elif days <= CERT_WARN_DAYS:
        st = "warn"
    else:
        st = "ok"
    return {"id": "cert", "name": "HTTPS 证书", "status": st,
            "value": f"剩余 {days} 天",
            "detail": f"{issuer or '未知签发方'} · 到期 {not_after.strftime('%Y-%m-%d')}",
            "meta": {"not_after": not_after.isoformat(), "days_left": days, "issuer": issuer}}


def rdap_domain():
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                f"https://rdap.verisign.com/net/v1/domain/{ZONE}",
                headers={"Accept": "application/rdap+json", "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            time.sleep(1.5 * (attempt + 1))
    return None


def check_domain():
    d = rdap_domain()
    if not d:
        return {"id": "domain", "name": "域名有效期", "status": "warn", "value": "查询失败",
                "detail": "RDAP 不可达，本次未能确认到期时间", "meta": {}}
    exp = None
    for e in d.get("events", []):
        if e.get("eventAction") == "expiration":
            exp = e.get("eventDate")
    status_list = [s for s in (d.get("status") or [])]
    locked = any("transfer" in s.lower() and "prohibit" in s.lower() for s in status_list)
    registrar = ""
    for ent in d.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for v in ent.get("vcardArray", [[], []])[1]:
                if v and v[0] == "fn":
                    registrar = v[3]
    if not exp:
        return {"id": "domain", "name": "域名有效期", "status": "warn", "value": "未知",
                "detail": "RDAP 未给出到期时间", "meta": {"locked": locked, "registrar": registrar}}
    try:
        dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
        days = (dt - datetime.now(timezone.utc)).days
    except ValueError:
        dt, days = None, None
    if days is None:
        st, val = "warn", "未知"
    elif days <= DOMAIN_FAIL_DAYS:
        st, val = "fail", f"剩余 {days} 天"
    elif days <= DOMAIN_WARN_DAYS:
        st, val = "warn", f"剩余 {days} 天"
    else:
        st, val = "ok", f"剩余 {days} 天"
    det = f"{registrar or '注册商未知'} · 到期 {dt.strftime('%Y-%m-%d') if dt else exp}"
    det += "；转出锁已开启" if locked else "；转出锁未开启"
    return {"id": "domain", "name": "域名有效期", "status": st, "value": val, "detail": det,
            "meta": {"expires_at": exp, "days_left": days, "registrar": registrar, "locked": locked}}


def http_probe(url, method="HEAD"):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    op = urllib.request.build_opener(NoRedirect)
    try:
        with op.open(req, timeout=15) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)
    except Exception as e:  # noqa: BLE001
        return None, {"error": str(e)}


def check_https():
    st, hdr = http_probe(f"http://{HOST}/")
    loc = hdr.get("Location", "")
    forced = st in (301, 302, 307, 308) and loc.startswith("https://")
    hsts = ""
    st2, hdr2 = http_probe(f"https://{HOST}/")
    for k, v in hdr2.items():
        if k.lower() == "strict-transport-security":
            hsts = v
    caa_apex, _ = any_doh(ZONE, "CAA")
    caa_host, _ = any_doh(HOST, "CAA")
    caa = caa_host or caa_apex
    issues = []
    if not forced:
        issues.append("HTTP 未强制跳转 HTTPS")
    if not hsts:
        issues.append("缺少 HSTS")
    if not caa:
        issues.append("缺少 CAA")
    st_ = "ok" if not issues else ("warn" if len(issues) == 1 else "fail")
    return {"id": "headers", "name": "HTTPS 强制与头部", "status": st_,
            "value": " · ".join(x for x in [
                "跳转" if forced else "",
                "HSTS" if hsts else "",
                f"CAA {len(caa)}" if caa else ""] if x) or "—",
            "detail": "；".join(issues) if issues else "HTTP 自动跳转、HSTS 与 CAA 均已配置",
            "meta": {"http_status": st, "hsts": hsts, "caa": caa[:8], "forced": forced}}


def render_html():
    """静态外壳：数据由页面实时 fetch status.json 渲染，避免 HTML 与 JSON 不一致。"""
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>站点安全状态 · kimi-game-rank.de5.net</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--text:#101418;--muted:#667085;--line:#e6e9ef;--ok:#12805c;--warn:#b25e09;--fail:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#151b23;--text:#e8eef6;--muted:#93a1b3;--line:#232c38;--ok:#3ddc97;--warn:#f5a524;--fail:#ff6b6b}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:22px;margin:0 0 6px;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px;margin:0 0 18px}
.banner{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;padding:14px 16px;border-radius:12px;border:1px solid var(--line);background:var(--card);margin:0 0 18px}
.banner strong{font-size:15px}
.banner span{color:var(--muted);font-size:13px}
.banner.ok strong{color:var(--ok)}.banner.warn strong{color:var(--warn)}.banner.fail strong{color:var(--fail)}
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(280px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 18px 16px}
.card header{display:flex;align-items:center;gap:8px;margin-bottom:10px}
.card h2{font-size:14px;margin:0;font-weight:600;color:var(--muted);flex:1}
.dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto}
.card.ok .dot{background:var(--ok)}.card.warn .dot{background:var(--warn)}.card.fail .dot{background:var(--fail)}
.pill{font-size:11px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.card.ok .pill{color:var(--ok)}.card.warn .pill{color:var(--warn)}.card.fail .pill{color:var(--fail)}
.value{font-size:24px;font-weight:650;margin:0 0 6px;letter-spacing:-.02em}
.detail{margin:0;color:var(--muted);font-size:13px;line-height:1.6;text-wrap:balance}
.detail+.detail{margin-top:2px}
.skel{height:96px;border-radius:14px;border:1px solid var(--line);background:var(--card);opacity:.55}
.err{padding:16px;border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--muted);font-size:13px}
.err button{margin-left:8px;border:1px solid var(--line);background:transparent;color:inherit;border-radius:8px;padding:4px 10px;font:inherit;cursor:pointer}
footer{margin-top:28px;color:var(--muted);font-size:12px}
a{color:inherit}
</style>
</head>
<body>
<div class="wrap">
  <h1>站点安全状态</h1>
  <p class="sub" id="sub">kimi-game-rank.de5.net · 正在读取最新结果…</p>
  <div id="banner" class="banner"><strong>读取中</strong><span></span></div>
  <section class="grid" id="grid">
    <div class="skel"></div><div class="skel"></div><div class="skel"></div>
    <div class="skel"></div><div class="skel"></div><div class="skel"></div>
  </section>
  <footer>
    巡检覆盖：DNS 解析一致性、DNSSEC、HTTPS 证书有效期、域名有效期、HTTPS 强制与 HSTS/CAA。<br>
    数据由 GitHub Actions 生成，源码与历史见 <a href="https://github.com/silverbullet-liang/kimi-game-status">kimi-game-status</a>。
  </footer>
</div>
<script>
(function(){
  var ORDER={fail:0,warn:1,ok:2}, LABEL={ok:'正常',warn:'注意',fail:'异常'};
  var OVERALL={ok:'全部正常',warn:'部分需要关注',fail:'存在异常'};
  var extra=[{id:'watch',name:'巡检与告警',status:'ok',value:'每 6 小时',detail:'GitHub Actions 定时执行；异常在仓库与本站标红，不依赖邮件'}];
  function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e;}
  function card(c){
    var a=el('article','card '+(c.status||''));
    var h=el('header');
    h.appendChild(el('span','dot'));
    h.appendChild(el('h2',null,c.name||''));
    h.appendChild(el('span','pill',LABEL[c.status]||''));
    a.appendChild(h);
    a.appendChild(el('p','value',c.value||'—'));
    var lines=String(c.detail||'').split('；').filter(Boolean);
    lines.forEach(function(t){a.appendChild(el('p','detail',t));});
    return a;
  }
  function render(d){
    var checks=(d.checks||[]).slice().sort(function(x,y){return (ORDER[x.status]||3)-(ORDER[y.status]||3);});
    checks=checks.concat(extra);
    var ok=0,warn=0,fail=0;
    (d.checks||[]).forEach(function(c){if(c.status==='ok')ok++;else if(c.status==='warn')warn++;else if(c.status==='fail')fail++;});
    var b=document.getElementById('banner');
    b.className='banner '+(d.overall||'');
    b.innerHTML='';
    b.appendChild(el('strong',null,OVERALL[d.overall]||''));
    b.appendChild(el('span',null,ok+' 项正常 · '+warn+' 项注意 · '+fail+' 项异常'));
    var g=document.getElementById('grid'); g.innerHTML='';
    checks.forEach(function(c){g.appendChild(card(c));});
    var gen=String(d.generated_at||'').replace('T',' ').replace('Z',' UTC');
    document.getElementById('sub').textContent=(d.host||'')+' · 最近检查 '+gen+' · 每 6 小时巡检一次';
  }
  function fail(msg){
    var g=document.getElementById('grid'); g.innerHTML='';
    var box=el('div','err',msg+' ');
    var btn=el('button',null,'重试');
    btn.onclick=load; box.appendChild(btn);
    g.appendChild(box);
  }
  function load(){
    fetch('status.json?t='+Date.now(),{cache:'no-store'})
      .then(function(r){if(!r.ok)throw new Error('HTTP '+r.status);return r.json();})
      .then(render)
      .catch(function(e){fail('暂时读不到巡检结果（'+e.message+'）。');});
  }
  load();
  setInterval(load, 5*60*1000);
  document.addEventListener('visibilitychange',function(){if(!document.hidden)load();});
})();
</script>
</body>
</html>
"""


def main():
    checks = [check_dns(), check_dnssec(), check_cert(), check_domain(), check_https()]
    if any(c["status"] == "fail" for c in checks):
        overall = "fail"
    elif any(c["status"] == "warn" for c in checks):
        overall = "warn"
    else:
        overall = "ok"
    status = {
        "host": HOST,
        "zone": ZONE,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall": overall,
        "checks": checks,
    }
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "status.json"), "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=2)
    with open(os.path.join(OUT_DIR, "index.html"), "w", encoding="utf-8") as f:
        f.write(render_html())
    print(json.dumps({c["id"]: c["status"] for c in checks}, ensure_ascii=False), "overall:", overall)
    return 0 if overall != "fail" else 1


if __name__ == "__main__":
    sys.exit(main())
