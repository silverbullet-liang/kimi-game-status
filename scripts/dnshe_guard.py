#!/usr/bin/env python3
"""
DNSHE 侧防护（可选，需 DNSHE_API_KEY / DNSHE_API_SECRET）：
  1. 读取本站子域的到期时间（DNSHE 免费域需在到期前续期）
  2. 剩余 <= RENEW_BEFORE_DAYS 天时自动免费续期
  3. 把结果写回 site/status.json 的 domain 卡片

失败只降级为提示，不让整个巡检失败。
"""
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = "https://api005.dnshe.com/index.php?m=domain_hub"
HOST = os.environ.get("CHECK_HOST", "kimi-game-rank.de5.net")
ZONE = os.environ.get("CHECK_ZONE", "de5.net")
OUT = os.path.join(os.environ.get("CHECK_OUT", "site"), "status.json")
RENEW_BEFORE_DAYS = 30


def call(endpoint, action, params=None, body=None):
    q = {"endpoint": endpoint, "action": action}
    q.update(params or {})
    url = BASE + "&" + urllib.parse.urlencode(q)
    headers = {
        "X-API-Key": os.environ["DNSHE_API_KEY"],
        "X-API-Secret": os.environ["DNSHE_API_SECRET"],
        "User-Agent": "kimi-game-status/1.0",
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, headers=headers, data=data,
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def days_left(exp):
    try:
        dt = datetime.strptime(exp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return (dt - datetime.now(timezone.utc)).days
    except (TypeError, ValueError):
        return None


def main():
    try:
        d = call("subdomains", "list", {"rootdomain": ZONE, "search": "kimi-game-rank",
                                        "fields": "id,subdomain,rootdomain,full_domain,status,expires_at,never_expires"})
    except Exception as e:  # noqa: BLE001
        print("DNSHE list failed:", e)
        return 0
    rows = d.get("subdomains") or []
    row = next((r for r in rows if r.get("full_domain") == HOST), None)
    if not row:
        print("DNSHE: 未找到", HOST)
        return 0

    note = "DNSHE 未配置"
    renewed = False
    if int(row.get("never_expires") or 0) == 1:
        note = "DNSHE · 永久有效"
    elif row.get("expires_at"):
        left = days_left(row["expires_at"])
        note = f"DNSHE 到期 {str(row['expires_at'])[:10]}"
        if left is not None and left <= RENEW_BEFORE_DAYS:
            try:
                r = call("subdomains", "renew", body={"subdomain_id": int(row["id"])})
                if r.get("success"):
                    renewed = True
                    note = f"DNSHE 已自动续期至 {str(r.get('new_expires_at'))[:10]}"
                else:
                    note = "DNSHE 续期未成功：" + str(r.get("message", ""))[:60]
            except Exception as e:  # noqa: BLE001
                note = "DNSHE 续期失败：" + str(e)[:60]

    try:
        with open(OUT, encoding="utf-8") as f:
            st = json.load(f)
        for c in st.get("checks", []):
            if c.get("id") != "domain":
                continue
            meta = c.setdefault("meta", {})
            meta["dnshe"] = {
                "expires_at": row.get("expires_at"),
                "never_expires": bool(int(row.get("never_expires") or 0)),
                "renewed": renewed,
            }
            # 子域由 DNSHE 管理，到期更早时以它为准（这才是实际会失效的那一天）
            left = None if meta["dnshe"]["never_expires"] else days_left(row.get("expires_at"))
            cur = meta.get("days_left")
            if left is not None and (cur is None or left < cur):
                meta["days_left"] = left
                c["value"] = f"剩余 {left} 天"
                c["status"] = "fail" if left <= 14 else ("warn" if left <= 60 else "ok")
                lines = [x for x in (c.get("detail") or "").split("；") if x]
                keep = [x for x in lines if "DNSHE" not in x]
                c["detail"] = "；".join(keep + [f"DNSHE 子域到期 {str(row.get('expires_at'))[:10]}"])
            elif meta["dnshe"]["never_expires"]:
                c["value"] = "永久"
                c["status"] = "ok"
            break
        with open(OUT, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
        # 页面是静态外壳 + 实时 fetch status.json，这里只改数据即可
    except Exception as e:  # noqa: BLE001
        print("status.json 更新失败:", e)
    print(note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
