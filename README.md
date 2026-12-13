# kimi-game-status

`kimi-game-rank.de5.net` 的非代码侧安全状态页与巡检。

页面：https://silverbullet-liang.github.io/kimi-game-status/

## 防护矩阵

| 风险 | 手段 | 平台 |
|---|---|---|
| DNS 劫持 | 注册商转出锁 + 父域 DNSSEC（DS 与 DNSKEY 配对校验）+ 多解析器结果比对 + 权威 NS 一致性 | 注册商 / DNSHE / GitHub Actions |
| DNS 污染 | 多解析器交叉比对（阿里 / Cloudflare / Google）+ DNSSEC 链校验 + 证书与页面指纹核对 | GitHub Actions |
| 域名过期 | DNSHE 到期时间读取 + 剩余 30 天自动免费续期 + 页面倒计时 | DNSHE / GitHub Actions |
| 证书过期 | 每 6 小时握手读取 notAfter + 21/7 天阈值告警 + 页面倒计时 | GitHub Actions |
| 降级为 HTTP | HTTP→HTTPS 跳转、HSTS、TLS 1.2 起、CAA 白名单 | Cloudflare |

## 巡检内容

每 6 小时（以及手动触发）执行 `scripts/check.py`：

- **DNS 解析一致性**：三个公共解析器分别查 A 记录，比对结果集合
- **DNSSEC**：查父域 DS、DNSKEY，按 RFC 4034 计算 key tag 并配对；记录子域委派是否有 DS
- **HTTPS 证书**：直接 TLS 握手取 `notAfter`，计算剩余天数
- **域名有效期**：RDAP 查询注册商、到期时间、转出锁状态
- **HTTPS 强制与头部**：HTTP 是否 301 到 HTTPS、HSTS 是否存在、CAA 是否有记录

结果写入 `site/status.json` 并渲染 `site/index.html`，推到 `gh-pages` 分支由 GitHub Pages 托管。

## 自动续期（已启用）

仓库 Secrets 已配置 `DNSHE_API_KEY` / `DNSHE_API_SECRET`，每次巡检会：

1. 读取 `kimi-game-rank.de5.net` 在 DNSHE 的到期时间
2. 剩余 ≤ 30 天时自动调用 DNSHE 的免费续期接口（续期一年）
3. 把结果写进状态页的「域名有效期」卡片

子域由 DNSHE 管理，到期日通常早于主域，所以卡片以**更早的那个**为准。

## 本地运行

```bash
python3 scripts/check.py          # 结果在 site/
python3 -m http.server -d site 8080
```

只依赖 Python 标准库（DNS 走 DoH，证书走 ssl 模块）。

## 已知边界

- `de5.net` 已启用 DNSSEC（DS key tag 与 DNSKEY 配对通过），但 `kimi-game-rank` 这个子域是委派给 Cloudflare 的，子域的 DS 记录需要加在 DNSHE 的父区，而 DNSHE 的 DNS 记录类型不含 DS，因此子域这一段目前无法单独上 DNSSEC，只能靠多解析器比对发现异常。
- 注册商转出锁已开启（`client transfer prohibited`）。
- `de5.net` 主域 2028-11-29 到期；`kimi-game-rank` 子域 2027-11-17 到期，30 天内会自动续期。DNSHE 另有「好友助力解锁永久有效」，可在面板里自行申请。
- 证书由 Let's Encrypt 签发、自动续期；页面只做独立核验，不参与签发流程。
