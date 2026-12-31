<div align="center">

<img src="docs/assets/vynip-logo.png" alt="VynIP Logo" width="112" height="112" />

# VynIP

**一站式 IP 查询与网络环境诊断工具**

<p align="center">
  <a href="https://ip.040130.xyz/"><img src="https://img.shields.io/badge/Website-ip.040130.xyz-115FFB?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/Lcy040109/VynIP/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lcy040109/VynIP/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-01BDDA?style=flat-square" alt="AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/VPS-Node.js%2024%20%2B%20systemd%20%2B%20Nginx-1F2937?style=flat-square" alt="VPS Native" />
  <img src="https://img.shields.io/badge/Cloudflare-Workers%20%2F%20Pages-F38020?style=flat-square&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
</p>

**中文** · [English](README.en.md) · [官方网站](https://ip.040130.xyz/) · [部署与配置](docs/deploy.md) · [VynBox API 文档](docs/vynbox-api.md) · [更新日志](CHANGELOG.md) · [第三方声明](THIRD_PARTY_NOTICES.md)

</div>

---

![VynIP 桌面端首页（已隐私打码）](docs/screenshots/desktop-home-redacted.png)

<table align="center">
  <tr>
    <th>移动端 · 浅色模式</th>
    <th>移动端 · 深色模式</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/mobile-home-light-redacted.png" alt="VynIP 移动端浅色首页（已隐私打码）" width="360" /></td>
    <td><img src="docs/screenshots/mobile-home-dark-redacted.png" alt="VynIP 移动端深色首页（已隐私打码）" width="360" /></td>
  </tr>
</table>

## VynIP 2.0 核心功能

- **IP 与域名深度体检**：支持本机 IP、指定 IPv4/IPv6 与域名解析查询；提供多源地理交叉核验、RDAP 原生/广播 IP 分析、单/双 ISP 判定、网络用途类型、RIR/CIDR/BGP/RPKI/PTR、6 源 DNSBL 黑名单、Tor 出口校验、公开可核验的 **VynIP 2.0 纯净度与风险评分（0–100）**、批量 IP 体检（最多 20 个）及 Markdown/JSON 隐私打码报告导出
- **网络分流与双栈出口**：国内 / 海外 IPv4 与 IPv6 出口检测、国内外常见网站实际分流出口汇总、直连与代理差异分析及实时连通性延迟
- **AI 专项检测中心（14 平台）**：覆盖 ChatGPT、Codex、Claude、Claude Code、Gemini、Antigravity、Grok、Perplexity、Cursor、GitHub Copilot、DeepSeek、Kimi、通义千问、WorkBuddy；严格区分网络可达性、官方服务状态、官方开放地区与账号资格
- **浏览器指纹与隐私画像**：本地计算 Canvas、WebGL、AudioContext、字体与 FingerprintJS 指纹（不长期存储），联动服务端 Client Hints（`Accept-CH`）、JA3/JA4 TLS、HTTP 协议、DNS 泄漏、WebRTC 泄漏、IPv6 EUI-64 与时区/头部矛盾分析
- **流媒体与全套网络诊断工具**：Netflix / Disney+ / YouTube 等流媒体网络可用性、Cloudflare/CDN 节点雷达、IPv6 双栈自检、DoH DNS 记录查询与公共 DNS 测速、全球 Ping、全球路由追踪（MTR）、真实 TCPing、ASN 查询、WHOIS / RDAP、网速测试与 44 项官方服务运行状态
- **独立多源架构与 VynBox API**：直连官方公开数据源，支持并行查询、自动故障切换与健康监控（`/api/health/sources`）；提供标准化 **[VynBox 集成 API](docs/vynbox-api.md)**（`/api/v1/vynbox/*`）
- **纯绿色无广告 & 多端适配**：桌面端 / 平板 / 移动端自适应，中英文切换，浅色 / 深色 / 跟随系统主题，原生 WebMCP 支持

> 检测结果依赖第三方公开服务与当前网络环境，仅供参考；不会使用模拟或伪造数据。

## 快速部署

VynIP 采用**单仓库、双原生部署架构**（不使用 Docker），可根据需求独立选择 **VPS 原生部署** 或 **Cloudflare Workers 部署**。

### 方式一：VPS 原生部署（主推，Debian / Ubuntu，AMD64 / ARM64）

无需 Docker，直接使用 Node.js 24 + pnpm + systemd + Nginx + Let's Encrypt 运行：

```bash
curl -fsSL https://raw.githubusercontent.com/Lcy040109/VynIP/main/scripts/vynip.sh -o /tmp/vynip.sh && sudo bash /tmp/vynip.sh
```

脚本提供完整中文交互菜单（安装、启停重启、状态、日志、更新、指定版本切换、改端口、绑域名、HTTPS 证书自动续期、配置备份恢复、卸载），安装后可随时运行 `sudo vynip` 管理，**严格隔离且不修改服务器已有网站和防火墙配置**。

### 方式二：Cloudflare Workers 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https%3A%2F%2Fgithub.com%2FLcy040109%2FVynIP)

也支持 Wrangler CLI 直接部署：

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm exec wrangler login
pnpm deploy
```

更多关于 VPS 手动部署、Nginx 反向代理、Cloudflare Pages、GitHub Actions 自动部署、天地图与 Turnstile 密钥配置，请参阅 **[部署与配置文档](docs/deploy.md)**。

## 本地开发

```bash
pnpm install --frozen-lockfile
pnpm worker:dev                # 启动本地 Worker + Vite 开发环境 (http://127.0.0.1:8787)
pnpm lint && pnpm build && pnpm test
pnpm build:vps && pnpm start   # 构建并本地启动 VPS 原生服务
```

## 开源许可

本项目遵循 **[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)** 开源协议。

欢迎通过 [GitHub Issues](https://github.com/Lcy040109/VynIP/issues) 反馈问题（提交截图前请开启右上角「隐藏 IP」按钮遮盖隐私信息）。

## Star History

<a href="https://www.star-history.com/#Lcy040109/VynIP&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Lcy040109/VynIP&type=Date&theme=dark" />
    <img src="https://api.star-history.com/svg?repos=Lcy040109/VynIP&type=Date" alt="VynIP Star History Chart" width="640" />
  </picture>
</a>
