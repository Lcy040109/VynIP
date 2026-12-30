<div align="center">

<img src="docs/assets/vynip-logo.png" alt="VynIP Logo" width="112" height="112" />

# VynIP

**一站式 IP 查询与网络环境诊断工具**

<p align="center">
  <a href="https://ip.xltx4430.top"><img src="https://img.shields.io/badge/Website-ip.xltx4430.top-115FFB?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/Lcy040109/VynIP/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lcy040109/VynIP/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-01BDDA?style=flat-square" alt="AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/VPS-Node.js%2024%20%2B%20systemd%20%2B%20Nginx-1F2937?style=flat-square" alt="VPS Native" />
  <img src="https://img.shields.io/badge/Cloudflare-Workers%20%2F%20Pages-F38020?style=flat-square&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" />
</p>

**中文** · [English](README.en.md) · [官方网站](https://ip.xltx4430.top) · [部署与配置](docs/deploy.md) · [更新日志](CHANGELOG.md)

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

## 核心功能

- **当前 IP 与网络概览**：国内 / 海外 IPv4 与 IPv6 出口检测、归属地、ISP 运营商、ASN、IP 类型与信誉分、地图展示及一键隐私打码
- **指定 IP 深度查询**：地理位置、多数据源对比、ASN 与 BGP 路由拓扑、信誉与风险画像、RDAP 信息
- **安全与隐私泄漏检测**：DNS 泄漏检测、WebRTC 泄漏检测、浏览器指纹检测、浏览器环境一致性与自动化特征检测
- **网络解锁与分流检测**：AI 服务（ChatGPT、Claude 等）、流媒体与国内外常见网站连通性、响应延迟及分流出口识别
- **网络诊断工具**：Cloudflare 边缘下载 / 上传测速与负载延迟、全球多节点 Ping、WHOIS / RDAP 查询、主流平台官方服务状态聚合
- **多端与国际化**：桌面端 / 平板 / 移动端自适应布局，支持中英文切换、浅色 / 深色主题与浏览器原生 WebMCP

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
