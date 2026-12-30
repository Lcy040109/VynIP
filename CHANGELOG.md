# Changelog / 更新日志

## v1.0.0 (2026-12-30)

### 初始发布
- 正式发布 **VynIP** (`Lcy040109/VynIP`)，官方网站：`https://ip.xltx4430.top`。
- 完整集成 IP 信息查询、DNS / WebRTC 泄漏检测、AI 与流媒体解锁检测、Cloudflare 测速、全球 Ping、WHOIS 查询、浏览器指纹与服务状态监控。
- 统一 VynIP 品牌图标与视觉资源（透明 PNG、矢量 SVG、多分辨率 ICO、Apple Touch Icon 与分享卡片）。
- 支持 **VPS 原生部署**（Node.js 24 + pnpm + systemd + Nginx + Let's Encrypt，提供中文交互管理脚本 `scripts/vynip.sh`，不使用 Docker）与 **Cloudflare Workers / Pages** 双模式部署。
- 配置 GitHub Actions 自动化构建、测试与 Release 发布流程。
