# VynIP 部署与配置指南

[返回 README](../README.md) · [English](deploy.en.md)

VynIP 采用**单仓库、双原生部署模式**（不使用 Docker）：

1. **方案 A：VPS 独立服务器原生部署**（推荐，Node.js + pnpm + systemd + Nginx + Let's Encrypt）
2. **方案 B：Cloudflare Workers / Pages 部署**（边缘网络无服务器部署）

---

## 方案 A：VPS 原生部署（Debian / Ubuntu，AMD64 / ARM64）

### 1. 一键安装与交互式管理脚本（推荐）

在 Debian / Ubuntu 服务器上以 `root` 或 `sudo` 运行：

```bash
curl -fsSL https://raw.githubusercontent.com/Lcy040109/VynIP/main/scripts/vynip.sh -o /tmp/vynip.sh && sudo bash /tmp/vynip.sh
```

安装完成后，脚本会自动安装全局命令 `vynip`，后续可随时运行 `sudo vynip` 打开中文管理菜单：

- **安装 / 启动 / 停止 / 重启 / 状态 / 实时日志**
- **一键更新至最新版本 & 切换指定版本**（基于 `/opt/vynip/releases/` 原子切换，健康检查失败自动回滚）
- **修改本地监听端口 & 配置绑定域名**（如 `ip.xltx4430.top`）
- **一键申请并自动续期 Let's Encrypt HTTPS 证书**
- **备份与恢复配置 / 完整卸载**

> **安全隔离保证**：脚本仅管理 `/etc/nginx/sites-available/vynip.conf`、`/etc/systemd/system/vynip.service` 与 `/etc/vynip/vynip.env`，绝不修改服务器上已有的其他网站配置（如 `ip.040130.xyz`）、防火墙规则或其他端口服务。修改 Nginx 前均通过 `nginx -t` 校验并在失败时自动回滚。

### 2. 手动部署步骤

若希望手动部署而不使用脚本：

```bash
# 1. 确保已安装 Node.js >= 24 与 pnpm 10.32.1
git clone https://github.com/Lcy040109/VynIP.git /opt/vynip/current
cd /opt/vynip/current
pnpm install --frozen-lockfile
pnpm build:vps

# 2. 创建环境变量文件
sudo mkdir -p /etc/vynip
sudo cp deploy/vps/vynip.env.example /etc/vynip/vynip.env
sudo nano /etc/vynip/vynip.env
```

关键环境变量说明（`/etc/vynip/vynip.env`）：

| 变量 | 说明 | 推荐值 |
| --- | --- | --- |
| `HOST` | 本地监听地址 | `127.0.0.1`（配合本机 Nginx） |
| `PORT` | 本地监听端口 | `8080`（可按需修改，避免端口冲突） |
| `PUBLIC_ORIGIN` | 访客实际访问的完整源地址 | `https://ip.xltx4430.top` |
| `TRUSTED_PROXIES` | 可信反代 IP / CIDR，用于识别真实访客 IP | `127.0.0.1,::1` |
| `TRUST_CF_CONNECTING_IP` | 若 Nginx 前方套了 Cloudflare 代理则设为 `true` | `false` |
| `TIANDITU_TOKEN` | 可选，天地图密钥（未配置时自动使用 OpenStreetMap） | 留空 |
| `TURNSTILE_*` | 可选，全球 Ping 所需的 Cloudflare Turnstile 配置 | 见下文 |

配置 systemd 服务与 Nginx 反向代理可参考模板文件：

- [`deploy/vps/vynip.service.template`](../deploy/vps/vynip.service.template)
- [`deploy/vps/nginx.conf.template`](../deploy/vps/nginx.conf.template)

反向代理需覆盖转发头以正确传递访客真实公网 IP：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

配置 HTTPS 证书与自动续期：

```bash
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d ip.xltx4430.top --redirect
sudo systemctl enable --now certbot.timer
```

### 3. VPS 运行环境说明

- 服务端采用内置内存缓存替代 Cloudflare 边缘缓存（最多 1000 条、32 MB，按接口原 TTL 过期）。
- 内置进程级限流（普通查询与图标各 180 次/分钟，POST 5 次/分钟，IPv6 按 `/64` 计数）。
- `/healthz` 为健康检查接口，不依赖外部数据源。
- 缺少 Cloudflare 边缘 TLS/JA3/JA4 元数据时对应字段返回空值，其余全部 IP 查询、网络解锁、泄漏检测、测速、WHOIS、全球 Ping 与服务状态功能均正常运行。

---

## 方案 B：Cloudflare Workers / Pages 部署

### 1. Cloudflare Workers 一键部署

点击 README 中的 **Deploy to Cloudflare** 按钮，或在 Cloudflare 控制台导入本仓库：

1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/) → **Workers & Pages** → 导入 Git 仓库 `Lcy040109/VynIP`。
2. 生产分支填写 `main`，构建命令填写 `pnpm build`，部署命令填写 `pnpm deploy`。
3. 构建环境使用 Node.js 24 与 pnpm 10.32.1。
4. 部署完成后即可通过默认 `workers.dev` 域名访问，也可在 Worker 设置中绑定自定义域名。

### 2. Wrangler CLI 部署

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm exec wrangler login
pnpm deploy
```

### 3. Cloudflare Pages 部署（可选）

Pages 使用同一套 API，通过 Advanced mode 打包为 `dist-pages/_worker.js`：

```bash
pnpm install --frozen-lockfile
pnpm build:pages
pnpm exec wrangler pages project create vynip --production-branch main
pnpm deploy:pages --branch main
```

### 4. GitHub Actions 自动部署到 Cloudflare（可选）

在仓库 **Settings → Secrets and variables → Actions** 配置：

| 类型 | 名称 | 用途 |
| --- | --- | --- |
| Variable | `ENABLE_CF_DEPLOY` | 设为 `true` 开启自动部署 |
| Variable | `CF_DEPLOY_TARGET` | `workers`（默认）或 `pages` |
| Variable | `CF_DEPLOY_BRANCH` | 部署分支，默认 `main` |
| Secret | `CLOUDFLARE_API_TOKEN` | Cloudflare API Token |
| Secret | `CLOUDFLARE_ACCOUNT_ID` | Cloudflare Account ID |

---

## 可选功能配置

### 1. 地图瓦片（天地图 / OpenStreetMap）

默认使用 OpenStreetMap 公共瓦片，无需任何密钥。若需优化国内地图加载速度，可在环境变量（VPS `/etc/vynip/vynip.env` 或 Workers Secret）中配置 `TIANDITU_TOKEN`，加载失败时自动回退 OpenStreetMap。

### 2. 全球 Ping 人机校验（Cloudflare Turnstile）

发起新的全球 Ping 测量需要配置 Cloudflare Turnstile：

- `TURNSTILE_SITE_KEY`
- `TURNSTILE_SECRET`
- `TURNSTILE_HOSTNAMES`（例如 `ip.xltx4430.top`，多域名用英文逗号分隔）

可选的第二个无感校验组件：

- `TURNSTILE_NONINTERACTIVE_SITE_KEY`
- `TURNSTILE_NONINTERACTIVE_SECRET`
- `TURNSTILE_NONINTERACTIVE_HOSTNAMES`
