#!/usr/bin/env bash
# ==============================================================================
# VynIP VPS 原生部署与交互式管理脚本
# 支持系统：Debian / Ubuntu (AMD64 / ARM64)
# 技术栈：Node.js 24 + pnpm + systemd + Nginx + Let's Encrypt (不使用 Docker)
# 仓库地址：https://github.com/Lcy040109/VynIP
# 开源协议：AGPL-3.0
# ==============================================================================

set -euo pipefail

readonly APP_NAME="vynip"
readonly REPO_SLUG="Lcy040109/VynIP"
readonly REPO_URL="https://github.com/${REPO_SLUG}.git"
readonly DEFAULT_DOMAIN="ip.040130.xyz"
readonly DEFAULT_PORT="8080"
readonly MIN_NODE_MAJOR="24"

readonly APP_DIR="/opt/vynip"
readonly RELEASES_DIR="${APP_DIR}/releases"
readonly CURRENT_LINK="${APP_DIR}/current"
readonly CONFIG_DIR="/etc/vynip"
readonly ENV_FILE="${CONFIG_DIR}/vynip.env"
readonly BACKUP_DIR="/var/backups/vynip"
readonly SERVICE_FILE="/etc/systemd/system/${APP_NAME}.service"
readonly NGINX_AVAILABLE="/etc/nginx/sites-available/${APP_NAME}.conf"
readonly NGINX_ENABLED="/etc/nginx/sites-enabled/${APP_NAME}.conf"
readonly CLI_BIN="/usr/local/bin/vynip"
readonly LOCK_FILE="/var/lock/vynip-manage.lock"

# 颜色定义
if [[ -t 1 ]]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
  BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
else
  RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

info()    { echo -e "${BLUE}[信息]${NC} $*"; }
success() { echo -e "${GREEN}[成功]${NC} $*"; }
warn()    { echo -e "${YELLOW}[警告]${NC} $*"; }
error()   { echo -e "${RED}[错误]${NC} $*" >&2; }

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    error "请使用 root 权限或 sudo 运行本脚本：sudo bash $0"
    exit 1
  fi
}

acquire_lock() {
  mkdir -p "$(dirname "${LOCK_FILE}")"
  exec 9>"${LOCK_FILE}"
  if ! flock -n 9; then
    error "检测到另一个 VynIP 管理进程正在运行，请稍后重试。"
    exit 1
  fi
}

detect_system() {
  if [[ ! -f /etc/os-release ]]; then
    error "无法检测操作系统类型（缺少 /etc/os-release）。仅支持 Debian / Ubuntu。"
    exit 1
  fi
  # shellcheck disable=SC1091
  source /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VERSION="${VERSION_ID:-unknown}"
  case "${OS_ID}" in
    debian|ubuntu) ;;
    *)
      error "当前系统 (${OS_ID}) 不受支持，仅支持 Debian 或 Ubuntu。"
      exit 1
      ;;
  esac

  local raw_arch
  raw_arch="$(uname -m)"
  case "${raw_arch}" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      error "当前 CPU 架构 (${raw_arch}) 不受支持，仅支持 AMD64 / ARM64。"
      exit 1
      ;;
  esac
}

get_env_value() {
  local key="$1"
  local fallback="${2:-}"
  if [[ -f "${ENV_FILE}" ]]; then
    local val
    val="$(grep -E "^${key}=" "${ENV_FILE}" | tail -n 1 | cut -d'=' -f2- || true)"
    if [[ -n "${val}" ]]; then
      echo "${val}"
      return
    fi
  fi
  echo "${fallback}"
}

set_env_value() {
  local key="$1"
  local value="$2"
  mkdir -p "${CONFIG_DIR}"
  touch "${ENV_FILE}"
  chmod 640 "${ENV_FILE}"
  if grep -qE "^${key}=" "${ENV_FILE}"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="${key}" -v v="${value}" '
      BEGIN { replaced=0 }
      $0 ~ ("^" k "=") { print k "=" v; replaced=1; next }
      { print }
      END { if (!replaced) print k "=" v }
    ' "${ENV_FILE}" > "${tmp}"
    mv "${tmp}" "${ENV_FILE}"
  else
    echo "${key}=${value}" >> "${ENV_FILE}"
  fi
  if id -u "${APP_NAME}" >/dev/null 2>&1; then
    chown root:"${APP_NAME}" "${ENV_FILE}"
    chmod 640 "${ENV_FILE}"
  fi
}

current_port() { get_env_value "PORT" "${DEFAULT_PORT}"; }

current_domain() {
  local origin
  origin="$(get_env_value "PUBLIC_ORIGIN" "")"
  if [[ -n "${origin}" ]]; then
    echo "${origin}" | sed -E 's#^https?://##; s#/.*$##; s#:[0-9]+$##'
  else
    echo ""
  fi
}

validate_port() {
  local port="$1"
  if [[ ! "${port}" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
    error "端口号无效：${port}（需为 1-65535 的整数）"
    return 1
  fi
  return 0
}

check_port_available() {
  local port="$1"
  local active_port
  active_port="$(current_port)"
  if [[ "${port}" == "${active_port}" ]] && systemctl is-active --quiet "${APP_NAME}" 2>/dev/null; then
    return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    if ss -lntH "sport = :${port}" | grep -q .; then
      error "端口 ${port} 已被其他服务占用，为保护现有服务，已取消操作。请更换其他端口。"
      return 1
    fi
  fi
  return 0
}

validate_domain() {
  local domain="$1"
  if [[ ! "${domain}" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]; then
    error "域名格式无效：${domain}"
    return 1
  fi
  return 0
}

ensure_base_packages() {
  info "检查基础系统依赖 (curl, git, tar, ca-certificates, gnupg)..."
  local missing=()
  for pkg in curl git tar ca-certificates gnupg; do
    if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
      missing+=("${pkg}")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
  fi
}

ensure_nodejs() {
  local need_install=0
  if command -v node >/dev/null 2>&1; then
    local major
    major="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
    if (( major < MIN_NODE_MAJOR )); then
      warn "当前 Node.js 版本为 v$(node -v)，低于要求的 v${MIN_NODE_MAJOR}，将安装 Node.js ${MIN_NODE_MAJOR}.x。"
      need_install=1
    else
      info "已检测到 Node.js $(node -v)（满足 >= ${MIN_NODE_MAJOR} 要求）。"
    fi
  else
    info "未检测到 Node.js，准备安装 Node.js ${MIN_NODE_MAJOR}.x..."
    need_install=1
  fi

  if (( need_install == 1 )); then
    curl -fsSL "https://deb.nodesource.com/setup_${MIN_NODE_MAJOR}.x" | bash -
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nodejs
    success "Node.js $(node -v) 安装完成。"
  fi
}

ensure_pnpm() {
  if command -v pnpm >/dev/null 2>&1; then
    info "已检测到 pnpm $(pnpm -v)。"
    return
  fi
  info "正在启用 pnpm..."
  if command -v corepack >/dev/null 2>&1; then
    corepack enable || true
    corepack prepare pnpm@10.32.1 --activate || npm install -g pnpm@10.32.1
  else
    npm install -g pnpm@10.32.1
  fi
  success "pnpm $(pnpm -v) 已就绪。"
}

ensure_system_user() {
  if ! id -u "${APP_NAME}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${APP_NAME}"
    info "已创建专用低权限系统用户：${APP_NAME}"
  fi
}

health_check() {
  local port="$1"
  local retries="${2:-15}"
  local i
  for (( i = 1; i <= retries; i++ )); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

write_systemd_unit() {
  local node_bin
  node_bin="$(command -v node)"
  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=VynIP — IP Lookup & Network Diagnostics Server
Documentation=https://github.com/${REPO_SLUG}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_NAME}
Group=${APP_NAME}
WorkingDirectory=${CURRENT_LINK}
EnvironmentFile=-${ENV_FILE}
Environment=NODE_ENV=production
ExecStart=${node_bin} ${CURRENT_LINK}/.output/server.mjs
Restart=always
RestartSec=3
TimeoutStopSec=15
KillSignal=SIGTERM

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=${APP_DIR}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
LockPersonality=true

StandardOutput=journal
StandardError=journal
SyslogIdentifier=${APP_NAME}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${APP_NAME}" >/dev/null 2>&1
}

install_cli_shortcut() {
  local self_path
  self_path="$(readlink -f "$0" 2>/dev/null || echo "")"
  if [[ -f "${CURRENT_LINK}/scripts/vynip.sh" ]]; then
    install -m 755 "${CURRENT_LINK}/scripts/vynip.sh" "${CLI_BIN}"
  elif [[ -n "${self_path}" && -f "${self_path}" ]]; then
    install -m 755 "${self_path}" "${CLI_BIN}"
  fi
}

build_and_deploy_ref() {
  local ref="$1"
  local timestamp
  timestamp="$(date +%Y%m%d%H%M%S)"
  local release_dir="${RELEASES_DIR}/${ref//\//-}-${timestamp}"
  local prev_target=""
  if [[ -L "${CURRENT_LINK}" ]]; then
    prev_target="$(readlink -f "${CURRENT_LINK}" || true)"
  fi

  mkdir -p "${RELEASES_DIR}"
  info "正在获取 VynIP 代码（目标：${ref}）..."
  local build_tmp
  build_tmp="$(mktemp -d)"
  trap 'rm -rf "${build_tmp}"' RETURN

  if ! git clone --depth 1 --branch "${ref}" "${REPO_URL}" "${build_tmp}/src" 2>/dev/null; then
    git clone "${REPO_URL}" "${build_tmp}/src"
    git -C "${build_tmp}/src" checkout "${ref}"
  fi

  local commit_sha
  commit_sha="$(git -C "${build_tmp}/src" rev-parse --short HEAD)"
  local pkg_ver
  pkg_ver="$(node -p "require('${build_tmp}/src/package.json').version" 2>/dev/null || echo "unknown")"
  info "正在安装依赖并构建 VPS 原生产物（v${pkg_ver} @ ${commit_sha}）..."

  (
    cd "${build_tmp}/src"
    HUSKY=0 pnpm install --frozen-lockfile
    pnpm build:vps
  )

  mkdir -p "${release_dir}/.output" "${release_dir}/scripts"
  cp -a "${build_tmp}/src/dist" "${release_dir}/dist"
  cp -a "${build_tmp}/src/.output/server.mjs" "${release_dir}/.output/server.mjs"
  cp -a "${build_tmp}/src/LICENSE" "${release_dir}/LICENSE"
  cp -a "${build_tmp}/src/package.json" "${release_dir}/package.json"
  if [[ -f "${build_tmp}/src/scripts/vynip.sh" ]]; then
    cp -a "${build_tmp}/src/scripts/vynip.sh" "${release_dir}/scripts/vynip.sh"
  fi
  printf '%s\n' "${pkg_ver} (${ref} / ${commit_sha})" > "${release_dir}/.vynip-version"

  chown -R "${APP_NAME}:${APP_NAME}" "${release_dir}"
  ln -sfn "${release_dir}" "${CURRENT_LINK}"
  write_systemd_unit
  install_cli_shortcut

  local port
  port="$(current_port)"
  info "正在启动 VynIP 服务并执行健康检查（127.0.0.1:${port}/healthz）..."
  systemctl restart "${APP_NAME}"

  if health_check "${port}" 15; then
    success "VynIP 部署成功！当前版本：v${pkg_ver} (${commit_sha})"
    # 清理旧版本，仅保留最近 5 个版本以备回滚
    local old_releases
    mapfile -t old_releases < <(ls -1dt "${RELEASES_DIR}"/* 2>/dev/null | tail -n +6 || true)
    for old in "${old_releases[@]}"; do
      if [[ "${old}" != "$(readlink -f "${CURRENT_LINK}")" ]]; then
        rm -rf "${old}"
      fi
    done
    return 0
  fi

  error "健康检查失败！正在自动回滚至上一稳定版本..."
  if [[ -n "${prev_target}" && -d "${prev_target}" ]]; then
    ln -sfn "${prev_target}" "${CURRENT_LINK}"
    systemctl restart "${APP_NAME}" || true
    if health_check "${port}" 10; then
      warn "已自动回滚并恢复上一版本运行。请执行 'journalctl -u ${APP_NAME} -n 50' 查看原因。"
    else
      error "回滚后服务仍未就绪，请检查日志：journalctl -u ${APP_NAME} -n 80"
    fi
  else
    systemctl stop "${APP_NAME}" || true
    error "首次安装启动失败，请检查日志：journalctl -u ${APP_NAME} -n 80"
  fi
  rm -rf "${release_dir}"
  return 1
}

configure_nginx_site() {
  local domain="$1"
  local port="$2"

  if ! command -v nginx >/dev/null 2>&1; then
    info "未检测到 Nginx，正在安装 Nginx..."
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx
    systemctl enable nginx >/dev/null 2>&1 || true
  fi

  mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /var/www/certbot

  # 备份已有的 vynip.conf（绝不触碰服务器上其他站点的配置）
  local backup_conf=""
  if [[ -f "${NGINX_AVAILABLE}" ]]; then
    backup_conf="$(mktemp)"
    cp -a "${NGINX_AVAILABLE}" "${backup_conf}"
  fi

  cat > "${NGINX_AVAILABLE}" <<EOF
# VynIP Nginx 反向代理配置（仅管理 VynIP 站点，不影响服务器上其他网站）
server {
    listen 80;
    listen [::]:80;
    server_name ${domain};

    # 不长期保留完整访客 IP 日志
    access_log off;
    error_log /var/log/nginx/vynip.error.log warn;

    client_max_body_size 2m;
    server_tokens off;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
        allow all;
    }

    location / {
        set \$vynip_proto \$scheme;
        if (\$http_x_forwarded_proto != "") {
            set \$vynip_proto \$http_x_forwarded_proto;
        }
        proxy_pass http://127.0.0.1:${port};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$vynip_proto;
        proxy_set_header CF-Connecting-IP \$http_cf_connecting_ip;
        proxy_set_header CF-Visitor \$http_cf_visitor;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        proxy_connect_timeout 10s;
        proxy_buffering off;
    }
}
EOF

  ln -sfn "${NGINX_AVAILABLE}" "${NGINX_ENABLED}"

  if nginx -t; then
    systemctl reload nginx
    [[ -n "${backup_conf}" ]] && rm -f "${backup_conf}"
    success "Nginx 反向代理配置已生效：http://${domain} -> 127.0.0.1:${port}"
  else
    error "Nginx 配置校验失败，已自动回滚 VynIP 站点配置（其他站点不受影响）。"
    if [[ -n "${backup_conf}" ]]; then
      mv "${backup_conf}" "${NGINX_AVAILABLE}"
    else
      rm -f "${NGINX_ENABLED}" "${NGINX_AVAILABLE}"
    fi
    return 1
  fi
}

update_nginx_upstream_port() {
  local new_port="$1"
  if [[ ! -f "${NGINX_AVAILABLE}" ]]; then
    return 0
  fi
  local backup_conf
  backup_conf="$(mktemp)"
  cp -a "${NGINX_AVAILABLE}" "${backup_conf}"
  sed -i -E "s#(proxy_pass[[:space:]]+http://127\.0\.0\.1:)[0-9]+;#\1${new_port};#g" "${NGINX_AVAILABLE}"
  if nginx -t; then
    systemctl reload nginx
    rm -f "${backup_conf}"
    success "已同步更新 Nginx 反向代理上游端口至 ${new_port}。"
  else
    mv "${backup_conf}" "${NGINX_AVAILABLE}"
    error "更新 Nginx 端口后校验失败，已回滚 Nginx 配置。"
    return 1
  fi
}

action_install() {
  detect_system
  info "系统检测通过：${OS_ID} ${OS_VERSION} (${ARCH})"

  if [[ -L "${CURRENT_LINK}" && -f "${SERVICE_FILE}" ]]; then
    warn "检测到 VynIP 已安装（${CURRENT_LINK}）。如需升级请使用菜单项「7. 更新至最新版本」。"
    read -r -p "确认继续重新安装/覆盖部署？[y/N]: " confirm
    [[ "${confirm,,}" == "y" ]] || { info "已取消安装。"; return 0; }
  fi

  local port domain
  read -r -p "请输入 VynIP 本地监听端口 [默认 ${DEFAULT_PORT}]: " port
  port="${port:-${DEFAULT_PORT}}"
  validate_port "${port}" || return 1
  check_port_available "${port}" || return 1

  read -r -p "请输入绑定域名 [默认 ${DEFAULT_DOMAIN}，留空则暂不配置 Nginx]: " domain
  domain="${domain:-${DEFAULT_DOMAIN}}"
  if [[ -n "${domain}" ]]; then
    validate_domain "${domain}" || return 1
  fi

  ensure_base_packages
  ensure_nodejs
  ensure_pnpm
  ensure_system_user

  set_env_value "HOST" "127.0.0.1"
  set_env_value "PORT" "${port}"
  set_env_value "TRUSTED_PROXIES" "127.0.0.1,::1"
  set_env_value "TRUST_CF_CONNECTING_IP" "auto"
  if [[ -n "${domain}" ]]; then
    set_env_value "PUBLIC_ORIGIN" "https://${domain}"
  fi

  build_and_deploy_ref "main"

  if [[ -n "${domain}" ]]; then
    read -r -p "是否立即为 ${domain} 配置独立 Nginx 反向代理（不修改其他网站）？[Y/n]: " setup_ngx
    if [[ "${setup_ngx,,}" != "n" ]]; then
      configure_nginx_site "${domain}" "${port}"
      read -r -p "是否立即使用 Let's Encrypt 申请 HTTPS 证书？[Y/n]: " setup_ssl
      if [[ "${setup_ssl,,}" != "n" ]]; then
        action_configure_https "${domain}"
      fi
    fi
  fi

  echo ""
  success "VynIP 安装流程完成！后续随时可输入 'vynip' 打开管理菜单。"
}

action_start() {
  systemctl start "${APP_NAME}"
  if health_check "$(current_port)" 10; then
    success "VynIP 服务已启动。"
  else
    error "VynIP 服务启动异常，请查看运行日志。"
    return 1
  fi
}

action_stop() {
  systemctl stop "${APP_NAME}"
  success "VynIP 服务已停止。"
}

action_restart() {
  systemctl restart "${APP_NAME}"
  if health_check "$(current_port)" 10; then
    success "VynIP 服务已重启并健康运行。"
  else
    error "VynIP 服务重启后健康检查未通过，请查看运行日志。"
    return 1
  fi
}

ensure_proxy_env_defaults() {
  if [[ ! -f "${ENV_FILE}" ]]; then
    return 0
  fi
  if [[ -z "$(get_env_value "TRUSTED_PROXIES" "")" ]]; then
    set_env_value "TRUSTED_PROXIES" "127.0.0.1,::1"
    info "已自动补全反代信任配置：TRUSTED_PROXIES=127.0.0.1,::1"
  fi
  if [[ -z "$(get_env_value "TRUST_CF_CONNECTING_IP" "")" ]]; then
    set_env_value "TRUST_CF_CONNECTING_IP" "auto"
    info "已自动补全 Cloudflare 访客 IP 识别配置：TRUST_CF_CONNECTING_IP=auto"
  fi
  if [[ -z "$(get_env_value "PUBLIC_ORIGIN" "")" ]]; then
    warn "当前 ${ENV_FILE} 未设置 PUBLIC_ORIGIN；如已绑定自定义域名，建议执行 'vynip' 菜单第 10 项配置网站域名。"
  fi
}

action_status() {
  echo -e "${CYAN}================ VynIP 运行状态 ================${NC}"
  if [[ -f "${CURRENT_LINK}/.vynip-version" ]]; then
    echo "当前版本：$(cat "${CURRENT_LINK}/.vynip-version")"
  else
    echo "当前版本：未安装"
  fi
  echo "监听地址：$(get_env_value HOST 127.0.0.1):$(current_port)"
  echo "对外域名：$(get_env_value PUBLIC_ORIGIN 未配置)"
  echo "可信反代：$(get_env_value TRUSTED_PROXIES 未配置)  (CF IP 模式: $(get_env_value TRUST_CF_CONNECTING_IP auto))"
  echo "配置文件：${ENV_FILE}"
  echo "------------------------------------------------"
  systemctl --no-pager status "${APP_NAME}" || true
  echo "------------------------------------------------"
  if curl -fsS --max-time 2 "http://127.0.0.1:$(current_port)/healthz" >/dev/null 2>&1; then
    success "本地健康检查 (/healthz)：正常"
  else
    warn "本地健康检查 (/healthz)：未响应"
  fi
}

action_logs() {
  info "正在显示最近 80 条 VynIP 日志（按 Ctrl+C 退出实时跟踪）..."
  journalctl -u "${APP_NAME}" -n 80 -f --no-hostname || true
}

action_update() {
  detect_system
  ensure_base_packages
  ensure_nodejs
  ensure_pnpm
  ensure_system_user
  ensure_proxy_env_defaults
  info "正在更新 VynIP 至最新版本 (main)..."
  build_and_deploy_ref "main"
}

action_switch_version() {
  detect_system
  ensure_base_packages
  ensure_nodejs
  ensure_pnpm
  ensure_system_user
  ensure_proxy_env_defaults

  info "正在查询远程可用标签（最近 15 个版本）..."
  git ls-remote --tags --refs --sort=-v:refname "${REPO_URL}" | awk -F/ '{print "  - " $NF}' | head -n 15 || true
  echo ""
  read -r -p "请输入要切换的版本标签、分支或 Commit SHA（例如 v1.0.0 或 main）: " target_ref
  [[ -n "${target_ref}" ]] || { warn "未输入版本号，已取消。"; return 0; }
  build_and_deploy_ref "${target_ref}"
}

action_change_port() {
  local old_port new_port
  old_port="$(current_port)"
  info "当前运行端口：${old_port}"
  read -r -p "请输入新的本地监听端口 (1-65535): " new_port
  validate_port "${new_port}" || return 1
  if [[ "${new_port}" == "${old_port}" ]]; then
    info "端口未变更。"
    return 0
  fi
  check_port_available "${new_port}" || return 1

  set_env_value "PORT" "${new_port}"
  systemctl restart "${APP_NAME}"
  if health_check "${new_port}" 10; then
    success "VynIP 已切换至新端口 ${new_port}。"
    update_nginx_upstream_port "${new_port}"
  else
    error "新端口 ${new_port} 启动失败，正在自动恢复原端口 ${old_port}..."
    set_env_value "PORT" "${old_port}"
    systemctl restart "${APP_NAME}" || true
    return 1
  fi
}

action_configure_domain() {
  local cur_dom domain port
  cur_dom="$(current_domain)"
  port="$(current_port)"
  info "当前配置域名：${cur_dom:-未配置}"
  read -r -p "请输入要绑定的域名 [默认 ${cur_dom:-${DEFAULT_DOMAIN}}]: " domain
  domain="${domain:-${cur_dom:-${DEFAULT_DOMAIN}}}"
  validate_domain "${domain}" || return 1

  set_env_value "PUBLIC_ORIGIN" "https://${domain}"
  configure_nginx_site "${domain}" "${port}"
  systemctl restart "${APP_NAME}"
  success "域名已更新为 ${domain}，请确保 DNS A/AAAA 记录已指向本机 IP。"
}

action_configure_https() {
  local domain="${1:-$(current_domain)}"
  if [[ -z "${domain}" ]]; then
    read -r -p "请输入需要申请 HTTPS 证书的域名 [默认 ${DEFAULT_DOMAIN}]: " domain
    domain="${domain:-${DEFAULT_DOMAIN}}"
  fi
  validate_domain "${domain}" || return 1

  if [[ ! -f "${NGINX_AVAILABLE}" ]]; then
    configure_nginx_site "${domain}" "$(current_port)"
  fi

  if ! command -v certbot >/dev/null 2>&1; then
    info "正在安装 Certbot 与 Nginx 插件..."
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot python3-certbot-nginx
  fi

  local email
  read -r -p "请输入用于 Let's Encrypt 证书通知的邮箱（留空将使用无邮箱模式）: " email

  local certbot_args=(--nginx -d "${domain}" --redirect --non-interactive --agree-tos)
  if [[ -n "${email}" ]]; then
    certbot_args+=(--email "${email}")
  else
    certbot_args+=(--register-unsafely-without-email)
  fi

  info "正在为 ${domain} 申请并配置 HTTPS 证书..."
  if certbot "${certbot_args[@]}"; then
    set_env_value "PUBLIC_ORIGIN" "https://${domain}"
    systemctl restart "${APP_NAME}" || true
    # 确保自动续期定时器开启
    systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    success "HTTPS 证书已签发并配置自动续期：https://${domain}"
  else
    error "证书申请失败。请确认 ${domain} 的 DNS 已正确解析到本机公网 IP，且 80/443 端口可从公网访问。"
    return 1
  fi
}

action_backup() {
  mkdir -p "${BACKUP_DIR}"
  local ts archive
  ts="$(date +%Y%m%d-%H%M%S)"
  archive="${BACKUP_DIR}/vynip-config-${ts}.tar.gz"
  local targets=()
  [[ -f "${ENV_FILE}" ]] && targets+=("${ENV_FILE}")
  [[ -f "${SERVICE_FILE}" ]] && targets+=("${SERVICE_FILE}")
  [[ -f "${NGINX_AVAILABLE}" ]] && targets+=("${NGINX_AVAILABLE}")
  if (( ${#targets[@]} == 0 )); then
    warn "未发现可备份的 VynIP 配置文件。"
    return 0
  fi
  tar -czf "${archive}" "${targets[@]}"
  chmod 600 "${archive}"
  success "配置已备份至：${archive}"
}

action_restore() {
  if [[ ! -d "${BACKUP_DIR}" ]] || ! ls -1 "${BACKUP_DIR}"/vynip-config-*.tar.gz >/dev/null 2>&1; then
    warn "未找到任何配置备份文件（目录：${BACKUP_DIR}）。"
    return 0
  fi
  info "可用备份列表："
  local files=()
  mapfile -t files < <(ls -1t "${BACKUP_DIR}"/vynip-config-*.tar.gz)
  local i
  for i in "${!files[@]}"; do
    echo "  $((i + 1)). ${files[$i]}"
  done
  read -r -p "请输入要恢复的备份编号 [1-${#files[@]}]: " idx
  if [[ ! "${idx}" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > ${#files[@]} )); then
    error "编号无效。"
    return 1
  fi
  local chosen="${files[$((idx - 1))]}"
  tar -xzf "${chosen}" -C /
  systemctl daemon-reload
  if command -v nginx >/dev/null 2>&1 && [[ -f "${NGINX_AVAILABLE}" ]]; then
    ln -sfn "${NGINX_AVAILABLE}" "${NGINX_ENABLED}"
    nginx -t && systemctl reload nginx || warn "Nginx 重载失败，请手动检查 ${NGINX_AVAILABLE}"
  fi
  systemctl restart "${APP_NAME}" || true
  success "已从 ${chosen} 恢复配置并重载服务。"
}

action_configure_turnstile() {
  info "配置 Cloudflare Turnstile 验证密钥（用于启用首页全球延迟与全球 Ping 防滥用验证）"
  echo "  请在 Cloudflare Dashboard -> Turnstile 中创建站点并复制 Site Key 与 Secret Key。"
  echo ""
  local cur_domain cur_hosts site_key secret_key hostnames ni_site ni_secret ni_hosts
  cur_domain="$(current_domain)"
  cur_hosts="$(get_env_value "TURNSTILE_HOSTNAMES" "${cur_domain:-${DEFAULT_DOMAIN}}")"

  read -r -p "请输入 TURNSTILE_SITE_KEY (留空取消): " site_key
  if [[ -z "${site_key}" ]]; then
    info "已取消配置。"
    return 0
  fi
  read -r -s -p "请输入 TURNSTILE_SECRET (输入时不回显): " secret_key
  echo ""
  if [[ -z "${secret_key}" ]]; then
    error "TURNSTILE_SECRET 不能为空。"
    return 1
  fi
  read -r -p "请输入允许域名白名单 TURNSTILE_HOSTNAMES [默认 ${cur_hosts}]: " hostnames
  hostnames="${hostnames:-${cur_hosts}}"

  set_env_value "TURNSTILE_SITE_KEY" "${site_key}"
  set_env_value "TURNSTILE_SECRET" "${secret_key}"
  set_env_value "TURNSTILE_HOSTNAMES" "${hostnames}"

  read -r -p "是否同时配置无感验证组件 (Non-interactive)？[y/N]: " enable_ni
  if [[ "${enable_ni,,}" == "y" ]]; then
    read -r -p "请输入 TURNSTILE_NONINTERACTIVE_SITE_KEY: " ni_site
    read -r -s -p "请输入 TURNSTILE_NONINTERACTIVE_SECRET: " ni_secret
    echo ""
    read -r -p "请输入 TURNSTILE_NONINTERACTIVE_HOSTNAMES [默认 ${hostnames}]: " ni_hosts
    ni_hosts="${ni_hosts:-${hostnames}}"
    if [[ -n "${ni_site}" && -n "${ni_secret}" ]]; then
      set_env_value "TURNSTILE_NONINTERACTIVE_SITE_KEY" "${ni_site}"
      set_env_value "TURNSTILE_NONINTERACTIVE_SECRET" "${ni_secret}"
      set_env_value "TURNSTILE_NONINTERACTIVE_HOSTNAMES" "${ni_hosts}"
    fi
  fi

  if systemctl is-active --quiet "${APP_NAME}" 2>/dev/null; then
    systemctl restart "${APP_NAME}"
    local port
    port="$(current_port)"
    if health_check "${port}" 10; then
      success "Turnstile 验证密钥已保存并重启生效（白名单域名：${hostnames}）。"
    else
      error "服务重启异常，请执行 journalctl -u ${APP_NAME} -n 50 排查。"
      return 1
    fi
  else
    success "Turnstile 验证密钥已写入 ${ENV_FILE}。"
  fi
}

action_uninstall() {
  warn "即将卸载 VynIP（仅删除 VynIP 自身服务、程序与 vynip.conf，绝不影响其他站点和服务）。"
  read -r -p "确认彻底卸载 VynIP？请输入 YES 继续: " confirm
  if [[ "${confirm}" != "YES" ]]; then
    info "已取消卸载。"
    return 0
  fi

  systemctl stop "${APP_NAME}" 2>/dev/null || true
  systemctl disable "${APP_NAME}" 2>/dev/null || true
  rm -f "${SERVICE_FILE}"
  systemctl daemon-reload

  if [[ -L "${NGINX_ENABLED}" || -f "${NGINX_AVAILABLE}" ]]; then
    rm -f "${NGINX_ENABLED}" "${NGINX_AVAILABLE}"
    if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
      systemctl reload nginx || true
    fi
  fi

  rm -rf "${APP_DIR}" "${CONFIG_DIR}"
  rm -f "${CLI_BIN}"
  if id -u "${APP_NAME}" >/dev/null 2>&1; then
    userdel "${APP_NAME}" 2>/dev/null || true
  fi
  success "VynIP 已完整卸载（备份目录 ${BACKUP_DIR} 已保留，如需清理可手动删除）。"
}

show_menu() {
  clear 2>/dev/null || true
  local status_text ver_text port_text dom_text
  if systemctl is-active --quiet "${APP_NAME}" 2>/dev/null; then
    status_text="${GREEN}运行中${NC}"
  elif [[ -f "${SERVICE_FILE}" ]]; then
    status_text="${YELLOW}已停止${NC}"
  else
    status_text="${RED}未安装${NC}"
  fi
  ver_text="未安装"
  [[ -f "${CURRENT_LINK}/.vynip-version" ]] && ver_text="$(cat "${CURRENT_LINK}/.vynip-version")"
  port_text="$(current_port)"
  dom_text="$(current_domain)"

  local turnstile_text
  if [[ -n "$(get_env_value "TURNSTILE_SITE_KEY" "")" && -n "$(get_env_value "TURNSTILE_SECRET" "")" ]]; then
    turnstile_text="${GREEN}已配置${NC}"
  else
    turnstile_text="${YELLOW}未配置${NC}"
  fi

  echo -e "${CYAN}======================================================${NC}"
  echo -e "${BOLD}  VynIP VPS 原生管理脚本${NC}  (${REPO_SLUG})"
  echo -e "${CYAN}======================================================${NC}"
  echo -e "  服务状态：${status_text}    监听端口：${port_text}"
  echo -e "  当前版本：${ver_text}"
  echo -e "  绑定域名：${dom_text:-未配置}    Turnstile：${turnstile_text}"
  echo -e "${CYAN}------------------------------------------------------${NC}"
  echo "   1. 安装 VynIP"
  echo "   2. 启动服务"
  echo "   3. 停止服务"
  echo "   4. 重启服务"
  echo "   5. 查看运行状态"
  echo "   6. 查看运行日志"
  echo "   7. 更新至最新版本"
  echo "   8. 切换指定版本"
  echo "   9. 修改运行端口"
  echo "  10. 配置网站域名"
  echo "  11. 配置 HTTPS 证书"
  echo "  12. 配置 Turnstile 人机验证"
  echo "  13. 备份配置"
  echo "  14. 恢复配置"
  echo "  15. 卸载 VynIP"
  echo "  16. 退出管理脚本"
  echo -e "${CYAN}======================================================${NC}"
}

interactive_loop() {
  while true; do
    show_menu
    read -r -p "请选择操作 [1-16]: " choice
    echo ""
    case "${choice}" in
      1)  action_install || true ;;
      2)  action_start || true ;;
      3)  action_stop || true ;;
      4)  action_restart || true ;;
      5)  action_status || true ;;
      6)  action_logs || true ;;
      7)  action_update || true ;;
      8)  action_switch_version || true ;;
      9)  action_change_port || true ;;
      10) action_configure_domain || true ;;
      11) action_configure_https || true ;;
      12) action_configure_turnstile || true ;;
      13) action_backup || true ;;
      14) action_restore || true ;;
      15) action_uninstall || true ;;
      16) info "已退出 VynIP 管理脚本。"; exit 0 ;;
      *)  warn "无效选项，请输入 1 到 16 之间的数字。" ;;
    esac
    echo ""
    read -r -p "按回车键返回主菜单..." _
  done
}

main() {
  require_root
  acquire_lock

  case "${1:-}" in
    "")        interactive_loop ;;
    install)   action_install ;;
    start)     action_start ;;
    stop)      action_stop ;;
    restart)   action_restart ;;
    status)    action_status ;;
    logs)      action_logs ;;
    update)    action_update ;;
    turnstile) action_configure_turnstile ;;
    uninstall) action_uninstall ;;
    *)
      echo "用法: $0 [install|start|stop|restart|status|logs|update|turnstile|uninstall]"
      exit 1
      ;;
  esac
}

main "$@"
