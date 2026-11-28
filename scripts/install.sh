#!/usr/bin/env bash
# ============================================================================
# AgentCapture 一键网络部署脚本
#
#   curl -fsSL https://raw.githubusercontent.com/Tcotl/AgentCapture/main/scripts/install.sh | bash
#
# 跨系统 / 跨架构：自动识别 Linux (x86_64/aarch64) 与 macOS (Apple Silicon/Intel)，
# 自动选择部署路径：
#   1) Docker 路径  — 宿主机已有 Docker 时优先（docker compose 构建启动）
#   2) 原生路径     — Python 3.11+ venv + uvicorn（Linux 自动注册 systemd 服务；root 安装时
#                      以专用系统账号 agentcapture 运行，普通用户安装则注册为用户服务）
#
# 可选参数（放在 `bash` 后使用，例如：curl -fsSL ... | bash -s -- --docker --port 8080）：
#   --docker            强制使用 Docker 路径
#   --native            强制使用原生路径
#   --dir <目录>        安装目录（默认 /opt/AgentCapture，原生路径 macOS 默认 ~/AgentCapture）
#   --port <端口>       管理面端口（默认 4877；蜜罐面固定 48777）
#   --admin-password <密码>   覆盖默认管理员口令（不填则自动生成强口令）
#   --tag <tag>         使用指定发布标签源码（默认 main 分支）
#   --no-start          只安装不启动
#   --dry-run           只打印将执行的动作
# ============================================================================
set -eu

REPO="Tcotl/AgentCapture"
BRANCH="main"
INSTALL_DIR=""
PORT="4877"
ADMIN_PASSWORD=""
MODE=""          # docker | native | 空=自动
NO_START=0
DRY_RUN=0
TAG=""
CARRY_DIR=""    # uploads taken out of a container of an earlier release (Docker path)

log()  { printf '\033[1;34m[agentcapture]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[err]\033[0m %s\n' "$*"; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --docker) MODE="docker" ;;
    --native) MODE="native" ;;
    --dir) INSTALL_DIR="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --admin-password) ADMIN_PASSWORD="$2"; shift ;;
    --tag) TAG="$2"; shift ;;
    --no-start) NO_START=1 ;;
    --dry-run) DRY_RUN=1 ;;
    *) err "未知参数：$1（支持 --docker --native --dir --port --admin-password --tag --no-start --dry-run）" ;;
  esac
  shift
done

run() {
  if [ "$DRY_RUN" = "1" ]; then log "[dry-run] $*"; else "$@"; fi
}

# ---------------------------------------------------------------------------
# 环境识别
# ---------------------------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux) OS_NAME="linux" ;;
  Darwin) OS_NAME="darwin" ;;
  *) err "不支持的操作系统：${OS}（支持 Linux / macOS）" ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH_NAME="amd64" ;;
  aarch64|arm64) ARCH_NAME="arm64" ;;
  *) err "不支持的架构：${ARCH}（支持 x86_64 / aarch64）" ;;
esac
log "环境识别：$OS_NAME / $ARCH_NAME"

need_cmd() { command -v "$1" >/dev/null 2>&1; }

if [ -z "$INSTALL_DIR" ]; then
  if [ "$OS_NAME" = "darwin" ] || [ "$(id -u)" != "0" ]; then INSTALL_DIR="$HOME/AgentCapture"; else INSTALL_DIR="/opt/AgentCapture"; fi
fi

# Docker 可用性
DOCKER_OK=0
if need_cmd docker; then
  if docker info >/dev/null 2>&1; then DOCKER_OK=1; else warn "Docker 已安装但守护进程不可用"; fi
fi

# 自动选择路径：有可用 Docker → docker，否则原生
if [ -z "$MODE" ]; then
  if [ "$DOCKER_OK" = "1" ]; then MODE="docker"; else MODE="native"; fi
fi
if [ "$MODE" = "docker" ] && [ "$DOCKER_OK" != "1" ]; then
  warn "Docker 不可用，回退到原生路径"; MODE="native"
fi

# ---------------------------------------------------------------------------
# 依赖准备
# ---------------------------------------------------------------------------
if ! need_cmd curl && ! need_cmd wget; then err "需要 curl 或 wget 下载源码"; fi
fetch() {
  if need_cmd curl; then curl -fsSL "$1"; else wget -qO- "$1"; fi
}
fetch_file() {
  if need_cmd curl; then curl -fsSL "$1" -o "$2"; else wget -qO "$2" "$1"; fi
}

if [ "$MODE" = "docker" ]; then
  need_cmd docker || err "Docker 路径需要 docker 命令"
  if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose";
  elif need_cmd docker-compose; then COMPOSE="docker-compose";
  else err "缺少 Docker Compose（请安装 compose 插件）"; fi
else
  PY=""
  for c in python3.12 python3.11 python3; do
    if need_cmd "$c"; then
      v=$("$c" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo 0)
      case "$v" in
        3.11|3.12|3.13|3.14) PY="$c"; break ;;
      esac
    fi
  done
  [ -n "$PY" ] || err "原生路径需要 Python 3.11+（未找到可用的 python3.11/3.12/3.13）。请安装后重试，或改用 --docker"
  ok "使用 Python：$PY ($v)"
  need_cmd openssl || warn "缺少 openssl（SECRET_KEY 将使用 python secrets 生成）"
fi

# ---------------------------------------------------------------------------
# 源码获取（优先发布标签 tar，其次 main 分支）
# ---------------------------------------------------------------------------
SRC_URL="https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"
[ -n "$TAG" ] && SRC_URL="https://github.com/$REPO/archive/refs/tags/$TAG.tar.gz"
log "获取源码：$SRC_URL"

if [ "$DRY_RUN" = "1" ]; then
  log "[dry-run] 下载并解压到 ${INSTALL_DIR}（模式：${MODE}，端口：${PORT}）"
  log "[dry-run] 完成后访问 http://<本机>:$PORT/agentcapture/（登录）与 :48777（蜜罐面）"
  exit 0
fi

TMP=$(mktemp -d)
cleanup() {
  rm -rf "$TMP"
  # non-empty: the hand-over to the new container did not happen
  [ -z "${CARRY_DIR}" ] || warn "从旧容器取出的上传文件保留在 ${CARRY_DIR}（可手动 docker cp 进容器的 /data/ 下）"
}
trap cleanup EXIT
fetch_file "$SRC_URL" "$TMP/src.tar.gz"
mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP/src.tar.gz" -C "$TMP"
# tar 顶层目录形如 AgentCapture-main / AgentCapture-<tag>
mkdir -p "$TMP/root"
cp -R "$TMP"/AgentCapture-*/. "$TMP/root"/
mkdir -p "$INSTALL_DIR"
cp -R "$TMP/root"/. "$INSTALL_DIR"/
ok "源码就绪：$INSTALL_DIR"

# ---------------------------------------------------------------------------
# 公共配置：SECRET_KEY / 管理员口令
# ---------------------------------------------------------------------------
PYX="${PY:-python3}"
gen_secret() {
  # never falls back to a guessable value: no generator -> stop
  if need_cmd openssl; then openssl rand -hex 32
  elif need_cmd "$PYX"; then "$PYX" -c 'import secrets;print(secrets.token_hex(32))'
  else err "缺少 openssl 与 python3，无法生成随机 SECRET_KEY；请安装其一后重试"; fi
}
gen_password() {
  if need_cmd openssl; then openssl rand -base64 15 | tr -d '/+=' | cut -c1-13; echo '!'
  elif need_cmd "$PYX"; then "$PYX" -c 'import secrets;print(secrets.token_urlsafe(12))'
  else err "缺少 openssl 与 python3，无法生成随机管理员口令；请安装其一后重试"; fi
}
SECRET_KEY="$(gen_secret)"
[ -n "$ADMIN_PASSWORD" ] || ADMIN_PASSWORD="$(gen_password)"

write_env() {
  # APP_ENV=production: an installed system is not a development setup — the
  # root path stays silent and shipped defaults are refused
  cat > "$1/.env" <<ENV
APP_ENV=production
SECRET_KEY=$SECRET_KEY
BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PASSWORD
PORT=$PORT
ENV
  chmod 600 "$1/.env"
}

# ---------------------------------------------------------------------------
# 路径 1：Docker Compose
# ---------------------------------------------------------------------------
if [ "$MODE" = "docker" ]; then
  write_env "$INSTALL_DIR"
  printf 'HOST_PORT=%s\n' "$PORT" >> "$INSTALL_DIR/.env"
  log "Docker Compose 构建并启动…"
  # A container of an earlier release keeps uploaded templates inside itself;
  # move them onto the data volume before the container is replaced.
  # shellcheck source=carry_uploads.sh
  source "$INSTALL_DIR/scripts/carry_uploads.sh"
  CONTAINER="agent-capture-honeypot"
  CARRY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agentcapture-carry.XXXXXX")"
  uploads_carry_out "$CARRY_DIR" "$CONTAINER" docker
  if [ -z "$(ls -A "$CARRY_DIR" 2>/dev/null)" ]; then
    rm -rf "$CARRY_DIR"; CARRY_DIR=""
  fi
  run sh -c "cd '$INSTALL_DIR' && $COMPOSE --env-file .env up -d --build"
  if [ -n "$CARRY_DIR" ] && uploads_carry_in "$CARRY_DIR" "$CONTAINER" docker; then
    CARRY_DIR=""
    ok "旧容器内的上传文件已迁入数据卷 /data"
  fi
  ok "部署完成。访问 http://<本机>:$PORT/agentcapture/"
  ok "管理员口令保存在 $INSTALL_DIR/.env 的 BOOTSTRAP_ADMIN_PASSWORD（不在此打印；首次登录将要求修改）"
  [ "$NO_START" = "0" ] || warn "--no-start 与 Docker 路径互斥，容器已启动"
  exit 0
fi

# ---------------------------------------------------------------------------
# 路径 2：原生 venv + uvicorn
# ---------------------------------------------------------------------------
log "创建虚拟环境并安装依赖（按 requirements.lock 锁定版本，校验哈希）…"
run sh -c "cd '$INSTALL_DIR' && '$PY' -m venv .venv && .venv/bin/pip install -q -r requirements.lock"
write_env "$INSTALL_DIR"

start_in_foreground() {
  if [ "$NO_START" = "1" ]; then
    ok "--no-start：跳过启动（手动启动：cd ${INSTALL_DIR} && .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port ${PORT}）"
  else
    log "前台启动（macOS / 无 systemd）：Ctrl+C 停止"
    run sh -c "cd '$INSTALL_DIR' && .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port $PORT"
  fi
}

if [ "$OS_NAME" = "linux" ] && [ -d /etc/systemd/system ]; then
  # shellcheck source=register-service.sh
  source "$INSTALL_DIR/scripts/register-service.sh"
  if [ "$(id -u)" = "0" ]; then
    log "准备服务账号 agentcapture 与数据目录…"
    ac_service_prepare_user "$INSTALL_DIR"
    [ -n "$AC_SERVICE_USER" ] && ok "服务将以 $AC_SERVICE_USER 运行（代码与虚拟环境归 root，仅 data/ 可写）"
  fi
  if [ "$NO_START" = "0" ]; then
    log "注册 systemd 服务 agentcapture.service…"
    if ac_service_register "$INSTALL_DIR"; then
      :
    else
      warn "systemd 注册失败，改为前台运行"
      start_in_foreground
    fi
  else
    ok "--no-start：服务未启动。手动注册：$INSTALL_DIR/scripts/register-service.sh --dir $INSTALL_DIR"
  fi
else
  start_in_foreground
fi

ok "部署完成。访问 http://<本机>:$PORT/agentcapture/"
ok "管理员口令保存在 $INSTALL_DIR/.env 的 BOOTSTRAP_ADMIN_PASSWORD（不在此打印；首次登录将要求修改）"
ok "蜜罐面（48777）随服务自动启动；端口服务蜜罐可在控制台逐项开启"
ok "可选功能（站点克隆 / Metasploit / PostgreSQL / GeoIP）：cd $INSTALL_DIR && .venv/bin/pip install -r requirements-full.lock"
