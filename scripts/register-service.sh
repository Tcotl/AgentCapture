#!/usr/bin/env bash
# Register AgentCapture as a systemd service. Sourced by scripts/install.sh;
# also runnable on its own against an existing native installation:
#
#   scripts/register-service.sh [--dir /opt/AgentCapture] [--print]
#
#   run as root       system unit (/etc/systemd/system/agentcapture.service),
#                     service under a dedicated system account
#   run as a user     user unit (~/.config/systemd/user/agentcapture.service),
#                     service as that user
#   --print           only write the unit that would be installed to stdout
#
# The service needs nothing but its own account: it cannot gain privileges,
# sees a read-only system, gets a private tmp dir, and writes only under
# <dir>/data. Code and virtualenv stay owned by whoever installed them.

AC_SERVICE_USER=""    # empty: the service runs as root (account could not be made)
AC_PRINT_ONLY=0

ac_service_prepare_user() {
  # <install dir>: create the service account and hand it the data directory
  # and read access to .env. A no-op when not run as root.
  local dir="$1" nologin
  AC_SERVICE_USER=""
  [ "$(id -u)" = "0" ] || return 0
  if id agentcapture >/dev/null 2>&1; then
    AC_SERVICE_USER="agentcapture"
  else
    nologin="$(command -v nologin || command -v /usr/sbin/nologin || command -v /sbin/nologin || command -v false)"
    if useradd --system --home-dir "$dir/data/home" --no-create-home --shell "$nologin" agentcapture 2>/dev/null; then
      AC_SERVICE_USER="agentcapture"
    else
      echo "[warn] 无法创建系统账号 agentcapture，服务将以 root 运行" >&2
      return 0
    fi
  fi
  mkdir -p "$dir/data" "$dir/data/home"
  chown "$AC_SERVICE_USER:" "$dir/data" "$dir/data/home"
  chmod 750 "$dir/data" "$dir/data/home"
  if [ -f "$dir/.env" ]; then
    # the application reads .env itself; only the service account may read it
    chown "root:$AC_SERVICE_USER" "$dir/.env"
    chmod 640 "$dir/.env"
  fi
}

ac_service_unit() {
  # <install dir> <system|user> <service user or empty>: the unit, on stdout
  local dir="$1" kind="$2" user="$3"
  local user_line="" capabilities="" protect_home="true" wanted="multi-user.target"
  case "$dir" in
    /home/*|/root/*|/run/user/*) protect_home="false" ;;   # the installation lives there
  esac
  if [ "$kind" = "system" ]; then
    [ -n "$user" ] && user_line="User=$user"
    # optional low ports (guard mode on 80/443); nothing else is ever needed
    capabilities="AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
  else
    wanted="default.target"
  fi
  cat <<UNIT
[Unit]
Description=AgentCapture Honeypot Platform
After=network-online.target
Wants=network-online.target

[Service]
$user_line
WorkingDirectory=$dir
EnvironmentFile=$dir/.env
Environment=PYTHONUNBUFFERED=1
Environment=HOME=$dir/data/home
# host and port come from .env: the shell applies the defaults, systemd cannot
ExecStart=/bin/sh -c 'exec "$dir/.venv/bin/uvicorn" app.main:app --host "\${HOST:-0.0.0.0}" --port "\${PORT:-4877}"'
Restart=always
RestartSec=3
TimeoutStopSec=20
UMask=0027

# The service runs as its own account and cannot acquire privileges. It sees
# system directories read-only, a private tmp and no devices, and may only
# use the network and local sockets. MemoryDenyWriteExecute is left out on
# purpose: the Python runtime and the headless browser used for site cloning
# need executable memory.
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=$protect_home
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
$capabilities

[Install]
WantedBy=$wanted
UNIT
}

ac_service_register() {
  # <install dir>: install the unit for the invoking user and start it.
  local dir="$1" unit
  if [ "$(id -u)" = "0" ]; then
    ac_service_prepare_user "$dir"
    if [ "$AC_PRINT_ONLY" = "1" ]; then
      ac_service_unit "$dir" system "$AC_SERVICE_USER"
      return 0
    fi
    unit="${AC_SYSTEM_UNIT_PATH:-/etc/systemd/system/agentcapture.service}"
    ac_service_unit "$dir" system "$AC_SERVICE_USER" > "$unit" || return 1
    systemctl daemon-reload || return 1
    systemctl enable --now agentcapture || return 1
    echo "[agentcapture] 服务已启动（以 ${AC_SERVICE_USER:-root} 运行）：systemctl status agentcapture"
  else
    unit="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/agentcapture.service"
    if [ "$AC_PRINT_ONLY" = "1" ]; then
      ac_service_unit "$dir" user ""
      return 0
    fi
    systemctl --user show-environment >/dev/null 2>&1 || {
      echo "[agentcapture] 当前会话没有 systemd 用户实例，改用前台运行" >&2
      return 1
    }
    mkdir -p "$(dirname "$unit")" || return 1
    ac_service_unit "$dir" user "" > "$unit" || return 1
    systemctl --user daemon-reload || return 1
    systemctl --user enable --now agentcapture || return 1
    echo "[agentcapture] 用户服务已启动：systemctl --user status agentcapture"
    echo "[agentcapture] 退出登录后用户服务会停止；需要常驻请执行：loginctl enable-linger \"\$USER\""
  fi
  return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  DIR=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --dir) DIR="${2:-}"; shift 2 ;;
      --print) AC_PRINT_ONLY=1; shift ;;
      *) echo "用法：$0 [--dir <安装目录>] [--print]" >&2; exit 2 ;;
    esac
  done
  if [ -z "$DIR" ] || [ ! -f "$DIR/.venv/bin/uvicorn" ]; then
    echo "[err] 找不到安装目录（需包含 .venv）。用法：scripts/register-service.sh --dir /opt/AgentCapture" >&2
    exit 1
  fi
  cd "$DIR"
  if ac_service_register "$DIR"; then
    # --print goes to whatever reads stdout: nothing else is added there
    [ "$AC_PRINT_ONLY" = "1" ] || echo "[ok] 完成"
  else
    echo "[err] systemd 注册失败（见上方信息）" >&2
    exit 1
  fi
fi
