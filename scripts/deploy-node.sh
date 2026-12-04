#!/usr/bin/env bash
# Сборка и (пере)запуск bootstrap-ноды VOID.
#
#   ./scripts/deploy-node.sh              # собрать release и перезапустить
#   ./scripts/deploy-node.sh --no-build   # перезапустить текущим бинарником
#
# Что делает:
#   1) cargo build --release в каталоге ноды;
#   2) останавливает уже запущенный экземпляр — systemd-юнит, если он есть,
#      иначе любые процессы по имени бинарника (включая ручной nohup из
#      другого каталога). Процесс ловит SIGINT, поэтому сначала SIGINT;
#   3) стартует ноду: systemctl, если юнит включён, иначе nohup из каталога
#      данных; лог предыдущего запуска сохраняется как node.log.1.
#
# Переменные окружения:
#   NODE_BIN      бинарник (по умолчанию target/release/void-bootstrap-node)
#   DATA_DIR      каталог данных (bootstrap_peer.key, onion.key, relay_mailbox.bin);
#                 по умолчанию ищется в /opt/void-bootstrap-node/data и /var/lib/void-node
#   RUST_LOG      по умолчанию debug — иначе prekey/mailbox события не видны
#   CARGO_OFFLINE 1 — сборка с --offline
#   STOP_TIMEOUT  секунд на остановку (по умолчанию 15)
#   USE_SYSTEMD   auto|1|0 (по умолчанию auto — если юнит void-bootstrap-node активен)
#   INSTALL_BIN   1 — при systemd заменить бинарник по ExecStart (с .bak)

set -euo pipefail

BUILD=1
for arg in "$@"; do
    case "$arg" in
        --no-build) BUILD=0 ;;
        -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
        *) echo "неизвестный аргумент: $arg" >&2; exit 2 ;;
    esac
done

NODE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="${NODE_BIN:-$NODE_DIR/target/release/void-bootstrap-node}"
NODE_NAME="$(basename "$NODE_BIN")"
RUST_LOG="${RUST_LOG:-debug}"
STOP_TIMEOUT="${STOP_TIMEOUT:-15}"
USE_SYSTEMD="${USE_SYSTEMD:-auto}"
UNIT="void-bootstrap-node.service"

log() { printf '\033[1;36m[deploy]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[deploy]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[deploy] %s\033[0m\n' "$*" >&2; exit 1; }

# ─── Каталог данных ──────────────────────────────────────────────────────────
detect_data_dir() {
    for d in /opt/void-bootstrap-node/data /var/lib/void-node; do
        if [ -f "$d/bootstrap_peer.key" ] || [ -f "$d/onion.key" ]; then
            echo "$d"; return 0
        fi
    done
    return 1
}
DATA_DIR="${DATA_DIR:-$(detect_data_dir || true)}"
[ -n "$DATA_DIR" ] || die "каталог данных не найден; укажите DATA_DIR=/путь (там bootstrap_peer.key/onion.key)"
[ -d "$DATA_DIR" ] || die "нет каталога данных $DATA_DIR"
LOG_FILE="$DATA_DIR/node.log"

# Нода молча генерирует новую identity, если файла нет, — и тогда у неё
# другой PeerId, к которому клиенты подключиться не могут.
if [ ! -f "$DATA_DIR/bootstrap_peer.key" ] && [ "${ALLOW_NEW_IDENTITY:-0}" != "1" ]; then
    die "нет $DATA_DIR/bootstrap_peer.key — нода поднялась бы с НОВЫМ PeerId.
     Проверьте DATA_DIR (ключ лежит там, где нода работала раньше:
     /opt/void-bootstrap-node/data или /var/lib/void-node).
     Осознанно: ALLOW_NEW_IDENTITY=1"
fi

# ─── systemd ─────────────────────────────────────────────────────────────────
systemd_usable() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || return 1
    systemctl cat "$UNIT" >/dev/null 2>&1
}
case "$USE_SYSTEMD" in
    auto)
        if systemd_usable && systemctl is-active --quiet "$UNIT"; then
            SYSTEMD=1
        else
            SYSTEMD=0
        fi
        ;;
    1) systemd_usable || die "юнит $UNIT не найден"; SYSTEMD=1 ;;
    0) SYSTEMD=0 ;;
    *) die "USE_SYSTEMD: ожидается auto|1|0" ;;
esac

# ─── 1. Сборка ───────────────────────────────────────────────────────────────
if [ "$BUILD" = "1" ]; then
    log "сборка: cargo build --release ($NODE_DIR)"
    BUILD_ARGS=(build --release)
    [ "${CARGO_OFFLINE:-0}" = "1" ] && BUILD_ARGS+=(--offline)
    ( cd "$NODE_DIR" && cargo "${BUILD_ARGS[@]}" ) || die "сборка не удалась"
fi
[ -x "$NODE_BIN" ] || die "бинарник не найден: $NODE_BIN"

# Юнит запускает свой путь (/usr/bin/...), а не target/release — без замены
# файла рестарт поднял бы старый бинарник.
if [ "$SYSTEMD" = "1" ]; then
    EXEC_START="$(systemctl show -p ExecStart --value "$UNIT" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n1)"
    if [ -n "$EXEC_START" ] && [ "$EXEC_START" != "$NODE_BIN" ]; then
        if [ "${INSTALL_BIN:-0}" = "1" ]; then
            log "заменяю $EXEC_START (бэкап: $EXEC_START.bak)"
            [ -f "$EXEC_START" ] && cp -f "$EXEC_START" "$EXEC_START.bak" || true
            install -m 0755 "$NODE_BIN" "$EXEC_START"
        else
            warn "юнит запускает $EXEC_START, а собран $NODE_BIN — рестарт поднимет СТАРЫЙ бинарник (INSTALL_BIN=1, чтобы заменить)"
        fi
    fi
fi

# ─── 2. Остановка ────────────────────────────────────────────────────────────
# Матчим по /proc/*/cmdline: экземпляр мог быть запущен вручную из любого
# каталога (например из /root/bootstrap_node/target/release).
find_running() {
    local dir pid cmd
    for dir in /proc/[0-9]*; do
        pid="${dir#/proc/}"
        [ "$pid" = "$$" ] && continue
        [ "$pid" = "$PPID" ] && continue
        cmd="$(tr '\0' ' ' <"$dir/cmdline" 2>/dev/null || true)"
        case "$cmd" in
            *deploy-node.sh*) continue ;;
            *"$NODE_NAME"*) echo "$pid" ;;
        esac
    done
}

if [ "$SYSTEMD" = "1" ]; then
    log "systemctl stop $UNIT"
    systemctl stop "$UNIT" || true
else
    PIDS="$(find_running | tr '\n' ' ' | sed 's/ *$//')"
    if [ -n "$PIDS" ]; then
        log "останавливаю запущенные экземпляры: $PIDS"
        # Нода ловит SIGINT (tokio ctrl_c), по SIGTERM может не выйти.
        kill -INT $PIDS 2>/dev/null || true
        deadline=$(( $(date +%s) + STOP_TIMEOUT ))
        while [ -n "$(find_running)" ] && [ "$(date +%s)" -lt "$deadline" ]; do
            sleep 0.3
        done
        LEFT="$(find_running)"
        if [ -n "$LEFT" ]; then
            log "не вышли за ${STOP_TIMEOUT}s — SIGTERM: $(echo $LEFT)"
            kill -TERM $LEFT 2>/dev/null || true
            sleep 3
            LEFT="$(find_running)"
            if [ -n "$LEFT" ]; then
                warn "живы после SIGTERM — SIGKILL: $(echo $LEFT)"
                kill -KILL $LEFT 2>/dev/null || true
                sleep 1
            fi
        fi
    else
        log "запущенных экземпляров нет"
    fi
fi

# ─── 3. Запуск ───────────────────────────────────────────────────────────────
if [ "$SYSTEMD" = "1" ]; then
    log "systemctl start $UNIT"
    systemctl start "$UNIT" || {
        journalctl -u "$UNIT" -n 40 --no-pager || true
        die "нода не стартовала"
    }
    sleep 3
    systemctl is-active --quiet "$UNIT" || {
        journalctl -u "$UNIT" -n 40 --no-pager || true
        die "юнит не active"
    }
    log "запущена через systemd: $(systemctl show -p MainPID --value "$UNIT")"
    echo "--- journalctl -u $UNIT ---"
    journalctl -u "$UNIT" -n 20 --no-pager || true
else
    [ -f "$LOG_FILE" ] && mv -f "$LOG_FILE" "$LOG_FILE.1"
    log "старт: $NODE_BIN (cwd $DATA_DIR, RUST_LOG=$RUST_LOG)"
    ( cd "$DATA_DIR" && RUST_LOG="$RUST_LOG" setsid nohup "$NODE_BIN" >>"$LOG_FILE" 2>&1 & echo $! >"$DATA_DIR/node.pid" )
    NEW_PID="$(cat "$DATA_DIR/node.pid")"
    sleep 3
    if ! kill -0 "$NEW_PID" 2>/dev/null; then
        echo "--- $LOG_FILE (хвост) ---"
        tail -n 40 "$LOG_FILE" || true
        die "нода упала при старте"
    fi
    log "запущена, pid $NEW_PID, лог $LOG_FILE"
fi

# ─── 4. Проверка ─────────────────────────────────────────────────────────────
if [ "$SYSTEMD" = "1" ]; then
    START_LOG="$(journalctl -u "$UNIT" -n 200 --no-pager 2>/dev/null || true)"
else
    START_LOG="$(tail -n 200 "$LOG_FILE" 2>/dev/null || true)"
fi

PEER_ID="$(printf '%s\n' "$START_LOG" | grep -oE '12D3Koo[A-Za-z0-9]+' | head -n1)"
EXPECTED_PEER_ID="${EXPECTED_PEER_ID:-12D3KooWCAH8ykDMThNRRVLAM6LnuVrJeoZrQADzHC2x6ddhZxyG}"
if [ -z "$PEER_ID" ]; then
    warn "PeerId в логе не найден — нода может быть ещё не готова"
elif [ "$PEER_ID" = "$EXPECTED_PEER_ID" ]; then
    log "PeerId $PEER_ID — совпадает с ожидаемым"
else
    warn "PeerId $PEER_ID ≠ ожидаемый $EXPECTED_PEER_ID — клиенты к такой ноде не подключатся (не тот DATA_DIR/ключ?)"
fi

if command -v ss >/dev/null 2>&1; then
    for p in "${LISTEN_PORT:-4001}" "${SEED_PORT:-4010}"; do
        if ss -ltn 2>/dev/null | grep -qE "[:.]$p[[:space:]]"; then
            log "порт $p слушается"
        else
            warn "порт $p НЕ слушается"
        fi
    done
fi

echo "--- стартовые строки ---"
printf '%s\n' "$START_LOG" | grep -Ei "peer ?id|listen|seed|prekey|error|warn" | tail -n 20 || true
