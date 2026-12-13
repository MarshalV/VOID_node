#!/usr/bin/env bash
# Сборка и (пере)запуск bootstrap-ноды VOID.
#
#   ./scripts/deploy-node.sh                           # интерактивная настройка, сборка и запуск
#   ./scripts/deploy-node.sh --init                    # первичное развёртывание на новом сервере
#   ./scripts/deploy-node.sh --no-build                # без пересборки
#   ./scripts/deploy-node.sh --isolated                # изолированная сеть (без вопроса)
#   ./scripts/deploy-node.sh --join 198.51.100.10:4010 # присоединиться к сети (без вопроса)
#   ./scripts/deploy-node.sh --lang ru                 # язык сообщений ноды (en|ru|ch|fr)
#
# Что делает:
#   1) запрашивает язык и режим сети (изолированная сеть или подключение к IP[:port]
#      другой VOID-ноды), аналогично прямому запуску бинарника, если параметры не
#      переданы флагами или переменными окружения;
#   2) cargo build --release в каталоге ноды (если не задан --no-build);
#   3) останавливает уже запущенный экземпляр — systemd-юнит, если он есть,
#      иначе любые процессы по имени бинарника (включая ручной nohup из
#      другого каталога). Процесс ловит SIGINT, поэтому сначала SIGINT;
#   4) стартует ноду: systemctl, если юнит включён (обновляя VOID_JOIN_SEED/VOID_LANG
#      в EnvironmentFile юнита), иначе nohup из каталога данных; лог предыдущего
#      запуска сохраняется как node.log.1.
#
# Переменные окружения:
#   NODE_BIN        бинарник (по умолчанию target/release/void-bootstrap-node)
#   DATA_DIR        каталог данных (bootstrap_peer.key, onion.key, relay_mailbox.bin);
#                   по умолчанию ищется в /opt/void-bootstrap-node/data и /var/lib/void-node
#   VOID_JOIN_SEED  адрес IP[:port] другой VOID-ноды для подключения к сети,
#                   либо пусто / "isolated" для изолированной сети (псевдоним: JOIN_SEED)
#   VOID_LANG       язык сообщений ноды: en, ru, ch, fr (иначе void.lang / запрос)
#   RUST_LOG        по умолчанию debug — иначе prekey/mailbox события не видны
#   CARGO_OFFLINE   1 — сборка с --offline
#   STOP_TIMEOUT    секунд на остановку (по умолчанию 15)
#   USE_SYSTEMD     auto|1|0 (по умолчанию auto — если юнит void-bootstrap-node активен)
#   INSTALL_BIN     1 — при systemd заменить бинарник по ExecStart (с .bak)

set -euo pipefail

BUILD=1
JOIN_SET=0
if [ "${VOID_JOIN_SEED+x}" = "x" ]; then
    JOIN_SET=1
    JOIN_SEED="$VOID_JOIN_SEED"
elif [ "${JOIN_SEED+x}" = "x" ]; then
    JOIN_SET=1
else
    JOIN_SEED=""
fi
LANG_ARG="${VOID_LANG:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --init)
            ALLOW_NEW_IDENTITY=1
            ;;
        --no-build) BUILD=0 ;;
        --isolated)
            JOIN_SET=1
            JOIN_SEED=""
            ;;
        --join)
            [ $# -ge 2 ] || { echo "для --join нужен адрес IP[:port]" >&2; exit 2; }
            shift
            JOIN_SET=1
            JOIN_SEED="$1"
            ;;
        --join=*)
            JOIN_SET=1
            JOIN_SEED="${1#--join=}"
            ;;
        --lang)
            [ $# -ge 2 ] || { echo "для --lang нужен код: en|ru|ch|fr" >&2; exit 2; }
            shift
            LANG_ARG="$1"
            ;;
        --lang=*)
            LANG_ARG="${1#--lang=}"
            ;;
        -h|--help) sed -n '2,/^$/p' "$0"; exit 0 ;;
        *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
    esac
    shift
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
trim() {
    printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

detect_data_dir() {
    for d in /opt/void-bootstrap-node/data /var/lib/void-node; do
        if [ -f "$d/bootstrap_peer.key" ] || [ -f "$d/onion.key" ]; then
            echo "$d"; return 0
        fi
    done
    return 1
}
DATA_DIR="${DATA_DIR:-$(detect_data_dir || true)}"
NEW_IDENTITY=0
if [ -z "$DATA_DIR" ]; then
    if [ "${ALLOW_NEW_IDENTITY:-0}" = "1" ]; then
        DATA_DIR="/var/lib/void-node"
    elif [ -t 0 ]; then
        warn "каталог данных (bootstrap_peer.key/onion.key) не найден в /opt/void-bootstrap-node/data и /var/lib/void-node."
        echo "Если это новый сервер — можно создать каталог и сгенерировать новую identity (PeerId)."
        printf 'Путь к каталогу данных [Enter = /var/lib/void-node, n = отмена]: '
        IFS= read -r init_dir || init_dir=""
        init_dir="$(trim "$init_dir")"
        case "$(printf '%s' "$init_dir" | tr '[:upper:]' '[:lower:]')" in
            n|no|нет)
                die "отменено; укажите существующий DATA_DIR=/путь"
                ;;
            "")
                DATA_DIR="/var/lib/void-node"
                ALLOW_NEW_IDENTITY=1
                ;;
            *)
                DATA_DIR="$init_dir"
                ALLOW_NEW_IDENTITY=1
                ;;
        esac
    else
        die "каталог данных не найден; для нового сервера используйте --init или DATA_DIR=/var/lib/void-node ALLOW_NEW_IDENTITY=1"
    fi
fi

if [ ! -d "$DATA_DIR" ]; then
    if [ "${ALLOW_NEW_IDENTITY:-0}" = "1" ]; then
        mkdir -p "$DATA_DIR" || die "не удалось создать каталог данных $DATA_DIR"
        log "создан каталог данных: $DATA_DIR"
    else
        die "нет каталога данных $DATA_DIR (для нового сервера используйте --init или ALLOW_NEW_IDENTITY=1)"
    fi
fi
LOG_FILE="$DATA_DIR/node.log"

# Нода молча генерирует новую identity, если файла нет, — и тогда у неё
# другой PeerId, к которому клиенты подключиться не могут.
if [ ! -f "$DATA_DIR/bootstrap_peer.key" ]; then
    if [ "${ALLOW_NEW_IDENTITY:-0}" = "1" ]; then
        NEW_IDENTITY=1
        log "первый запуск в $DATA_DIR — будет сгенерирована новая identity (PeerId)"
    else
        die "нет $DATA_DIR/bootstrap_peer.key — нода поднялась бы с НОВЫМ PeerId.
     Проверьте DATA_DIR (ключ лежит там, где нода работала раньше:
     /opt/void-bootstrap-node/data или /var/lib/void-node).
     Для нового сервера: --init или ALLOW_NEW_IDENTITY=1"
    fi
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

# ─── Интерактивная настройка (как при прямом запуске ноды) ───────────────────
normalize_lang() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        en|eng|english) echo "en" ;;
        ru|rus|russian) echo "ru" ;;
        ch|zh|cn|chinese) echo "ch" ;;
        fr|fra|french) echo "fr" ;;
        *) return 1 ;;
    esac
}

normalize_join_seed() {
    local v
    v="$(trim "$1")"
    case "$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" in
        ""|isolated|none) echo "" ;;
        *) echo "$v" ;;
    esac
}

SEED_PORT_EFF="${SEED_PORT:-4010}"
SAVED_LANG=""
if [ -f "$DATA_DIR/void.lang" ]; then
    SAVED_LANG="$(normalize_lang "$(trim "$(cat "$DATA_DIR/void.lang" 2>/dev/null || true)")" || true)"
fi

if [ -n "$LANG_ARG" ]; then
    VOID_LANG="$(normalize_lang "$LANG_ARG")" || die "неизвестный язык: $LANG_ARG (используйте: en / ru / ch / fr)"
    printf '%s' "$VOID_LANG" >"$DATA_DIR/void.lang" 2>/dev/null || true
elif [ -t 0 ]; then
    DEFAULT_LANG="${SAVED_LANG:-ru}"
    while true; do
        printf 'Language / Язык / 语言 / Langue  [en / ru / ch / fr]  (Enter = %s): ' "$DEFAULT_LANG"
        IFS= read -r raw_lang || raw_lang=""
        raw_lang="$(trim "$raw_lang")"
        if [ -z "$raw_lang" ]; then
            VOID_LANG="$DEFAULT_LANG"
            break
        fi
        if VOID_LANG="$(normalize_lang "$raw_lang")"; then
            break
        fi
        echo "Неизвестный язык. Используйте: en / ru / ch / fr"
    done
    printf '%s' "$VOID_LANG" >"$DATA_DIR/void.lang" 2>/dev/null || true
else
    VOID_LANG="${SAVED_LANG:-ru}"
fi

if [ "$JOIN_SET" = "0" ]; then
    if [ -t 0 ]; then
        echo
        echo "Режим сети:"
        echo "  1) Изолированная сеть (никого не запрашиваем; другие ноды смогут подключаться к нам)"
        echo "  2) Присоединиться к существующей сети (подключиться к другой VOID-ноде)"
        printf 'Введите IP[:port] другой VOID-ноды (или 1 / Enter — изолированная сеть; порт по умолчанию %s): ' "$SEED_PORT_EFF"
        IFS= read -r net_choice || net_choice=""
        net_choice="$(trim "$net_choice")"
        case "$net_choice" in
            ""|1)
                JOIN_SEED=""
                ;;
            2)
                printf 'Введите IP[:port] другой VOID-ноды (порт по умолчанию %s, Enter — изолированная сеть): ' "$SEED_PORT_EFF"
                IFS= read -r join_input || join_input=""
                JOIN_SEED="$join_input"
                ;;
            *)
                JOIN_SEED="$net_choice"
                ;;
        esac
        echo
    else
        JOIN_SEED=""
    fi
fi

JOIN_SEED="$(normalize_join_seed "$JOIN_SEED")"
if [ -n "$JOIN_SEED" ]; then
    log "язык: $VOID_LANG | режим сети: присоединение к $JOIN_SEED (порт по умолчанию $SEED_PORT_EFF)"
else
    log "язык: $VOID_LANG | режим сети: изолированная сеть (seed-порт $SEED_PORT_EFF)"
fi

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
    EXEC_START="$(systemctl show -p ExecStart --value "$UNIT" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n1 || true)"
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
        [ -r "$dir/cmdline" ] || continue
        cmd="$({ tr '\0' ' ' <"$dir/cmdline"; } 2>/dev/null || true)"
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
set_env_file_var() {
    local file="$1" key="$2" val="$3" tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$val" '
        BEGIN { done = 0 }
        $0 ~ "^[[:space:]]*#?[[:space:]]*" k "=" {
            if (!done) {
                print k "=" v
                done = 1
            }
            next
        }
        { print }
        END {
            if (!done) print k "=" v
        }
    ' "$file" >"$tmp"
    cat "$tmp" >"$file"
    rm -f "$tmp"
}

configure_systemd_env() {
    local env_file
    env_file="$(systemctl show -p EnvironmentFiles --value "$UNIT" 2>/dev/null | awk '{print $1}' | sed 's/^-//' || true)"
    [ -n "$env_file" ] || env_file="/etc/void-node/void-node.env"

    if [ -f "$env_file" ] && [ -w "$env_file" ]; then
        set_env_file_var "$env_file" "VOID_LANG" "$VOID_LANG"
        set_env_file_var "$env_file" "VOID_JOIN_SEED" "$JOIN_SEED"
        log "обновлён $env_file (VOID_LANG=$VOID_LANG, VOID_JOIN_SEED=${JOIN_SEED:-<isolated>})"
        return 0
    fi

    local dropin_dir="/etc/systemd/system/${UNIT}.d"
    local dropin_file="$dropin_dir/10-deploy-network.conf"
    if mkdir -p "$dropin_dir" 2>/dev/null && [ -w "$dropin_dir" ]; then
        cat >"$dropin_file" <<EOF
[Service]
Environment="VOID_LANG=$VOID_LANG"
Environment="VOID_JOIN_SEED=$JOIN_SEED"
EOF
        systemctl daemon-reload
        log "обновлён drop-in $dropin_file (VOID_LANG=$VOID_LANG, VOID_JOIN_SEED=${JOIN_SEED:-<isolated>})"
    else
        warn "нет прав на запись в $env_file / $dropin_dir — передайте VOID_JOIN_SEED вручную или запустите с sudo"
    fi
}

wait_for_startup() {
    local max_wait="$1" elapsed=0 chunk=""
    while [ "$elapsed" -lt "$max_wait" ]; do
        if [ "$SYSTEMD" = "1" ]; then
            systemctl is-active --quiet "$UNIT" || return 1
            chunk="$(journalctl -u "$UNIT" --since "@$START_TS" --no-pager 2>/dev/null || true)"
        else
            kill -0 "$NEW_PID" 2>/dev/null || return 1
            chunk="$(cat "$LOG_FILE" 2>/dev/null || true)"
        fi
        if printf '%s\n' "$chunk" | grep -Eqi "multiaddr|seed server listening|Чтобы другая нода|To let another node"; then
            return 0
        fi
        sleep 0.5
        elapsed=$((elapsed + 1))
    done
    return 0
}

START_TS="$(date +%s)"
WAIT_STEPS=10
[ -n "$JOIN_SEED" ] && WAIT_STEPS=24

if [ "$SYSTEMD" = "1" ]; then
    configure_systemd_env
    log "systemctl start $UNIT"
    systemctl start "$UNIT" || {
        journalctl -u "$UNIT" -n 40 --no-pager || true
        die "нода не стартовала"
    }
    sleep 1
    wait_for_startup "$WAIT_STEPS" || {
        journalctl -u "$UNIT" -n 40 --no-pager || true
        die "юнит не active"
    }
    systemctl is-active --quiet "$UNIT" || {
        journalctl -u "$UNIT" -n 40 --no-pager || true
        die "юнит не active"
    }
    log "запущена через systemd: $(systemctl show -p MainPID --value "$UNIT")"
    echo "--- journalctl -u $UNIT ---"
    journalctl -u "$UNIT" -n 20 --no-pager || true
else
    [ -f "$LOG_FILE" ] && mv -f "$LOG_FILE" "$LOG_FILE.1"
    log "старт: $NODE_BIN (cwd $DATA_DIR, RUST_LOG=$RUST_LOG, VOID_LANG=$VOID_LANG, VOID_JOIN_SEED=${JOIN_SEED:-<isolated>})"
    (
        cd "$DATA_DIR" || exit 1
        RUST_LOG="$RUST_LOG" \
        VOID_LANG="$VOID_LANG" \
        VOID_JOIN_SEED="$JOIN_SEED" \
        setsid nohup "$NODE_BIN" </dev/null >>"$LOG_FILE" 2>&1 &
        echo $! >"$DATA_DIR/node.pid"
    )
    NEW_PID="$(cat "$DATA_DIR/node.pid")"
    sleep 1
    wait_for_startup "$WAIT_STEPS" || {
        echo "--- $LOG_FILE (хвост) ---"
        tail -n 40 "$LOG_FILE" || true
        die "нода упала при старте"
    }
    if ! kill -0 "$NEW_PID" 2>/dev/null; then
        echo "--- $LOG_FILE (хвост) ---"
        tail -n 40 "$LOG_FILE" || true
        die "нода упала при старте"
    fi
    log "запущена, pid $NEW_PID, лог $LOG_FILE"
fi

# ─── 4. Проверка ─────────────────────────────────────────────────────────────
if [ "$SYSTEMD" = "1" ]; then
    START_LOG="$(journalctl -u "$UNIT" --since "@$START_TS" --no-pager 2>/dev/null || journalctl -u "$UNIT" -n 200 --no-pager 2>/dev/null || true)"
else
    START_LOG="$(tail -n 200 "$LOG_FILE" 2>/dev/null || true)"
fi

if [ -n "$JOIN_SEED" ]; then
    if printf '%s\n' "$START_LOG" | grep -Eq ">>> (УСПЕХ|SUCCESS|成功|SUCCÈS)"; then
        log "подключение к сети через $JOIN_SEED: УСПЕХ"
    elif printf '%s\n' "$START_LOG" | grep -Eq ">>> (ОШИБКА подключения|CONNECTION ERROR|连接错误|ERREUR de connexion)"; then
        warn "подключение к сети через $JOIN_SEED: ОШИБКА (нода перешла в изолированный режим; см. строки ниже)"
    else
        warn "результат подключения к $JOIN_SEED пока не появился в логе — проверьте лог ноды"
    fi
fi

PEER_ID="$(printf '%s\n' "$START_LOG" | grep -oE '12D3Koo[A-Za-z0-9]+' | head -n1 || true)"
EXPECTED_PEER_ID="${EXPECTED_PEER_ID:-}"
if [ -z "$PEER_ID" ]; then
    warn "PeerId в логе не найден — нода может быть ещё не готова"
elif [ -n "$EXPECTED_PEER_ID" ]; then
    if [ "$PEER_ID" = "$EXPECTED_PEER_ID" ]; then
        log "PeerId $PEER_ID — совпадает с ожидаемым"
    else
        warn "PeerId $PEER_ID ≠ ожидаемый $EXPECTED_PEER_ID — клиенты к такой ноде не подключатся (не тот DATA_DIR/ключ?)"
    fi
elif [ "$NEW_IDENTITY" = "1" ]; then
    log "создан новый PeerId: $PEER_ID (сохранён в $DATA_DIR/bootstrap_peer.key)"
else
    log "PeerId: $PEER_ID"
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
printf '%s\n' "$START_LOG" | grep -Ei "peer ?id|listen|seed|prekey|error|warn|Режим:|Mode:|УСПЕХ|SUCCESS|ОШИБКА|Стартовый dial|Starter dial" | tail -n 25 || true
