#!/bin/sh
# MiniGate 单一原子 v1 -> v2 配置与证书无损迁移脚本
# 严格按拓扑顺序执行：加锁 -> 幂等检查 -> 备份(0600) -> 抽离 provider -> 命名化 ddns 拆 v4/v6 ->
# 无损纳管 certs(cert_dir 不破坏性 mv, 回填 staging, 清理旧根域软链) -> 合并 proxy_wildcard/subproxy/proxy 为 p_N ->
# 写 schema_version='2' + chmod 600 -> 刷新缓存 -> proxy.sh prepare 校验（失败自动回滚备份）

MINIGATE_LIB_DIR="${MINIGATE_LIB_DIR:-/usr/lib/minigate}"
CONFIG_FILE="${MINIGATE_CONFIG_FILE:-/etc/config/minigate}"
BACKUP_DIR="${MINIGATE_BACKUP_DIR:-/etc/minigate/backup}"
CERT_DIR="${MINIGATE_CERT_DIR:-/etc/minigate/certs}"
HISTORY_DIR="${MINIGATE_HISTORY_DIR:-/etc/minigate/ddns-history}"
LOCK_FILE="${MINIGATE_MIGRATE_LOCK:-/var/lock/minigate-migrate.lock}"
LOGFILE="${MINIGATE_MIGRATE_LOG:-/var/log/minigate-migrate.log}"
PROXY_SCRIPT="${MINIGATE_PROXY_SCRIPT:-${MINIGATE_LIB_DIR}/proxy.sh}"
ACME_SCRIPT="${MINIGATE_ACME_SCRIPT:-${MINIGATE_LIB_DIR}/acme.sh}"

# 防止从 proxy.sh prepare 回调导致重入死锁
[ "${MINIGATE_IN_MIGRATE:-0}" = "1" ] && exit 0

m_log() {
    mkdir -p "$(dirname "$LOGFILE")" 2>/dev/null || true
    printf '%s [MIGRATE] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOGFILE" 2>/dev/null || true
}

lock_migrate() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    touch "$LOCK_FILE" 2>/dev/null || return 0
    exec 8>"$LOCK_FILE"
    flock -x 8
}

safe_key() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_-' '_'
}

# 检查是否已满足 v2 幂等退出条件
is_already_v2() {
    local ver has_legacy_proxy
    ver=$(uci -q get minigate.global.schema_version 2>/dev/null)
    case "$ver" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$ver" -ge 2 ] || return 1
    has_legacy_proxy=$(uci -q -X show minigate 2>/dev/null | grep -E '=(proxy_wildcard|subproxy)$' || true)
    [ -z "$has_legacy_proxy" ]
}

# 分配不与现有段冲突的命名 ID
alloc_id() {
    local prefix="$1" idx="$2" cand
    while :; do
        cand="${prefix}_${idx}"
        if [ -z "$(uci -q get "minigate.${cand}" 2>/dev/null)" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
        idx=$((idx + 1))
    done
}

# 提取证书真实 DNS SAN（逗号分隔小写），兼容 OpenSSL 1.1.1 & 3.x
extract_cert_sans() {
    local pem="$1" raw sans cn
    raw=$(openssl x509 -in "$pem" -noout -ext subjectAltName 2>/dev/null)
    if [ -z "$raw" ]; then
        raw=$(openssl x509 -in "$pem" -noout -text 2>/dev/null | awk '/X509v3 Subject Alternative Name/{getline; print; exit}')
    fi
    sans=$(printf '%s\n' "$raw" | LC_ALL=C awk '
        {
            line = $0
            while (match(line, /DNS:[^, \t\r\n]+/)) {
                tok = tolower(substr(line, RSTART + 4, RLENGTH - 4))
                if (tok != "" && !(tok in seen)) {
                    seen[tok] = 1
                    out = (out == "" ? tok : out "," tok)
                }
                line = substr(line, RSTART + RLENGTH)
            }
        }
        END { printf "%s", out }
    ')
    if [ -z "$sans" ]; then
        cn=$(openssl x509 -in "$pem" -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | head -n 1 | tr 'A-Z' 'a-z' | tr -d ' \r\n')
        sans="$cn"
    fi
    printf '%s\n' "$sans"
}

# 从映射表中按域名查找 ddns_id 或 prov_id（支持精确、通配符、父域回退）
lookup_domain_map() {
    local map_file="$1" target="$2" norm parent val
    [ -f "$map_file" ] || return 1
    norm=$(printf '%s' "$target" | tr 'A-Z' 'a-z')
    val=$(awk -F '\t' -v d="$norm" 'tolower($1) == d { print $2; exit }' "$map_file")
    if [ -n "$val" ]; then
        printf '%s\n' "$val"
        return 0
    fi
    parent=$(printf '%s' "$norm" | sed 's/^\*\.//; s/^[^.]*\.//')
    if [ -n "$parent" ] && [ "$parent" != "$norm" ]; then
        val=$(awk -F '\t' -v d="*.${parent}" 'tolower($1) == d { print $2; exit }' "$map_file")
        [ -n "$val" ] && { printf '%s\n' "$val"; return 0; }
        val=$(awk -F '\t' -v d="$parent" 'tolower($1) == d { print $2; exit }' "$map_file")
        [ -n "$val" ] && { printf '%s\n' "$val"; return 0; }
    fi
    return 1
}

rollback_config() {
    local bak="$1"
    m_log "迁移校验失败，正在自动回滚至备份: ${bak}"
    if [ -f "$bak" ]; then
        cp -f "$bak" "$CONFIG_FILE" 2>/dev/null || true
        chmod 600 "$CONFIG_FILE" 2>/dev/null || true
        uci -q revert minigate 2>/dev/null || true
    fi
}

do_migrate() {
    lock_migrate

    if [ ! -f "$CONFIG_FILE" ]; then
        m_log "配置文件不存在 (${CONFIG_FILE})，跳过迁移"
        return 0
    fi

    if is_already_v2; then
        return 0
    fi

    local work ts bak stable_bak
    work=$(mktemp -d /tmp/minigate-migrate.XXXXXX) || { m_log "无法创建临时工作目录"; return 1; }

    # ① 备份 v1 配置（0600 权限保护凭证）
    mkdir -p "$BACKUP_DIR" 2>/dev/null || { rm -rf "$work"; return 1; }
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    ts=$(date '+%Y%m%d-%H%M%S')
    bak="${BACKUP_DIR}/minigate.v1.${ts}.bak"
    stable_bak="${BACKUP_DIR}/minigate.v1.bak"
    if ! cp -f "$CONFIG_FILE" "$bak"; then
        m_log "备份 v1 配置失败"
        rm -rf "$work"
        return 1
    fi
    chmod 600 "$bak" 2>/dev/null || true
    if [ ! -f "$stable_bak" ]; then
        cp -f "$bak" "$stable_bak" 2>/dev/null || true
        chmod 600 "$stable_bak" 2>/dev/null || true
    fi
    m_log "开始 v1 -> v2 原子迁移，已备份配置至 ${bak}"

    # 预先收集所有既有段列表，避免边改边遍历导致重复处理
    local old_ddns_list old_proxy_list old_wc_list old_sub_list
    old_ddns_list=$(uci -q -X show minigate 2>/dev/null | grep '=ddns$' | cut -d. -f2 | cut -d= -f1)
    old_proxy_list=$(uci -q -X show minigate 2>/dev/null | grep '=proxy$' | cut -d. -f2 | cut -d= -f1)
    old_wc_list=$(uci -q -X show minigate 2>/dev/null | grep '=proxy_wildcard$' | cut -d. -f2 | cut -d= -f1)
    old_sub_list=$(uci -q -X show minigate 2>/dev/null | grep '=subproxy$' | cut -d. -f2 | cut -d= -f1)

    local prov_map="${work}/prov.map"
    local ddns_dom_map="${work}/ddns_dom.map"
    local prov_dom_map="${work}/prov_dom.map"
    : > "$prov_map"
    : > "$ddns_dom_map"
    : > "$prov_dom_map"

    # ② 抽离 DDNS 凭证为 config provider 'prov_cf_N'，按 (token, zone_id) 去重
    local sec tok zid existing_pid pid prov_idx=1 ddns_idx=1
    for sec in $old_ddns_list; do
        existing_pid=$(uci -q get "minigate.${sec}.provider" 2>/dev/null)
        [ -n "$existing_pid" ] && continue
        tok=$(uci -q get "minigate.${sec}.cf_api_token" 2>/dev/null)
        zid=$(uci -q get "minigate.${sec}.cf_zone_id" 2>/dev/null)
        [ -n "$tok" ] || continue

        pid=$(awk -F '\t' -v t="$tok" -v z="$zid" '$1 == t && $2 == z { print $3; exit }' "$prov_map")
        if [ -z "$pid" ]; then
            pid=$(alloc_id "prov_cf" "$prov_idx")
            prov_idx=$((prov_idx + 1))
            uci -q set "minigate.${pid}=provider"
            if [ "$prov_idx" -eq 2 ]; then
                uci -q set "minigate.${pid}.name=Cloudflare 主账号"
            else
                uci -q set "minigate.${pid}.name=Cloudflare (迁移 $((prov_idx - 1)))"
            fi
            uci -q set "minigate.${pid}.type=cloudflare"
            uci -q set "minigate.${pid}.enabled=1"
            uci -q set "minigate.${pid}.api_token=${tok}"
            [ -n "$zid" ] && uci -q set "minigate.${pid}.zone_id=${zid}"
            printf '%s\t%s\t%s\n' "$tok" "$zid" "$pid" >> "$prov_map"
            m_log "抽离 Cloudflare 服务商: ${pid}"
        fi
    done

    # ③ 命名化 ddns（ddns_N）并拆分 v4/v6 来源与 record_type
    for sec in $old_ddns_list; do
        local d_en d_dom d_prov d_tok d_zid d_ver d_rtype d_src d_iface d_url d_iface6 d_url6 d_int d_ttl d_prox d_note
        local d_ip4_src d_ip4_if d_ip4_url d_ip6_src d_ip6_if d_ip6_url new_id

        d_en=$(uci -q get "minigate.${sec}.enabled" 2>/dev/null); d_en="${d_en:-1}"
        d_dom=$(uci -q get "minigate.${sec}.domain" 2>/dev/null)
        d_prov=$(uci -q get "minigate.${sec}.provider" 2>/dev/null)
        d_tok=$(uci -q get "minigate.${sec}.cf_api_token" 2>/dev/null)
        d_zid=$(uci -q get "minigate.${sec}.cf_zone_id" 2>/dev/null)

        if [ -z "$d_prov" ] && [ -n "$d_tok" ]; then
            d_prov=$(awk -F '\t' -v t="$d_tok" -v z="$d_zid" '$1 == t && $2 == z { print $3; exit }' "$prov_map")
        fi

        d_rtype=$(uci -q get "minigate.${sec}.record_type" 2>/dev/null)
        if [ -z "$d_rtype" ]; then
            d_ver=$(uci -q get "minigate.${sec}.ip_version" 2>/dev/null)
            case "${d_ver:-ipv4}" in
                ipv6) d_rtype="aaaa" ;;
                dual) d_rtype="dual" ;;
                *)    d_rtype="a" ;;
            esac
        fi

        d_src=$(uci -q get "minigate.${sec}.ip_source" 2>/dev/null)
        d_iface=$(uci -q get "minigate.${sec}.interface" 2>/dev/null)
        d_url=$(uci -q get "minigate.${sec}.ip_url" 2>/dev/null)
        d_iface6=$(uci -q get "minigate.${sec}.interface6" 2>/dev/null)
        d_url6=$(uci -q get "minigate.${sec}.ip_url6" 2>/dev/null)

        d_ip4_src=$(uci -q get "minigate.${sec}.ip4_source" 2>/dev/null); d_ip4_src="${d_ip4_src:-${d_src:-url}}"
        d_ip4_if=$(uci -q get "minigate.${sec}.ip4_interface" 2>/dev/null); d_ip4_if="${d_ip4_if:-${d_iface:-wan}}"
        d_ip4_url=$(uci -q get "minigate.${sec}.ip4_url" 2>/dev/null); d_ip4_url="${d_ip4_url:-${d_url:-https://ddns.oray.com/checkip}}"

        d_ip6_src=$(uci -q get "minigate.${sec}.ip6_source" 2>/dev/null); d_ip6_src="${d_ip6_src:-${d_src:-interface}}"
        d_ip6_if=$(uci -q get "minigate.${sec}.ip6_interface" 2>/dev/null); d_ip6_if="${d_ip6_if:-${d_iface6:-wan6}}"
        d_ip6_url=$(uci -q get "minigate.${sec}.ip6_url" 2>/dev/null); d_ip6_url="${d_ip6_url:-${d_url6:-https://api6.ipify.org}}"

        d_int=$(uci -q get "minigate.${sec}.check_interval" 2>/dev/null); d_int="${d_int:-300}"
        d_ttl=$(uci -q get "minigate.${sec}.ttl" 2>/dev/null); d_ttl="${d_ttl:-120}"
        d_prox=$(uci -q get "minigate.${sec}.cf_proxied" 2>/dev/null); d_prox="${d_prox:-0}"
        d_note=$(uci -q get "minigate.${sec}.note" 2>/dev/null)

        # 若已是 ddns_* 命名段则原地升级，否则新建 ddns_N 并删除旧匿名段
        case "$sec" in
            ddns_[a-z0-9_]*)
                new_id="$sec"
                ;;
            *)
                new_id=$(alloc_id "ddns" "$ddns_idx")
                ddns_idx=$((ddns_idx + 1))
                uci -q set "minigate.${new_id}=ddns"
                ;;
        esac

        uci -q set "minigate.${new_id}.enabled=${d_en}"
        [ -n "$d_prov" ] && uci -q set "minigate.${new_id}.provider=${d_prov}"
        [ -n "$d_dom" ] && uci -q set "minigate.${new_id}.domain=${d_dom}"
        uci -q set "minigate.${new_id}.record_type=${d_rtype}"
        uci -q set "minigate.${new_id}.ip4_source=${d_ip4_src}"
        uci -q set "minigate.${new_id}.ip4_interface=${d_ip4_if}"
        uci -q set "minigate.${new_id}.ip4_url=${d_ip4_url}"
        uci -q set "minigate.${new_id}.ip6_source=${d_ip6_src}"
        uci -q set "minigate.${new_id}.ip6_interface=${d_ip6_if}"
        uci -q set "minigate.${new_id}.ip6_url=${d_ip6_url}"
        uci -q set "minigate.${new_id}.ttl=${d_ttl}"
        uci -q set "minigate.${new_id}.check_interval=${d_int}"
        uci -q set "minigate.${new_id}.allow_private_ip=0"
        uci -q set "minigate.${new_id}.cleanup_duplicates=1"
        uci -q set "minigate.${new_id}.cf_proxied=${d_prox}"
        uci -q set "minigate.${new_id}.notify_enabled=1"
        [ -n "$d_note" ] && uci -q set "minigate.${new_id}.note=${d_note}"

        if [ "$sec" != "$new_id" ]; then
            uci -q delete "minigate.${sec}"
        else
            uci -q delete "minigate.${new_id}.cf_api_token"
            uci -q delete "minigate.${new_id}.cf_zone_id"
            uci -q delete "minigate.${new_id}.ip_version"
            uci -q delete "minigate.${new_id}.ip_source"
            uci -q delete "minigate.${new_id}.interface"
            uci -q delete "minigate.${new_id}.ip_url"
            uci -q delete "minigate.${new_id}.interface6"
            uci -q delete "minigate.${new_id}.ip_url6"
        fi

        if [ -n "$d_dom" ]; then
            printf '%s\t%s\n' "$d_dom" "$new_id" >> "$ddns_dom_map"
            [ -n "$d_prov" ] && printf '%s\t%s\n' "$d_dom" "$d_prov" >> "$prov_dom_map"

            # 无损复制旧按域名命名的 24h IP 历史文件到新 section_id 路径（不删原文件）
            local old_hk fam
            old_hk=$(safe_key "$d_dom")
            for fam in ipv4 ipv6; do
                if [ -f "${HISTORY_DIR}/${old_hk}.${fam}.tsv" ] && [ ! -f "${HISTORY_DIR}/${new_id}.${fam}.tsv" ]; then
                    cp -f "${HISTORY_DIR}/${old_hk}.${fam}.tsv" "${HISTORY_DIR}/${new_id}.${fam}.tsv" 2>/dev/null || true
                    chmod 600 "${HISTORY_DIR}/${new_id}.${fam}.tsv" 2>/dev/null || true
                fi
            done
        fi
        m_log "迁移 DDNS: ${sec} -> ${new_id} (${d_dom}, ${d_rtype})"
    done

    # ④ 无损纳管已有 /etc/minigate/certs/* 为 config cert 'cert_N'
    #    不执行破坏性 mv（通过 cert_dir 指回原目录确保回滚零损）；清理会引发根域报错的旧软链
    if [ -d "$CERT_DIR" ]; then
        local item target
        # 先清理旧版 acme.sh 自动建立的 root -> _wildcard_.root 软链
        for item in "$CERT_DIR"/*; do
            [ -L "$item" ] || continue
            target=$(readlink "$item" 2>/dev/null || true)
            case "${target##*/}" in
                _wildcard_.*)
                    rm -f "$item"
                    m_log "移除旧版错误通配符根域软链: ${item} -> ${target}"
                    ;;
            esac
        done

        # 收集已有 config cert 的 cert_dir 避免重复纳管
        local existing_cert_dirs="${work}/existing_certs.list"
        : > "$existing_cert_dirs"
        local ecid ecdir
        for ecid in $(uci -q -X show minigate 2>/dev/null | grep '=cert$' | cut -d. -f2 | cut -d= -f1); do
            ecdir=$(uci -q get "minigate.${ecid}.cert_dir" 2>/dev/null)
            [ -n "$ecdir" ] || ecdir="${CERT_DIR}/${ecid}"
            printf '%s\n' "$ecdir" >> "$existing_cert_dirs"
        done

        local cert_idx=1 cdir entry fullchain sans primary_dom is_stg cid matched_prov san
        for cdir in "$CERT_DIR"/*; do
            [ -d "$cdir" ] && [ ! -L "$cdir" ] || continue
            entry="${cdir##*/}"
            [ "$entry" = "_default" ] && continue
            fullchain="${cdir}/fullchain.pem"
            [ -f "$fullchain" ] || continue
            if grep -Fqx "$cdir" "$existing_cert_dirs" 2>/dev/null; then
                continue
            fi

            cid=$(alloc_id "cert" "$cert_idx")
            cert_idx=$((cert_idx + 1))

            sans=$(extract_cert_sans "$fullchain" 2>/dev/null || true)
            if [ -z "$sans" ]; then
                sans=$(printf '%s' "$entry" | sed 's/^_wildcard_\./*./')
            fi
            primary_dom=$(printf '%s' "$sans" | cut -d',' -f1)

            is_stg="0"
            if openssl x509 -in "$fullchain" -noout -issuer 2>/dev/null | grep -qiE 'staging|fake|invalid'; then
                is_stg="1"
            fi

            matched_prov=""
            for san in $(printf '%s' "$sans" | tr ',' ' '); do
                matched_prov=$(lookup_domain_map "$prov_dom_map" "$san" 2>/dev/null || true)
                [ -n "$matched_prov" ] && break
            done

            uci -q set "minigate.${cid}=cert"
            uci -q set "minigate.${cid}.name=${primary_dom}"
            uci -q set "minigate.${cid}.enabled=1"
            uci -q set "minigate.${cid}.cert_dir=${cdir}"
            uci -q set "minigate.${cid}.staging=${is_stg}"
            if [ -n "$matched_prov" ]; then
                uci -q set "minigate.${cid}.source=acme_dns"
                uci -q set "minigate.${cid}.provider=${matched_prov}"
                uci -q set "minigate.${cid}.auto_renew=1"
            else
                uci -q set "minigate.${cid}.source=custom"
                uci -q set "minigate.${cid}.auto_renew=0"
            fi
            for san in $(printf '%s' "$sans" | tr ',' ' '); do
                [ -n "$san" ] && uci -q add_list "minigate.${cid}.domains=${san}"
            done
            m_log "无损纳管证书: ${cdir} -> ${cid} (SAN=${sans}, staging=${is_stg}, provider=${matched_prov:-custom})"
        done
    fi

    # 更新全局 config acme 默认字段，移除全局 staging 陷阱
    if [ "$(uci -q get minigate.acme 2>/dev/null)" = "acme" ]; then
        [ -n "$(uci -q get minigate.acme.ca 2>/dev/null)" ] || uci -q set "minigate.acme.ca=letsencrypt"
        [ -n "$(uci -q get minigate.acme.auto_renew 2>/dev/null)" ] || uci -q set "minigate.acme.auto_renew=1"
        [ -n "$(uci -q get minigate.acme.renew_days 2>/dev/null)" ] || uci -q set "minigate.acme.renew_days=30"
        uci -q delete minigate.acme.staging
    fi

    # ⑤ 合并 proxy_wildcard + subproxy + proxy 为统一命名 p_N，回填 ddns_ref
    local wc_dir="${work}/wc"
    mkdir -p "$wc_dir"

    for sec in $old_wc_list; do
        local w_en w_dom w_port w_ssl w_base
        w_en=$(uci -q get "minigate.${sec}.enabled" 2>/dev/null); w_en="${w_en:-1}"
        w_dom=$(uci -q get "minigate.${sec}.domain" 2>/dev/null)
        [ -n "$w_dom" ] || continue
        w_port=$(uci -q get "minigate.${sec}.listen_port" 2>/dev/null); w_port="${w_port:-443}"
        w_ssl=$(uci -q get "minigate.${sec}.ssl" 2>/dev/null); w_ssl="${w_ssl:-0}"
        w_base=$(printf '%s' "$w_dom" | sed 's/^\*\.//' | tr 'A-Z' 'a-z')
        printf '%s|%s|%s|%s\n' "$w_en" "$w_port" "$w_ssl" "$w_dom" > "${wc_dir}/$(safe_key "$w_base")"
    done

    local proxy_idx=1
    # 迁移既有普通 proxy 段为命名 p_N
    for sec in $old_proxy_list; do
        local p_en p_dom p_lport p_taddr p_tport p_ssl p_name p_tscheme p_cmode p_cid p_hred p_h2 p_hsts p_amode p_ldns p_ws
        local new_pid dref
        p_en=$(uci -q get "minigate.${sec}.enabled" 2>/dev/null); p_en="${p_en:-1}"
        p_dom=$(uci -q get "minigate.${sec}.domain" 2>/dev/null)
        p_lport=$(uci -q get "minigate.${sec}.listen_port" 2>/dev/null); p_lport="${p_lport:-443}"
        p_taddr=$(uci -q get "minigate.${sec}.target_addr" 2>/dev/null)
        p_tport=$(uci -q get "minigate.${sec}.target_port" 2>/dev/null); p_tport="${p_tport:-80}"
        p_ssl=$(uci -q get "minigate.${sec}.ssl" 2>/dev/null); p_ssl="${p_ssl:-1}"
        p_name=$(uci -q get "minigate.${sec}.name" 2>/dev/null)
        p_tscheme=$(uci -q get "minigate.${sec}.target_scheme" 2>/dev/null); p_tscheme="${p_tscheme:-http}"
        p_cmode=$(uci -q get "minigate.${sec}.cert_mode" 2>/dev/null); p_cmode="${p_cmode:-auto}"
        p_cid=$(uci -q get "minigate.${sec}.cert_id" 2>/dev/null)
        p_hred=$(uci -q get "minigate.${sec}.http_redirect" 2>/dev/null); p_hred="${p_hred:-inherit}"
        p_h2=$(uci -q get "minigate.${sec}.http2" 2>/dev/null); p_h2="${p_h2:-1}"
        p_hsts=$(uci -q get "minigate.${sec}.hsts" 2>/dev/null); p_hsts="${p_hsts:-0}"
        p_amode=$(uci -q get "minigate.${sec}.access_mode" 2>/dev/null); p_amode="${p_amode:-inherit}"
        p_ldns=$(uci -q get "minigate.${sec}.lan_dns" 2>/dev/null); p_ldns="${p_ldns:-inherit}"
        p_ws=$(uci -q get "minigate.${sec}.websocket" 2>/dev/null); p_ws="${p_ws:-1}"

        case "$sec" in
            p_[a-z0-9_]*)
                new_pid="$sec"
                ;;
            *)
                new_pid=$(alloc_id "p" "$proxy_idx")
                proxy_idx=$((proxy_idx + 1))
                uci -q set "minigate.${new_pid}=proxy"
                ;;
        esac

        dref=$(uci -q get "minigate.${sec}.ddns_ref" 2>/dev/null)
        [ -n "$dref" ] || dref=$(lookup_domain_map "$ddns_dom_map" "$p_dom" 2>/dev/null || true)

        uci -q set "minigate.${new_pid}.enabled=${p_en}"
        [ -n "$p_name" ] && uci -q set "minigate.${new_pid}.name=${p_name}"
        [ -n "$p_dom" ] && uci -q set "minigate.${new_pid}.domain=${p_dom}"
        if [ -n "$dref" ]; then
            uci -q set "minigate.${new_pid}.domain_source=ddns"
            uci -q set "minigate.${new_pid}.ddns_ref=${dref}"
        else
            uci -q set "minigate.${new_pid}.domain_source=custom"
        fi
        uci -q set "minigate.${new_pid}.listen_port=${p_lport}"
        uci -q set "minigate.${new_pid}.target_scheme=${p_tscheme}"
        [ -n "$p_taddr" ] && uci -q set "minigate.${new_pid}.target_addr=${p_taddr}"
        uci -q set "minigate.${new_pid}.target_port=${p_tport}"
        uci -q set "minigate.${new_pid}.ssl=${p_ssl}"
        uci -q set "minigate.${new_pid}.cert_mode=${p_cmode}"
        [ -n "$p_cid" ] && uci -q set "minigate.${new_pid}.cert_id=${p_cid}"
        uci -q set "minigate.${new_pid}.http_redirect=${p_hred}"
        uci -q set "minigate.${new_pid}.http2=${p_h2}"
        uci -q set "minigate.${new_pid}.hsts=${p_hsts}"
        uci -q set "minigate.${new_pid}.access_mode=${p_amode}"
        uci -q set "minigate.${new_pid}.lan_dns=${p_ldns}"
        uci -q set "minigate.${new_pid}.websocket=${p_ws}"

        [ "$sec" != "$new_pid" ] && uci -q delete "minigate.${sec}"
        m_log "迁移 proxy: ${sec} -> ${new_pid} (${p_dom}:${p_lport}, ddns_ref=${dref:-无})"
    done

    # 合并 subproxy + proxy_wildcard 为命名 p_N
    for sec in $old_sub_list; do
        local s_en s_parent s_prefix s_taddr s_tport s_dom wc_file wc_line
        local w_en="0" w_port="443" w_ssl="0" eff_en="0" new_pid dref
        s_en=$(uci -q get "minigate.${sec}.enabled" 2>/dev/null); s_en="${s_en:-1}"
        s_parent=$(uci -q get "minigate.${sec}.parent_domain" 2>/dev/null)
        s_prefix=$(uci -q get "minigate.${sec}.prefix" 2>/dev/null)
        s_taddr=$(uci -q get "minigate.${sec}.target_addr" 2>/dev/null)
        s_tport=$(uci -q get "minigate.${sec}.target_port" 2>/dev/null); s_tport="${s_tport:-80}"
        [ -n "$s_parent" ] && [ -n "$s_prefix" ] && [ -n "$s_taddr" ] || continue

        s_parent=$(printf '%s' "$s_parent" | sed 's/^\*\.//' | tr 'A-Z' 'a-z')
        s_dom="${s_prefix}.${s_parent}"
        wc_file="${wc_dir}/$(safe_key "$s_parent")"
        if [ -f "$wc_file" ]; then
            wc_line=$(cat "$wc_file")
            w_en=$(printf '%s' "$wc_line" | cut -d'|' -f1)
            w_port=$(printf '%s' "$wc_line" | cut -d'|' -f2)
            w_ssl=$(printf '%s' "$wc_line" | cut -d'|' -f3)
        fi
        # 有效启用状态取 subproxy 与主通配符逻辑与
        if [ "$s_en" = "1" ] && [ "$w_en" = "1" ]; then
            eff_en="1"
        else
            eff_en="0"
        fi

        new_pid=$(alloc_id "p" "$proxy_idx")
        proxy_idx=$((proxy_idx + 1))

        dref=$(lookup_domain_map "$ddns_dom_map" "*.${s_parent}" 2>/dev/null || true)
        [ -n "$dref" ] || dref=$(lookup_domain_map "$ddns_dom_map" "$s_dom" 2>/dev/null || true)

        uci -q set "minigate.${new_pid}=proxy"
        uci -q set "minigate.${new_pid}.enabled=${eff_en}"
        uci -q set "minigate.${new_pid}.domain=${s_dom}"
        if [ -n "$dref" ]; then
            uci -q set "minigate.${new_pid}.domain_source=ddns"
            uci -q set "minigate.${new_pid}.ddns_ref=${dref}"
        else
            uci -q set "minigate.${new_pid}.domain_source=custom"
        fi
        uci -q set "minigate.${new_pid}.listen_port=${w_port:-443}"
        uci -q set "minigate.${new_pid}.target_scheme=http"
        uci -q set "minigate.${new_pid}.target_addr=${s_taddr}"
        uci -q set "minigate.${new_pid}.target_port=${s_tport}"
        uci -q set "minigate.${new_pid}.ssl=${w_ssl:-0}"
        uci -q set "minigate.${new_pid}.cert_mode=auto"
        uci -q set "minigate.${new_pid}.http_redirect=inherit"
        uci -q set "minigate.${new_pid}.http2=1"
        uci -q set "minigate.${new_pid}.hsts=0"
        uci -q set "minigate.${new_pid}.access_mode=inherit"
        uci -q set "minigate.${new_pid}.lan_dns=inherit"
        uci -q set "minigate.${new_pid}.websocket=1"
        m_log "合并 subproxy: ${sec} -> ${new_pid} (${s_dom}:${w_port}, enabled=${eff_en}, ddns_ref=${dref:-无})"
    done

    # 删除已合并的旧 proxy_wildcard 与 subproxy 段
    for sec in $old_sub_list $old_wc_list; do
        uci -q delete "minigate.${sec}"
    done

    # ⑥ 写入 schema_version='2'，提交并加固权限 0600
    [ "$(uci -q get minigate.global 2>/dev/null)" = "global" ] || uci -q set "minigate.global=global"
    uci -q set "minigate.global.schema_version=2"

    if ! uci commit minigate 2>/dev/null; then
        rollback_config "$bak"
        rm -rf "$work"
        return 1
    fi
    chmod 600 "$CONFIG_FILE" 2>/dev/null || true

    # 刷新证书元数据缓存（供 proxy.sh prepare 精确匹配 SAN）
    if [ -r "$ACME_SCRIPT" ]; then
        /bin/sh "$ACME_SCRIPT" refresh_cache >/dev/null 2>&1 || true
    fi

    # ⑦ 调用 proxy.sh prepare 校验，失败自动回滚 v1 备份
    if [ "${MINIGATE_MIGRATE_SKIP_VERIFY:-0}" != "1" ] && [ -r "$PROXY_SCRIPT" ]; then
        if ! MINIGATE_IN_MIGRATE=1 /bin/sh "$PROXY_SCRIPT" prepare >/dev/null 2>&1; then
            rollback_config "$bak"
            rm -rf "$work"
            return 1
        fi
    fi

    rm -rf "$work"
    m_log "v1 -> v2 配置迁移与校验全部成功"
    return 0
}

if [ "${MINIGATE_MIGRATE_LIBRARY_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

do_migrate "$@"
