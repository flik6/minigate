#!/bin/sh
# MiniGate Proxy Engine Module: cert.sh

# === 证书缓存与真实 SAN（RFC 6125）匹配 ===

# 解析单个证书目录元数据，输出 TSV：cert_id\tprod|staging\texpires_epoch\tsan_csv\tcert_dir
inspect_cert_dir() {
    local cid="$1" dir="$2" cert env="prod" exp="0" sans="" enddate
    cert="${dir}/fullchain.pem"
    [ -f "$cert" ] && [ -f "${dir}/key.pem" ] || return 1

    if command -v openssl >/dev/null 2>&1; then
        local issuer
        issuer=$(openssl x509 -in "$cert" -noout -issuer 2>/dev/null)
        if printf '%s' "$issuer" | grep -qiE 'staging|fake'; then
            env="staging"
        fi
        enddate=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
        if [ -n "$enddate" ]; then
            exp=$(date -u -d "$enddate" +%s 2>/dev/null || echo 0)
            case "$exp" in ''|*[!0-9]*) exp=0 ;; esac
        fi
        sans=$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | \
            tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | tr -d ' \r' | tr 'A-Z' 'a-z' | \
            awk '!seen[$0]++' | paste -sd, - 2>/dev/null)
        if [ -z "$sans" ]; then
            sans=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | \
                grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://' | tr 'A-Z' 'a-z' | \
                awk '!seen[$0]++' | paste -sd, - 2>/dev/null)
        fi
        if [ -z "$sans" ]; then
            local cn
            cn=$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | \
                sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p' | tr -d ' \r' | tr 'A-Z' 'a-z')
            [ -n "$cn" ] && sans="$cn"
        fi
    fi

    # 测试桩中 openssl 可能为空操作；回退目录名推断以兼容旧测试
    if [ -z "$sans" ]; then
        sans=$(printf '%s' "$cid" | sed 's/^_wildcard_\./*./' | tr 'A-Z' 'a-z')
    fi

    printf '%s\t%s\t%s\t%s\t%s\n' "$cid" "$env" "$exp" "$sans" "$dir"
}

# 获取可用的证书缓存文件路径；优先读 certs.cache，否则尝试 acme.sh refresh_cache，再回退目录扫描
get_certs_cache_file() {
    if [ -f "$CERTS_CACHE" ]; then
        echo "$CERTS_CACHE"
        return 0
    fi
    if [ -x "$ACME_SCRIPT" ]; then
        MINIGATE_CERT_DIR="$CERT_DIR" MINIGATE_CERTS_CACHE="$CERTS_CACHE" \
            /bin/sh "$ACME_SCRIPT" refresh_cache >/dev/null 2>&1 || true
        if [ -f "$CERTS_CACHE" ]; then
            echo "$CERTS_CACHE"
            return 0
        fi
    fi
    local tmp_cache=""
    if [ -n "$GEN_TMP" ]; then
        tmp_cache="${GEN_TMP}/certs.cache"
        [ -f "$tmp_cache" ] && { echo "$tmp_cache"; return 0; }
    else
        return 1
    fi
    : > "$tmp_cache"
    [ -d "$CERT_DIR" ] || { echo "$tmp_cache"; return 0; }

    local d base target
    for d in "$CERT_DIR"/*; do
        [ -e "$d" ] || continue
        base=$(basename "$d")
        [ "$base" = "_default" ] && continue
        if [ -L "$d" ]; then
            target=$(readlink -f "$d" 2>/dev/null)
            [ -d "$target" ] || continue
            # 避免把旧版指向 _wildcard_ 的根域软链当作真实精确证书重复纳入
            case "$(basename "$target")" in
                _wildcard_.*) continue ;;
            esac
            d="$target"
        fi
        [ -d "$d" ] || continue
        inspect_cert_dir "$base" "$d" >> "$tmp_cache" 2>/dev/null || true
    done
    echo "$tmp_cache"
}

# 按 RFC 6125 判断域名是否匹配给定逗号分隔的 SAN 列表；返回 2=精确，1=一级通配符，0=不匹配
san_match_rank() {
    local domain="$1" san_csv="$2"
    awk -v dom="$(lower_str "$domain")" -v csv="$(lower_str "$san_csv")" '
        BEGIN {
            sub(/\.$/, "", dom)
            best = 0
            n = split(csv, arr, ",")
            for (i = 1; i <= n; i++) {
                s = arr[i]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
                sub(/\.$/, "", s)
                if (s == "") continue
                if (s == dom) {
                    if (2 > best) best = 2
                } else if (substr(s, 1, 2) == "*.") {
                    base = substr(s, 3)
                    blen = length(base)
                    dlen = length(dom)
                    if (blen > 0 && dlen > blen + 1) {
                        suffix = substr(dom, dlen - blen)
                        if (suffix == "." base) {
                            prefix = substr(dom, 1, dlen - blen - 1)
                            if (prefix != "" && index(prefix, ".") == 0) {
                                if (1 > best) best = 1
                            }
                        }
                    }
                }
            }
            print best
        }
    '
}

# 匹配证书：match_cert <domain> [cert_mode] [cert_id]
# 成功输出 TSV：cert_dir\tenv\tcert_id\tmatch_type\texpires_epoch
match_cert() {
    local domain="$1" mode="${2:-auto}" cid="${3:-}" cache_file own_cache=""
    domain=$(lower_str "$domain")
    cache_file=$(get_certs_cache_file)
    if [ -z "$cache_file" ]; then
        own_cache=$(mktemp "${TMPDIR:-/tmp}/minigate-cc.XXXXXX") || return 1
        local prev_gen="$GEN_TMP"
        GEN_TMP=$(mktemp -d "${TMPDIR:-/tmp}/minigate-ccdir.XXXXXX") || { rm -f "$own_cache"; return 1; }
        cache_file=$(get_certs_cache_file)
        cp "$cache_file" "$own_cache" 2>/dev/null || : > "$own_cache"
        rm -rf "$GEN_TMP"
        GEN_TMP="$prev_gen"
        cache_file="$own_cache"
    fi

    if [ "$mode" = "manual" ] && [ -n "$cid" ]; then
        local row c_id c_env c_exp c_san c_dir rank mtype
        row=$(awk -F'\t' -v id="$cid" '$1 == id { print; exit }' "$cache_file" 2>/dev/null)
        if [ -n "$row" ]; then
            c_id=$(printf '%s' "$row" | cut -f1)
            c_env=$(printf '%s' "$row" | cut -f2)
            c_exp=$(printf '%s' "$row" | cut -f3)
            c_san=$(printf '%s' "$row" | cut -f4)
            c_dir=$(printf '%s' "$row" | cut -f5)
            if [ -f "${c_dir}/fullchain.pem" ] && [ -f "${c_dir}/key.pem" ]; then
                rank=$(san_match_rank "$domain" "$c_san")
                if [ "$rank" -gt 0 ]; then
                    mtype="manual"
                else
                    mtype="manual_mismatch"
                fi
                [ -n "$own_cache" ] && rm -f "$own_cache"
                printf '%s\t%s\t%s\t%s\t%s\n' "$c_dir" "${c_env:-prod}" "$c_id" "$mtype" "${c_exp:-0}"
                return 0
            fi
        fi
        # 回退直接检查 cert_dir 或 UCI cert 段
        local udir=""
        if is_safe_id "$cid"; then
            udir=$(uci -q get "minigate.${cid}.cert_dir" 2>/dev/null)
        fi
        [ -n "$udir" ] || udir="${CERT_DIR}/${cid}"
        if [ -f "${udir}/fullchain.pem" ] && [ -f "${udir}/key.pem" ]; then
            row=$(inspect_cert_dir "$cid" "$udir")
            c_env=$(printf '%s' "$row" | cut -f2)
            c_exp=$(printf '%s' "$row" | cut -f3)
            c_san=$(printf '%s' "$row" | cut -f4)
            rank=$(san_match_rank "$domain" "$c_san")
            [ "$rank" -gt 0 ] && mtype="manual" || mtype="manual_mismatch"
            [ -n "$own_cache" ] && rm -f "$own_cache"
            printf '%s\t%s\t%s\t%s\t%s\n' "$udir" "${c_env:-prod}" "$cid" "$mtype" "${c_exp:-0}"
            return 0
        fi
        [ -n "$own_cache" ] && rm -f "$own_cache"
        return 1
    fi

    # auto 模式：从缓存中按 RFC 6125 排序选出最优有效证书
    # 优先级：精确 SAN (2) > 一级通配符 *.base SAN (1)；同级 prod (1) > staging (0)；同级到期时间更晚
    local best_line="" best_rank=0 best_env=0 best_exp=-1
    local line c_id c_env c_exp c_san c_dir rank erank mtype
    while IFS="$(printf '\t')" read -r c_id c_env c_exp c_san c_dir; do
        [ -n "$c_dir" ] || continue
        [ -f "${c_dir}/fullchain.pem" ] && [ -f "${c_dir}/key.pem" ] || continue
        rank=$(san_match_rank "$domain" "$c_san")
        [ "$rank" -gt 0 ] || continue
        [ "$c_env" = "staging" ] && erank=0 || erank=1
        case "$c_exp" in ''|*[!0-9]*) c_exp=0 ;; esac
        if [ "$rank" -gt "$best_rank" ] || \
           { [ "$rank" -eq "$best_rank" ] && [ "$erank" -gt "$best_env" ]; } || \
           { [ "$rank" -eq "$best_rank" ] && [ "$erank" -eq "$best_env" ] && [ "$c_exp" -gt "$best_exp" ]; }; then
            best_rank="$rank"
            best_env="$erank"
            best_exp="$c_exp"
            [ "$rank" -eq 2 ] && mtype="exact" || mtype="wildcard"
            best_line=$(printf '%s\t%s\t%s\t%s\t%s' "$c_dir" "${c_env:-prod}" "$c_id" "$mtype" "$c_exp")
        fi
    done < "$cache_file"

    [ -n "$own_cache" ] && rm -f "$own_cache"
    if [ -n "$best_line" ]; then
        printf '%s\n' "$best_line"
        return 0
    fi
    return 1
}

# 向后兼容辅助：仅输出证书目录
find_cert() {
    local res
    res=$(match_cert "$1" auto "") || return 1
    printf '%s\n' "$res" | cut -f1
}

# nginx 1.25.1 起才支持独立的 http2 on; 指令（OpenWrt 23.05 的 nginx 1.25.0 仍需 listen ... http2）
check_h2() {
    local v major minor patch rest
    v=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    major=${v%%.*}
    rest=${v#*.}
    minor=${rest%%.*}
    case "$rest" in
        *.*) patch=${rest#*.} ;;
        *) patch=0 ;;
    esac
    case "$major" in ''|*[!0-9]*) major=0 ;; esac
    case "$minor" in ''|*[!0-9]*) minor=0 ;; esac
    case "$patch" in ''|*[!0-9]*) patch=0 ;; esac
    if [ "$major" -gt 1 ] || \
       { [ "$major" = "1" ] && [ "$minor" -gt 25 ]; } || \
       { [ "$major" = "1" ] && [ "$minor" = "25" ] && [ "$patch" -ge 1 ]; }; then
        echo "new"
    else
        echo "old"
    fi
}

