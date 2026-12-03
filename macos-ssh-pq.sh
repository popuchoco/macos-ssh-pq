#!/bin/bash
# Prefer hybrid key exchange for outgoing connections made by Apple's OpenSSH.
set -euo pipefail
export LC_ALL=C
path_openssl=$(command -v openssl || :)
PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077

usage() {
    cat <<'HELP'
Usage: macos-ssh-pq.sh [--apply | --preview | --check | --undo] [checks...]
       macos-ssh-pq.sh --test-ssh HOST
       macos-ssh-pq.sh --test-tls DNS_NAME [ADDRESS:PORT]
       macos-ssh-pq.sh --check-sshd

  --apply     Prefer enabled X25519 hybrids for outgoing Apple OpenSSH (default
              with no arguments). Run once per user, without sudo.
  --preview   Validate the proposed edit against this Mac without installing it.
  --check     Check the effective preference for a generic destination.
  --undo      Remove the managed preference from ~/.ssh/config.
  --test-ssh  Verify the negotiated KEX on a fresh connection to a trusted host.
  --test-tls  Check verified TLS 1.3 with X25519MLKEM768. Defaults to DNS_NAME:443.
              Supply a different address:port to check an origin with the same SNI.
              Requires OpenSSL 3.5+ with hybrid group support (e.g. Homebrew openssl@3).
  --check-sshd  Inspect the local server configuration. May require sudo.

With only endpoint checks, no client config is changed. Combine --apply with
the checks to configure and test in one run. An audit failure returns nonzero.
Older servers may negotiate a classical fallback. Earlier user KEX rules take
precedence. Undo before switching this Mac to a different system KEX policy.
HELP
}
die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

# Bound the whole probe, including DNS, proxies and authentication.
with_deadline() {
    /usr/bin/perl -e 'alarm 15; exec { $ARGV[0] } @ARGV or die "exec: $!\n"' "$@"
}

audit_ssh() (
    local host="$1" log algorithm trace rc=0
    [[ -n "$host" && "$host" != -* && "$host" != *[[:space:]]* ]] || {
        echo 'Supply an SSH host or configured alias.' >&2
        return 1
    }
    trace=$(mktemp "${TMPDIR:-/tmp}/macos-ssh-handshake.XXXXXXXX") || return 1
    trap 'rm -f "$trace"' EXIT
    log=$(with_deadline /usr/bin/ssh -E "$trace" -nvNT -S none -o ControlMaster=no \
        -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
        -o ConnectionAttempts=1 -o ConnectTimeout=8 -o ClearAllForwardings=yes \
        -o PermitLocalCommand=no -o PreferredAuthentications=none \
        -- "$host" 2>&1) || rc=$?
    algorithm=$(/usr/bin/awk '/^debug1: kex: algorithm: / {gsub(/\r/,"",$4); print $4; exit}' "$trace")
    if [[ -z "$algorithm" ]] || ! /usr/bin/grep -q '^debug1: SSH2_MSG_NEWKEYS received' "$trace"; then
        printf 'SSH handshake to %s could not be verified (ssh exit %s).\n' "$host" "$rc" >&2
        /usr/bin/tail -n 4 "$trace" >&2
        [[ -z "$log" ]] || printf '%s\n' "$log" | /usr/bin/tail -n 2 >&2
        return 1
    fi
    case "$algorithm" in
        mlkem768x25519-sha256|mlkem768nistp256-sha256|sntrup761x25519-sha512|sntrup761x25519-sha512@openssh.com)
            printf 'SSH %s negotiated hybrid %s.\n' "$host" "$algorithm" ;;
        *)  printf 'SSH %s negotiated %s (outside the recognized hybrid list).\n' "$host" "$algorithm" >&2
            return 1 ;;
    esac
)

audit_tls() {
    local name="$1" address="$2" binary groups= log
    [[ -n "$name" && "$name" != -* && "$name" != *[!a-zA-Z0-9.-]* ]] || {
        echo 'Supply a TLS DNS name for SNI and certificate verification.' >&2
        return 1
    }
    for binary in "$path_openssl" /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
        [[ -x "$binary" ]] || continue
        groups=$("$binary" list -tls-groups 2>/dev/null) || continue
        [[ "$groups" == *X25519MLKEM768* ]] && break
    done
    if [[ "$groups" != *X25519MLKEM768* ]]; then
        echo 'TLS check needs OpenSSL with X25519MLKEM768, e.g. brew install openssl@3.' >&2
        return 1
    fi
    if log=$(with_deadline "$binary" s_client -tls1_3 -groups X25519MLKEM768 \
        -connect "$address" -servername "$name" -verify_hostname "$name" \
        -verify_return_error -brief </dev/null 2>&1) &&
        /usr/bin/grep -Eq '^Protocol version: TLSv1\.3' <<<"$log" &&
        /usr/bin/grep -Eq '^Verification: OK' <<<"$log"; then
        printf 'TLS %s (%s) verified with TLS 1.3 and X25519MLKEM768.\n' "$name" "$address"
    else
        printf 'TLS %s (%s) could not verify a hybrid handshake.\n' "$name" "$address" >&2
        printf '%s\n' "$log" | /usr/bin/tail -n 5 >&2
        return 1
    fi
}

audit_sshd() {
    local config algorithms
    # Newer sshd can print its configuration without reading private host keys.
    config=$(/usr/sbin/sshd -G 2>/dev/null) || config=$(/usr/sbin/sshd -T) || {
        echo 'Could not read the local sshd configuration. Run sudo ./macos-ssh-pq.sh --check-sshd if host keys require root.' >&2
        return 1
    }
    algorithms=$(printf '%s\n' "$config" | /usr/bin/awk 'tolower($1)=="kexalgorithms" {print $2}')
    [[ -n "$algorithms" ]] || { echo 'Could not identify local sshd KEX configuration.' >&2; return 1; }
    printf 'Local sshd is configured to offer %s\n' "$algorithms"
    case ",$algorithms," in
        *,mlkem768x25519-sha256,*|*,mlkem768nistp256-sha256,*|*,sntrup761x25519-sha512,*|*,sntrup761x25519-sha512@openssh.com,*) return 0 ;;
        *) echo 'Local sshd lists no recognized hybrid KEX.' >&2; return 1 ;;
    esac
}

kex() {
    "$ssh_bin" -G -T "$@" "$probe" | awk '$1 == "kexalgorithms" { print $2; found=1 } END { if (!found) exit 1 }'
}
hybrids() {
    local supported name selected=''
    supported=$("$ssh_bin" -Q kex) || return 1
    # Prefer the wire name understood by older SNTRUP servers. Use the other
    # spelling here only when the client or its policy omits that name.
    for name in mlkem768x25519-sha256 sntrup761x25519-sha512@openssh.com sntrup761x25519-sha512; do
        case ",$1," in *",$name,"*) ;; *) continue ;; esac
        grep -Fxq "$name" <<< "$supported" || continue
        selected=${selected:+$selected,}$name
        case "$name" in sntrup*) break ;; esac
    done
    printf '%s' "$selected"
}
is_preferred() { [[ -n "$2" && ",$1," == ",$2,"* ]]; }
already_configured() {
    is_preferred "$current" "$preferred" || return 1
    [[ -f "$config" ]] || return 0
    # An older managed block may yield the same first choices while also
    # pinning a classical algorithm. Re-apply should migrate that block.
    awk -v begin="$begin" -v end="$end" -v want="^$preferred" '
        $0 == begin { managed=1 }
        $0 == end { managed=0 }
        managed && $1 == "KexAlgorithms" && $2 != want { exit 1 }
    ' "$config"
}
show() { printf 'First choice for %s: %s\n' "$probe" "${1%%,*}"; }
ready() { printf '%s\n' 'The enabled hybrid algorithms are already first.'; }

# A per-user wildcard would shadow later system KEX rules for other hosts.
# Accept stock include layouts and Apple's performance preference only.
check_system_policy() {
    local path
    for path in "$system_config" /etc/ssh/ssh_config.d/* /etc/ssh/crypto.conf; do
        [[ -e "$path" ]] || continue
        [[ -f "$path" && -r "$path" ]] || die "Cannot inspect $path."
        awk -v path="$path" '
            { line=$0; sub(/#.*/, "", line); sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
              key=tolower(line); sub(/[ \t=].*/, "", key)
              value=line; sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", value)
              if (key=="include" && value!="/etc/ssh/ssh_config.d/*" &&
                   value!="/etc/ssh/ssh_config.d/*.conf" && value!="/etc/ssh/crypto.conf") exit 1
              if (key=="kexalgorithms" && !(path=="/etc/ssh/crypto.conf" && value=="^ecdh-sha2-nistp256")) exit 1
              if (key ~ /["\047\\]/) exit 1
            }
        ' "$path" || die "Custom system SSH policy in $path. A per-user wildcard could override it."
    done
}

configure_client() {
    ssh_bin=/usr/bin/ssh
    system_config=/etc/ssh/ssh_config
    ssh_dir=$HOME/.ssh
    config=$ssh_dir/config
    probe=macos-ssh-pq-default.invalid
    begin='# BEGIN macos-ssh-pq (managed)'
    end='# END macos-ssh-pq (managed)'

    if [[ "$mode" != --undo ]]; then
        current=$(kex) || die 'Cannot evaluate the current OpenSSH config.'
        preferred=$(hybrids "$current") || die 'Cannot query OpenSSH key-exchange support.'
        show "$current"
        if already_configured; then ready; exit 0; fi
        if [[ -z "$preferred" ]]; then
            echo 'Current SSH client and policy have no enabled supported X25519 hybrid.' >&2
            exit 1
        fi
        printf 'Eligible hybrid preferences: %s\n' "$preferred"
        [[ "$mode" != --check ]] || exit 1
        check_system_policy
    fi

    if [[ "$mode" == --undo && ! -e "$config" && ! -L "$config" ]]; then
        echo 'No managed block to remove.'; exit 0
    fi
    lock=''
    work=''
    cleanup() {
        [[ -z "$work" ]] || rm -rf "$work"
        [[ -z "$lock" ]] || rm -f "$lock"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    if [[ "$mode" == --preview ]]; then
        work=$(mktemp -d "${TMPDIR:-/tmp}/macos-ssh-pq.XXXXXXXX")
    else
        [[ ! -L "$ssh_dir" ]] || die "Refusing to replace files under symlink $ssh_dir."
        [[ -d "$ssh_dir" ]] || mkdir -m 700 "$ssh_dir"
        [[ -O "$ssh_dir" ]] || die "$ssh_dir is owned by another user."
        case $(stat -f '%Sp' "$ssh_dir") in ?????w*|????????w*) die "$ssh_dir permits writes by other users." ;; esac
        /usr/bin/shlock -f "$ssh_dir/.macos-ssh-pq.lock" -p "$$" || die 'Another script invocation holds the config lock.'
        lock=$ssh_dir/.macos-ssh-pq.lock
        work=$(mktemp -d "$ssh_dir/.macos-ssh-pq.XXXXXXXX")
    fi

    had_config=0
    original=$work/original
    candidate=$work/candidate
    if [[ -e "$config" || -L "$config" ]]; then
        [[ -f "$config" && ! -L "$config" && -O "$config" ]] || die "$config must be a regular file owned by you."
        [[ $(stat -f '%l' "$config") == 1 ]] || die "$config has multiple hard links."
        cp -p "$config" "$original"
        had_config=1
    else
        : > "$original"
    fi

    # The first LF belongs to the block, even when the old file lacked a final LF.
    # Keep a section boundary if new settings were appended below our block.
    BEGIN_MARK="$begin" END_MARK="$end" /usr/bin/perl -0777 -pe '
        my ($b,$e)=@ENV{qw(BEGIN_MARK END_MARK)};
        if (index($_,$b)>=0 || index($_,$e)>=0) {
            my ($before,$after) = /\A(.*?)\n\Q$b\E\nHost \*\n    KexAlgorithms \^[\w\@.,-]+\n\Q$e\E\n(.*)\z/s
              or die "Managed block was edited. Inspect the config before retrying.\n";
            my $boundary = "";
            if (length $after) {
                $boundary .= "\n" if length($before) && $before !~ /\n\z/;
                my $active = $after;
                $active =~ s/\A(?:[ \t]*(?:#[^\n]*)?\r?\n)*//;
                $boundary .= "Host *\n" if $active =~ /\S/ && $active !~ /\A[ \t]*(Host|Match)[ \t=]/i;
            }
            $_ = $before . $boundary . $after;
            die "Duplicate managed block. Inspect the config before retrying.\n" if index($_,$b)>=0 || index($_,$e)>=0;
        }
    ' "$original" > "$work/base"

    if [[ "$mode" == --undo ]] && cmp -s "$work/base" "$original"; then
        echo 'No managed block to remove.'; exit 0
    fi
    cp -p "$original" "$candidate"
    cat "$work/base" > "$candidate"
    if [[ "$mode" != --undo ]]; then
        current=$(kex) || die 'Cannot evaluate the current OpenSSH config.'
        preferred=$(hybrids "$current") || die 'Cannot query supported KEX.'
        if already_configured; then ready; exit 0; fi
        [[ -n "$preferred" ]] || die 'No eligible hybrid remains.'
        printf '\n%s\nHost *\n    KexAlgorithms ^%s\n%s\n' "$begin" "$preferred" "$end" >> "$candidate"
    fi
    chmod 600 "$candidate"

    # -F replaces both normal config files. Restore the system pass explicitly and
    # reset Host/Match scope just as ssh does between the two top-level files.
    wrapper=$work/validate
    {
        printf 'Include "%s"\n' "$candidate"
        printf 'Host *\n'
        if [[ -f "$system_config" ]]; then printf 'Include "%s"\n' "$system_config"; fi
    } > "$wrapper"
    staged=$(kex -F "$wrapper") || die 'OpenSSH rejected the candidate config.'
    if [[ "$mode" != --undo ]]; then
        is_preferred "$staged" "$preferred" || die 'An earlier user SSH rule controls KexAlgorithms. Review that rule.'
        set_of() { tr ',' '\n' <<< "$1" | sort -u; }
        [[ $(set_of "$current") == "$(set_of "$staged")" ]] ||
            die 'The candidate changes which algorithms are enabled. Preserving the existing policy.'
    fi

    if [[ "$mode" == --preview ]]; then
        printf 'Validated candidate against the current config. Proposed first choice: %s\n' "${staged%%,*}"
        exit 0
    fi

    backup=''
    if (( had_config )); then
        backup_dir="$HOME/Library/Application Support/macos-ssh-pq/backups"
        mkdir -p "$backup_dir"
        backup=$(mktemp "$backup_dir/config.XXXXXXXX")
        cat "$original" > "$backup"
        printf 'Backup: %s\n' "$backup"
    fi
    # Recheck after staging in case an editor saved while this script was running.
    if (( had_config )); then
        [[ ! -L "$config" ]] && cmp -s "$original" "$config" || die 'Config changed during this run. Retry.'
    else
        [[ ! -e "$config" && ! -L "$config" ]] || die 'A config appeared during this run. Retry.'
    fi
    cp "$candidate" "$work/installed"
    mv -f "$candidate" "$config"
    if ! live=$(kex) || [[ "$live" != "$staged" ]]; then
        cmp -s "$config" "$work/installed" || die 'Config changed after installation. Leaving the newer edit in place.'
        if (( had_config )); then mv -f "$original" "$config"; else rm -f "$config"; fi
        die 'Effective settings differed after installation. Restored the previous state.'
    fi
    show "$live"
    if [[ "$mode" == --undo ]]; then echo 'Removed the managed preference.'; else echo 'Installed and verified the hybrid preference.'; fi
}

[[ $(uname -s) == Darwin ]] || die 'This script requires macOS.'
mode=''
ssh_host=''
tls_name=''
tls_address=''
sshd_check=0
[[ $# != 0 ]] || mode=--apply
while (( $# )); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --apply|--preview|--undo|--check)
            [[ -z "$mode" ]] || die 'Choose one client operation.'
            mode=$1 ;;
        --test-ssh)
            [[ $# -ge 2 && -n "$2" && "$2" != -* && -z "$ssh_host" ]] || die 'Expected one SSH host.'
            ssh_host=$2; shift ;;
        --test-tls)
            [[ $# -ge 2 && -n "$2" && "$2" != -* && -z "$tls_name" ]] || die 'Expected one TLS DNS name.'
            tls_name=$2; tls_address=$2:443; shift
            if [[ $# -ge 2 && "$2" != -* ]]; then tls_address=$2; shift; fi ;;
        --check-sshd) sshd_check=1 ;;
        *) usage >&2; die "Unknown argument: $1" ;;
    esac
    shift
done

result=0
if [[ -n "$mode" ]]; then
    [[ $EUID != 0 ]] || die 'Run client operations as the intended Mac user, without sudo.'
    # The client transaction uses errexit internally. Keep auditing even when
    # --check reports a classical default or an earlier rule prevents installation.
    set +e
    (set -e; configure_client)
    result=$?
    set -e
fi
if [[ -n "$ssh_host" ]]; then audit_ssh "$ssh_host" || { (( result )) || result=1; }; fi
if [[ -n "$tls_name" ]]; then audit_tls "$tls_name" "$tls_address" || { (( result )) || result=1; }; fi
if (( sshd_check )); then audit_sshd || { (( result )) || result=1; }; fi
exit "$result"
