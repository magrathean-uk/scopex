#!/usr/bin/env bash
# Installs scopexd.service on this host, starts it once with a systemd credential
# and the example configuration, and removes it again. It needs systemd and sudo
# and writes to /etc and /usr/local/bin, so run it on a throwaway host only.
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
fail() { printf '%s\n' "$1" >&2; exit 1; }
# Everything that the check installs or the unit writes. Cleanup removes these
# paths, so none may exist before. DynamicUser links /var/lib/scopexd to private.
state=(/etc/scopexd /usr/local/bin/scopexd /etc/systemd/system/scopexd.service /var/lib/private/scopexd /var/lib/scopexd)
require_clean_host() {
    local path
    for path in "${state[@]}"; do
        if sudo test -e "$path" || sudo test -L "$path"; then
            fail "$path exists. This check runs only on a host without scopexd."
        fi
    done
}
# A sudo that fails would make every path look absent.
sudo true || fail 'sudo does not work.'
require_clean_host
work="$(mktemp -d "${TMPDIR:-/tmp}/scopexd-unit.XXXXXXXX")"
installing=
cleanup() {
    local status=$?
    # Before the first installation, nothing on the host belongs to this run.
    if [[ -n "$installing" ]]; then
        if [[ "$status" != 0 ]]; then
            sudo journalctl -u scopexd --no-pager -n 50 >&2 || true
        fi
        sudo systemctl stop scopexd || true
        sudo systemctl unset-environment SCOPEXD_FIRST_START || true
        sudo rm -rf -- "${state[@]}"
        sudo systemctl daemon-reload || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

CGO_ENABLED=0 go build -o "$work/" ./cmd/scopex ./cmd/scopexd
"$work/scopex" keygen log --origin scopex.example.test --private "$work/log.key" --public "$work/log.pub" >/dev/null
printf '%s\n' SCOPEXD_GOOGLE_CLIENT_SECRET=synthetic SCOPEXD_ENTRA_CLIENT_SECRET=synthetic >"$work/scopexd.env"
require_clean_host # The build takes a while.
installing=1
sudo install -m 0755 "$work/scopexd" /usr/local/bin/scopexd
sudo install -d -m 0755 /etc/scopexd
sudo install -m 0644 deploy/config.example.json /etc/scopexd/config.json
sudo install -m 0600 "$work/log.key" "$work/scopexd.env" /etc/scopexd/
sudo install -m 0644 deploy/scopexd.service /etc/systemd/system/scopexd.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/scopexd.service

ready() {
    for ((attempt=0; attempt<60; attempt++)); do
        curl -fsS --noproxy '*' --max-time 5 http://127.0.0.1:8080/readyz >/dev/null 2>&1 && return
        sleep 1
    done
    fail 'scopexd did not become ready.'
}
sudo systemctl set-environment SCOPEXD_FIRST_START=-init-log
sudo systemctl start scopexd
sudo systemctl unset-environment SCOPEXD_FIRST_START
ready
sudo stat -c 'Mode of the credential: %a' /run/credentials/scopexd.service/log.key
sudo systemctl restart scopexd # Without the variable: the log and the state survive.
ready
systemctl is-active scopexd
[[ "$(systemctl show -p NRestarts --value scopexd)" == 0 ]] || fail 'scopexd needed more than one attempt to start.'
printf '%s\n' 'systemd unit passed.'
