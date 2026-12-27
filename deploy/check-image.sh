#!/usr/bin/env bash
# Builds the image, starts it on a fresh volume with the example configuration
# and puts the example proxy in front of it. Needs docker, openssl, curl and jq,
# and the free loopback ports 443 and 8080. All keys are made here and deleted.
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
name="scopexd-check-$$"
nginx=docker.io/library/nginx:1.31.11@sha256:b7045cf4e8f06ed868be035be6769cf74868104a44c0f137edb65385c9ebbae1
version="$(git rev-parse HEAD)"
work="$(mktemp -d "${TMPDIR:-/tmp}/scopexd-image.XXXXXXXX")"
fail() { printf '%s\n' "$1" >&2; exit 1; }
cleanup() {
    local status=$?
    if [[ "$status" != 0 ]]; then
        docker logs "$name" >&2 2>/dev/null || true
        docker logs "$name-proxy" >&2 2>/dev/null || true
    fi
    docker rm -f "$name" "$name-proxy" >/dev/null 2>&1 || true
    docker volume rm "$name" "$name-key" >/dev/null 2>&1 || true
    docker image rm "$name" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT

docker build -f deploy/Dockerfile --build-arg "VERSION=$version" -t "$name" .
[[ "$(docker run --rm "$name" -version)" == "$version" ]] || fail 'The image does not report its commit.'
[[ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$name")" == "$version" ]] ||
    fail 'The image label does not name its commit.'

CGO_ENABLED=0 go run ./cmd/scopex keygen log --origin scopex.example.test \
    --private "$work/log.key" --public "$work/log.pub" >/dev/null
# The key belongs to the user of the image, as docs/API.md describes. Only root
# can give a file away, so a container does it.
docker run --rm --user 0:0 -v "$work:/from:ro" -v "$name-key:/secrets" --entrypoint /bin/sh "$nginx" -c \
    'cp /from/log.key /secrets/scopex-log.key && chown 65532:65532 /secrets/scopex-log.key && chmod 0400 /secrets/scopex-log.key'

start() {
    docker run -d --name "$name" -p 127.0.0.1:8080:8080 \
        -v "$name:/data" -v "$name-key:/run/secrets:ro" -v "$PWD/deploy/config.example.json:/config.json:ro" \
        -e SCOPEXD_GOOGLE_CLIENT_SECRET=synthetic -e SCOPEXD_ENTRA_CLIENT_SECRET=synthetic \
        -e SCOPEXD_TRUSTED_PROXIES="$1" -e SCOPEXD_IP_PER_MINUTE=20 \
        "$name" -config /config.json "${@:2}" >/dev/null
    for ((attempt=0; attempt<60; attempt++)); do
        curl -fsS --noproxy '*' --max-time 5 http://127.0.0.1:8080/readyz >/dev/null 2>&1 && return
        [[ "$(docker inspect -f '{{.State.Running}}' "$name")" == true ]] || fail 'scopexd stopped during its start.'
        sleep 1
    done
    fail 'scopexd did not become ready.'
}
gateway="$(docker network inspect bridge | jq -er '.[0].IPAM.Config[] | select(.Gateway // "" | test("^[0-9.]+$")) | .Gateway')"
start "$gateway/32" -init-log
docker stop "$name" >/dev/null
docker rm "$name" >/dev/null
start "$gateway/32" # The log and the volume survive a restart without the flag.

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=scopex.example.test \
    -addext subjectAltName=DNS:scopex.example.test -keyout "$work/scopex.key" -out "$work/scopex.pem" 2>/dev/null
docker run -d --name "$name-proxy" --network host -v "$work:/etc/nginx/tls:ro" \
    -v "$PWD/deploy/nginx.conf:/etc/nginx/conf.d/default.conf:ro" "$nginx" >/dev/null
proxied=(curl -sS --noproxy '*' --max-time 10 --cacert "$work/scopex.pem" --resolve scopex.example.test:443:127.0.0.1)
for ((attempt=0; attempt<120; attempt++)); do
    "${proxied[@]}" -f https://scopex.example.test/healthz >/dev/null 2>&1 && break
    sleep 0.5
done
"${proxied[@]}" -f 'https://scopex.example.test/healthz?secret=query-marker' >/dev/null

# Every request names another client address. The limit still counts them as one.
limited=
for ((attempt=1; attempt<=40; attempt++)); do
    code="$("${proxied[@]}" -o /dev/null -w '%{http_code}' -H "X-Real-IP: 198.51.100.$attempt" https://scopex.example.test/v1/providers)"
    [[ "$code" == 429 ]] && { limited=1; break; }
done
[[ -n "$limited" ]] || fail 'A client could choose its own rate limit through the proxy.'
# Another client keeps its own share, so the proxy's address is not what counts.
[[ "$("${proxied[@]}" --interface 127.0.0.2 -o /dev/null -w '%{http_code}' https://scopex.example.test/v1/providers)" == 200 ]] ||
    fail 'All clients share one rate limit behind the proxy.'
docker exec "$name-proxy" grep -q ' /healthz ' /var/log/nginx/scopexd.access.log || fail 'The proxy did not log the requests.'
if docker exec "$name-proxy" grep -rq query-marker /var/log/nginx/; then
    fail 'The proxy logged a query string.'
fi
printf '%s\n' 'Image and proxy example passed.'
