#!/bin/sh
# Compatible servers for the tests, inside WSL and as root. They are only visible from this computer
# and their data is deleted when they stop.
#   vw-main  on 8087, without email
#   vw-mail  on 8088, with the fake mailbox in mailbox.py
#   vw-sso   on 8089, with the made-up company in identity.py (8090)
set -e
image=docker.io/vaultwarden/server:1.38.0-alpine
start() {
    name=$1 port=$2
    shift 2
    if podman container exists "$name"; then
        podman start "$name" >/dev/null
        return
    fi
    podman run -d --name "$name" --network host \
        -e I_REALLY_WANT_VOLATILE_STORAGE=true -e DOMAIN="http://localhost:$port" \
        -e ROCKET_ADDRESS=127.0.0.1 -e ROCKET_PORT="$port" -e SIGNUPS_ALLOWED=true \
        -e LOGIN_RATELIMIT_MAX_BURST=1000 -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 \
        "$@" "$image" >/dev/null
}
start vw-main 8087
start vw-mail 8088 -e SMTP_HOST=127.0.0.1 -e SMTP_PORT=2525 -e SMTP_SECURITY=off \
    -e SMTP_FROM=server@example.test
python3 "$(dirname "$0")/identity.py" &
trap 'kill $!' EXIT
start vw-sso 8089 -e SSO_ENABLED=true -e SSO_AUTHORITY=http://127.0.0.1:8090 \
    -e SSO_CLIENT_ID=tests -e SSO_CLIENT_SECRET=tests -e SSO_SIGNUPS_MATCH_EMAIL=true
python3 "$(dirname "$0")/mailbox.py"
