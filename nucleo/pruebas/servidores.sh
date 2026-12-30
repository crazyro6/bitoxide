#!/bin/sh
# Servidores compatibles para las pruebas, dentro de WSL y como root. Solo se ven desde este
# equipo y sus datos se borran al pararlos.
#   vw-fase0   en 8087, sin correo
#   vw-correo  en 8088, con el buzon falso de buzon.py
#   vw-sso     en 8089, con la empresa inventada de identidad.py (8090)
set -e
imagen=docker.io/vaultwarden/server:1.38.0-alpine
arrancar() {
    nombre=$1 puerto=$2
    shift 2
    if podman container exists "$nombre"; then
        podman start "$nombre" >/dev/null
        return
    fi
    podman run -d --name "$nombre" --network host \
        -e I_REALLY_WANT_VOLATILE_STORAGE=true -e DOMAIN="http://localhost:$puerto" \
        -e ROCKET_ADDRESS=127.0.0.1 -e ROCKET_PORT="$puerto" -e SIGNUPS_ALLOWED=true \
        -e LOGIN_RATELIMIT_MAX_BURST=1000 -e UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 \
        "$@" "$imagen" >/dev/null
}
arrancar vw-fase0 8087
arrancar vw-correo 8088 -e SMTP_HOST=127.0.0.1 -e SMTP_PORT=2525 -e SMTP_SECURITY=off \
    -e SMTP_FROM=servidor@example.test
python3 "$(dirname "$0")/identidad.py" &
trap 'kill $!' EXIT
arrancar vw-sso 8089 -e SSO_ENABLED=true -e SSO_AUTHORITY=http://127.0.0.1:8090 \
    -e SSO_CLIENT_ID=pruebas -e SSO_CLIENT_SECRET=pruebas -e SSO_SIGNUPS_MATCH_EMAIL=true
python3 "$(dirname "$0")/buzon.py"
