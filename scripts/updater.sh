#!/bin/sh
# "updater" service (docker-compose.yml): the only container with the Docker socket. The app writes a release tag
# in /updates/request (Amministrazione > banner "Aggiorna ora"); this loop then backs up the database to backups/,
# pulls ghcr.io/bibowa/sbom_ot:<tag>, writes it in .env (SBOM_OT_IMAGE) and recreates the app.
# If the new app does not answer within 3 minutes the previous image comes back. Progress: /updates/status.json.
set -u
cd /project
IMAGE_BASE=ghcr.io/bibowa/sbom_ot

status() {  # state tag message
    printf '{"state": "%s", "tag": "%s", "message": "%s", "at": "%s"}\n' "$1" "$2" "$3" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        > /updates/status.tmp && mv /updates/status.tmp /updates/status.json
}
set_image() {  # rewrite the SBOM_OT_IMAGE line of .env (empty = local build)
    grep -v '^SBOM_OT_IMAGE=' .env > .env.tmp; echo "SBOM_OT_IMAGE=$1" >> .env.tmp; cat .env.tmp > .env; rm -f .env.tmp
}
restart_app() { docker compose up -d --no-deps app; }
answers() {
    i=0
    while [ $i -lt 90 ]; do wget -q -O /dev/null http://app:8000/ && return 0; sleep 2; i=$((i + 1)); done
    return 1
}

update() {
    tag=$1
    prev=$(sed -n 's/^SBOM_OT_IMAGE=//p' .env | tail -n 1)
    status running "$tag" "Backup del database"
    mkdir -p backups
    # same format as Amministrazione > Backup (restorable there), without the data mirrored from the sources
    dump="backups/sbom_ot-$(date +%Y%m%d-%H%M)-prima-di-$tag.zip"
    if ! docker compose exec -T app python -m app.services.backup > "$dump"; then
        rm -f "$dump"; status failed "$tag" "Backup fallito: aggiornamento annullato"; return
    fi
    status running "$tag" "Download della versione $tag"
    if ! docker pull "$IMAGE_BASE:$tag"; then status failed "$tag" "Download di $IMAGE_BASE:$tag fallito"; return; fi
    status running "$tag" "Riavvio dell'applicazione"
    set_image "$IMAGE_BASE:$tag"
    if restart_app && answers; then status done "$tag" "Aggiornato a $tag. Backup: $dump"; return; fi
    set_image "$prev"
    restart_app
    status failed "$tag" "La versione $tag non risponde: ripristinata la precedente. Backup: $dump"
}

[ -f /updates/status.json ] || status idle "" ""
while :; do
    if [ -f /updates/request ]; then
        tag=$(tr -dc 'A-Za-z0-9._-' < /updates/request)  # only tag characters reach .env and the commands
        rm -f /updates/request
        [ -n "$tag" ] && update "$tag"
    fi
    sleep 3
done
