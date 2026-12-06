#!/usr/bin/env bash
# Crée les Releases GitHub (v1.0.0, v1.0.1, v1.0.2) avec assets, via l'API + token du credential helper.
set -e
cd /d/Mistral/Antivirus
TOKEN=$(printf 'protocol=https\nhost=github.com\n\n' | git credential fill 2>/dev/null | awk -F= '/^password=/{print $2}')
[ -z "$TOKEN" ] && { echo "pas de token"; exit 1; }
API="https://api.github.com/repos/Arian041/SentinelAV"
H="Authorization: Bearer $TOKEN"

make_release() {
  local tag="$1" name="$2" body="$3"; shift 3
  # release existe déjà ?
  local existing=$(curl -s -H "$H" "$API/releases/tags/$tag" | python -c "import sys,json; d=json.load(sys.stdin); print(d.get('id',''))" 2>/dev/null)
  if [ -n "$existing" ]; then
    echo "release $tag existe déjà (id=$existing), on complète les assets"
    RID="$existing"
  else
    RID=$(curl -s -X POST -H "$H" -H "Content-Type: application/json" "$API/releases" \
      -d "{\"tag_name\":\"$tag\",\"name\":\"$name\",\"body\":$(python -c "import json,sys; print(json.dumps(sys.argv[1]))" "$body"),\"draft\":false,\"prerelease\":false}" \
      | python -c "import sys,json; print(json.load(sys.stdin)['id'])")
    echo "release $tag créée (id=$RID)"
  fi
  # upload des assets passés en argument
  for asset in "$@"; do
    [ -f "$asset" ] || continue
    local fname=$(basename "$asset")
    local ct="application/octet-stream"
    case "$fname" in *.zip) ct="application/zip";; *.exe) ct="application/vnd.microsoft.portable-executable";; esac
    curl -s -X POST -H "$H" -H "Content-Type: $ct" \
      "https://uploads.github.com/repos/Arian041/SentinelAV/releases/$RID/assets?name=$fname" \
      --data-binary "@$asset" | python -c "import sys,json; d=json.load(sys.stdin); print('  asset:', d.get('name'), d.get('size'), 'octets')"
  done
}

make_release "v1.0.0" "SentinelAV v1.0.0 — première release publique" \
  "Antivirus open-source multi-couches (Python, zéro dépendance) : signatures hash, 47 règles de chaînes, heuristique PE maison, Authenticode, quarantaine, moniteur temps réel, scan planifié, recommandations en langage clair, GUI+CLI, i18n, thèmes. 41 tests. Installeur : installer/install.ps1." \
  "releases/SentinelAV-v1.0.0-windows.exe" "releases/SentinelAV-v1.0.0.zip"

make_release "v1.0.1" "SentinelAV v1.0.1 — protection web, RansomGuard, moniteur de processus, pare-feu" \
  "Ajoute : anti-phishing (vérif d'URL + extension Chrome + serveur local), RansomGuard (détection de chiffrement massif), moniteur de processus suspects non signés, pare-feu applicatif netsh. 48 tests." \
  "releases/SentinelAV-v1.0.1-windows.exe" "releases/SentinelAV-v1.0.1.zip"

echo "RELEASES v1.0.0/v1.0.1 OK"
