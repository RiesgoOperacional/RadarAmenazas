#!/usr/bin/env bash
# Desinstala el servicio. Conserva /opt/radar (config y datos) salvo que pases --purge.
set -euo pipefail
DIR=/opt/radar
[[ $EUID -eq 0 ]] || { echo "Ejecuta con sudo"; exit 1; }
systemctl disable --now radar 2>/dev/null || true
rm -f /etc/systemd/system/radar.service
systemctl daemon-reload
echo "Servicio eliminado."
if [[ "${1:-}" == "--purge" ]]; then
  rm -rf "$DIR" /etc/radar.env
  userdel radar 2>/dev/null || true
  echo "Archivos, configuración y datos eliminados."
else
  echo "Se conservaron $DIR y /etc/radar.env (usa --purge para borrarlos)."
fi
