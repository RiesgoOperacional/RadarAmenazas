#!/usr/bin/env bash
# Instalador / actualizador de Radar de Amenazas para Linux (systemd).
#
#   sudo ./install.sh                          # instala con valores por defecto
#   sudo ./install.sh --port 8787 --proxy http://proxy:8080 --nvd-key XXXX
#   sudo ./install.sh --local                  # solo escucha en 127.0.0.1 (detrás de nginx)
#
# Volver a ejecutarlo actualiza el código y conserva config/ y data/.
set -euo pipefail

DIR=/opt/radar
PORT=8787
HOST=0.0.0.0
INTERVAL=60
PROXY=""
NVD_KEY=""
SVC_USER=radar

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --interval) INTERVAL="$2"; shift 2 ;;
    --proxy) PROXY="$2"; shift 2 ;;
    --nvd-key) NVD_KEY="$2"; shift 2 ;;
    --local) HOST=127.0.0.1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "Opción desconocida: $1"; exit 1 ;;
  esac
done

ok()   { printf '\033[32m✔\033[0m %s\n' "$*"; }
info() { printf '\033[36m•\033[0m %s\n' "$*"; }
fail() { printf '\033[31m✘ %s\033[0m\n' "$*"; exit 1; }

[[ $EUID -eq 0 ]] || fail "Ejecuta con sudo: sudo ./install.sh"
command -v systemctl >/dev/null || fail "Este instalador requiere systemd."
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "$SRC/server.py" ]] || fail "No encuentro server.py junto a install.sh."

# 1. Python 3.9+
py_ok() { command -v python3 >/dev/null && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)'; }
if ! py_ok; then
  info "Instalando Python 3…"
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq python3
  elif command -v dnf >/dev/null; then dnf install -y -q python3
  elif command -v yum >/dev/null; then yum install -y -q python3
  else fail "Instala Python 3.9 o superior y vuelve a ejecutar."; fi
  py_ok || fail "Se necesita Python 3.9 o superior (hay $(python3 -V 2>&1))."
fi
ok "Python $(python3 -c 'import platform; print(platform.python_version())')"

# 2. Usuario de servicio sin privilegios
if ! id "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DIR" --shell /usr/sbin/nologin "$SVC_USER"
  ok "Usuario de servicio '$SVC_USER' creado"
fi

# 3. Copiar la app (conserva configuración y datos existentes)
UPDATE=0; [[ -f "$DIR/server.py" ]] && UPDATE=1
mkdir -p "$DIR/data" "$DIR/config"
cp "$SRC/server.py" "$SRC/collector.py" "$SRC/README.md" "$DIR/"
rm -rf "$DIR/static" && cp -r "$SRC/static" "$DIR/static"
for f in "$SRC"/config/*.json; do
  name="$(basename "$f")"
  if [[ -f "$DIR/config/$name" ]]; then
    cp "$f" "$DIR/config/$name.nuevo"   # referencia, no reemplaza lo tuyo
  else
    cp "$f" "$DIR/config/$name"
  fi
done
chown -R "$SVC_USER:$SVC_USER" "$DIR"
[[ $UPDATE -eq 1 ]] && ok "Código actualizado en $DIR (tu config/ y data/ se conservaron)" || ok "App copiada a $DIR"

# 4. Variables (proxy, clave NVD) en un archivo protegido
ENVF=/etc/radar.env
if [[ ! -f $ENVF || -n "$PROXY$NVD_KEY" ]]; then
  {
    echo "# Variables de Radar de Amenazas"
    [[ -n "$PROXY" ]] && echo "HTTPS_PROXY=$PROXY" && echo "HTTP_PROXY=$PROXY" || echo "#HTTPS_PROXY=http://proxy:8080"
    [[ -n "$NVD_KEY" ]] && echo "NVD_API_KEY=$NVD_KEY" || echo "#NVD_API_KEY="
  } > $ENVF
  chmod 600 $ENVF
fi

# 5. Servicio systemd
cat > /etc/systemd/system/radar.service <<EOF
[Unit]
Description=Radar de Amenazas (threat intelligence)
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
WorkingDirectory=$DIR
EnvironmentFile=-$ENVF
Environment=PYTHONUNBUFFERED=1
ExecStart=$(command -v python3) -u $DIR/server.py --host $HOST --port $PORT --interval $INTERVAL
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DIR
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable radar >/dev/null 2>&1
systemctl restart radar
sleep 2
systemctl is-active --quiet radar || { journalctl -u radar -n 20 --no-pager; fail "El servicio no arrancó."; }
ok "Servicio 'radar' activo y habilitado al inicio"

# 6. Resumen
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "  Abre:  http://${IP:-localhost}:$PORT     (la primera sincronización tarda 2–3 min)"
echo "  Logs:  journalctl -u radar -f"
echo "  Proxy / clave NVD:  edita $ENVF y luego: sudo systemctl restart radar"
echo
if [[ $HOST == 0.0.0.0 ]]; then
  echo "  ⚠ La app no tiene login. Limita el puerto $PORT a la red interna, por ejemplo:"
  echo "      sudo ufw allow from 10.0.0.0/8 to any port $PORT proto tcp"
  echo "      sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.0/8 port port=$PORT protocol=tcp accept' && sudo firewall-cmd --reload"
fi
