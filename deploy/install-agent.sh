#!/usr/bin/env bash
# Install the PikoProbe agent as a systemd service.
#
#   sudo bash install-agent.sh ./pikoprobe-agent https://probe.example.com ppe_TOKEN [agent flags...]
#
# Extra flags are passed to the enrollment, for example:
#   -name fra-1 -city Frankfurt -country DE -provider "Example Hosting"
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root." >&2
  exit 1
fi
if [ $# -lt 3 ]; then
  echo "Usage: $0 BINARY CONTROLLER_URL TOKEN [agent flags...]" >&2
  exit 2
fi
bin="$1"; controller="$2"; token="$3"; shift 3
here="$(cd "$(dirname "$0")" && pwd)"

install -m 0755 "$bin" /usr/local/bin/pikoprobe-agent
id pikoprobe >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin pikoprobe
install -d -m 0700 -o pikoprobe -g pikoprobe /var/lib/pikoprobe-agent

if [ ! -f /var/lib/pikoprobe-agent/state.json ]; then
  runuser -u pikoprobe -- /usr/local/bin/pikoprobe-agent \
    -state-dir /var/lib/pikoprobe-agent -controller "$controller" -token "$token" -enroll-only "$@"
fi

install -m 0644 "$here/pikoprobe-agent.service" /etc/systemd/system/pikoprobe-agent.service
systemctl daemon-reload
systemctl enable --now pikoprobe-agent
systemctl --no-pager status pikoprobe-agent | head -5
