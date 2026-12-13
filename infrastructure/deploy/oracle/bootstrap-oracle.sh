#!/usr/bin/env bash
# One-time hardening of a fresh Oracle Cloud Ubuntu 24.04 (aarch64, Ampere A1) instance.
# Run as the image's default user:
#   ssh ubuntu@<ip> 'sudo bash -s' < infrastructure/deploy/oracle/bootstrap-oracle.sh
#
# Same end state as ../bootstrap-server.sh (Docker, a `siem` deploy user, keys-only SSH, fail2ban,
# unattended upgrades, swap, only 22/80/443 reachable), adapted to Oracle's images:
#   - You log in as `ubuntu`; root's authorized_keys only prints "log in as ubuntu".
#   - Oracle ships its own iptables rules (netfilter-persistent) that reject everything except SSH.
#     Enabling ufw on top of them conflicts, so this script opens 80/443 inside those rules instead.
#     Oracle's rules for the instance metadata/iSCSI services are kept intact.
#   - Traffic is also filtered by the VCN security list; open 80/443 there too (docs/oracle-cloud.md).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
[[ "$(uname -m)" == aarch64 ]] || echo "warning: expected aarch64 (Ampere A1), found $(uname -m)" >&2
LOGIN_USER="${SUDO_USER:-ubuntu}"
KEYS="/home/${LOGIN_USER}/.ssh/authorized_keys"
[[ -s "$KEYS" ]] || { echo "no SSH keys at $KEYS" >&2; exit 1; }

apt-get update -q
apt-get upgrade -yq
apt-get install -yq ca-certificates curl fail2ban unattended-upgrades rsync jq iptables-persistent

# Firewall first, and saved before Docker is installed: rules saved after Docker starts would also
# persist Docker's own chains, which then fail to restore at boot.
open_port() { # <proto> <port>
  iptables -C INPUT -p "$1" -m state --state NEW -m "$1" --dport "$2" -j ACCEPT 2>/dev/null && return 0
  local reject
  reject="$(iptables -L INPUT --line-numbers -n | awk '$2 == "REJECT" { print $1; exit }')"
  if [[ -n "$reject" ]]; then
    iptables -I INPUT "$reject" -p "$1" -m state --state NEW -m "$1" --dport "$2" -j ACCEPT
  else
    iptables -A INPUT -p "$1" -m state --state NEW -m "$1" --dport "$2" -j ACCEPT
  fi
}
iptables -L INPUT -n | grep -q REJECT \
  || echo "warning: no Oracle REJECT rule found in INPUT; check the firewall manually" >&2
open_port tcp 80
open_port tcp 443
open_port udp 443
netfilter-persistent save

# Docker Engine + Compose plugin from Docker's apt repository
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -q
apt-get install -yq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker

# Deploy user with the login user's SSH keys; owns /opt/siem
id siem >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --groups docker siem
install -d -m 700 -o siem -g siem /home/siem/.ssh
install -m 600 -o siem -g siem "$KEYS" /home/siem/.ssh/authorized_keys
install -d -o siem -g siem /opt/siem
# Backups (docs/operations.md "Backups"): a private directory outside /opt/siem, and lingering so the deploy
# user's systemd timers run without a login session.
install -d -o siem -g siem -m 700 /var/backups/siem
loginctl enable-linger siem

# SSH: keys only, no root login
sed -i -E 's/^#?PasswordAuthentication .*/PasswordAuthentication no/; s/^#?PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config
systemctl reload ssh

systemctl enable --now fail2ban
dpkg-reconfigure -f noninteractive unattended-upgrades

# 4 GB swap: headroom for the one-at-a-time image builds on top of the running stack
if ! swapon --show | grep -q /swapfile; then
  fallocate -l 4G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "Bootstrap complete: docker $(docker --version | cut -d' ' -f3 | tr -d ,), user 'siem', $(nproc) cores, $(free -g | awk '/Mem:/{print $2}') GB RAM."
iptables -L INPUT -n --line-numbers | sed -n '1,12p'
