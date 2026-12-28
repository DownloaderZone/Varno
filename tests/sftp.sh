#!/usr/bin/env bash
# Isolated loopback OpenSSH on the disposable Linux runner.
set -euo pipefail
bin=$(realpath "$1")
tmp=$(mktemp -d "$HOME/varno-sftp.XXXXXXXX")
cd "$tmp"
cleanup() {
  if [[ -s sshd.pid ]]; then sudo kill "$(cat sshd.pid)" || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
if [[ ! -x /usr/sbin/sshd ]]; then sudo apt-get install -y openssh-server; fi
sudo mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f server
ssh-keygen -q -t ed25519 -N '' -f client
cat >sshd.conf <<EOF
ListenAddress 127.0.0.1
Port 22339
HostKey $tmp/server
PidFile $tmp/sshd.pid
AllowUsers $(id -un)
AuthorizedKeysFile $tmp/client.pub
AuthenticationMethods publickey
UsePAM yes
PasswordAuthentication no
DisableForwarding yes
ForceCommand internal-sftp
Subsystem sftp internal-sftp
EOF
sudo /usr/sbin/sshd -f "$tmp/sshd.conf"
head -c 4194304 /dev/urandom > original
echo "[127.0.0.1]:22339 $(cat server.pub)" > known_hosts
echo "[127.0.0.1]:22339 $(cat client.pub)" > wrong_hosts
args=(--no-conf --no-netrc --no-proxy='*' --ssh-private-key=client -m1 -x3 -s3 -k64K
      --piece-length=64K "--checksum=sha-256=$(sha256sum original | cut -d' ' -f1)"
      -o result "sftp://$(id -un)@127.0.0.1:22339$tmp/original")
if "$bin" --ssh-known-hosts=wrong_hosts "${args[@]}"; then exit 1; fi
test ! -e result
"$bin" --ssh-known-hosts=known_hosts "${args[@]}"
cmp original result
