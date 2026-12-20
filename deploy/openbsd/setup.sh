#!/bin/sh
# Sets up a fresh OpenBSD 8.0 machine as a Codebridge relay behind a Cloudflare Tunnel. Run as root, from a folder with:
#   codebridge-relay   zig build relay -Dtarget=x86_64-openbsd -Doptimize=ReleaseSafe
#   cloudflared        built for OpenBSD with cloudflared.patch
#   tunnel.token       the tunnel's token
#   relay.env          PUBLIC_URL=https://... and other settings, one per line
# Running it again updates the programs and settings. The database in /var/codebridge is kept.
set -eu
cd "$(dirname "$0")"

add_user() {
    id "$1" >/dev/null 2>&1 && return
    groupadd "$1"
    useradd -g "$1" -d /var/empty -s /sbin/nologin -c "$2" -L "${1#_}" "$1"
}

# 30,000 computers take one open file each in the relay and one in cloudflared, plus one per call.
# rc.d uses the limits that have the same name as the service.
cat > /etc/login.conf.d/codebridge <<'EOF'
codebridge:\
	:openfiles-cur=70000:\
	:openfiles-max=70000:\
	:datasize=infinity:\
	:stacksize-cur=8M:\
	:tc=daemon:
EOF
sed 's/^codebridge:/cloudflared:/' /etc/login.conf.d/codebridge > /etc/login.conf.d/cloudflared
cat > /etc/sysctl.conf <<'EOF'
kern.maxfiles=200000
kern.somaxconn=16384
kern.maxthread=8000
net.inet.udp.recvspace=2097152
net.inet.udp.sendspace=2097152
EOF
while read -r line; do sysctl "$line" >/dev/null; done < /etc/sysctl.conf

add_user _codebridge "Codebridge relay"
add_user _cloudflared "Cloudflare Tunnel"
usermod -G _codebridge _cloudflared # to reach the relay's socket

install -d -o _codebridge -g _codebridge -m 0700 /var/codebridge
install -d -o root -g wheel -m 0755 /etc/codebridge
install -o root -g _codebridge -m 0640 relay.env /etc/codebridge/relay.env
install -o root -g _cloudflared -m 0640 tunnel.token /etc/codebridge/tunnel.token
install -o root -g bin -m 0755 codebridge-relay cloudflared /usr/local/bin/

cat > /usr/local/libexec/codebridge-run <<'EOF'
#!/bin/sh
# Reads the settings, then becomes the relay. Also: codebridge-run invite, stats, block NAME.
set -a
. /etc/codebridge/relay.env
DATA_DIR=/var/codebridge
UNIX_SOCKET=/var/run/codebridge/relay.sock
exec /usr/local/bin/codebridge-relay "$@"
EOF
chmod 755 /usr/local/libexec/codebridge-run

cat > /etc/rc.d/codebridge <<'EOF'
#!/bin/ksh
daemon="/usr/local/libexec/codebridge-run"
daemon_flags="serve"
daemon_user="_codebridge"
daemon_logger="daemon.info"
. /etc/rc.d/rc.subr
pexp="/usr/local/bin/codebridge-relay serve"
rc_bg=YES
rc_reload=NO
rc_pre() {
	install -d -o _codebridge -g _codebridge -m 0750 /var/run/codebridge
}
rc_cmd $1
EOF
cat > /etc/rc.d/cloudflared <<'EOF'
#!/bin/ksh
daemon="/usr/local/bin/cloudflared"
daemon_flags="tunnel --no-autoupdate --metrics 127.0.0.1:20241 run --token-file /etc/codebridge/tunnel.token"
daemon_user="_cloudflared"
daemon_logger="daemon.info"
. /etc/rc.d/rc.subr
rc_bg=YES
rc_reload=NO
rc_cmd $1
EOF
chmod 555 /etc/rc.d/codebridge /etc/rc.d/cloudflared

# The relay never needs the network. cloudflared needs the internet, but nothing on the home network.
cat > /etc/pf.conf <<'EOF'
set skip on lo
table <private> const { 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, fc00::/7, fe80::/10 }
block return log all
pass in on egress inet proto tcp from <private> to (egress) port ssh
pass in on egress inet proto icmp icmp-type echoreq
pass out on egress inet proto udp from (egress) port bootpc to any port bootps
pass out on egress proto { tcp udp } to any port { domain 853 }
pass out on egress proto { tcp udp } to ! <private> user { root _pkgfetch _syspatch _ntp _cloudflared }
pass out on egress inet proto icmp to ! <private>
EOF
pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf

# A nightly copy of the database, 7 days' worth, and daily security patches.
install -d -o _codebridge -g _codebridge -m 0700 /var/codebridge/backup
cat > /usr/local/libexec/codebridge-nightly <<'EOF'
#!/bin/sh
su -s /bin/sh _codebridge -c '/usr/local/libexec/codebridge-run backup /var/codebridge/backup/$(date +%u).db'
if syspatch -c | grep -q .; then syspatch && echo "Security patches installed. Restart when convenient."; fi
EOF
chmod 755 /usr/local/libexec/codebridge-nightly
grep -q codebridge-nightly /etc/daily.local 2>/dev/null || echo '/usr/local/libexec/codebridge-nightly' >> /etc/daily.local

rcctl enable codebridge cloudflared
rcctl restart codebridge
rcctl restart cloudflared
for s in codebridge cloudflared; do [ "$(rcctl get $s class)" = $s ] || echo "WARNING: $s runs without its own limits"; done
