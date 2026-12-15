#!/bin/bash
#
# Spike only: start LemonLDAP::NG as a root Podman container on an NS8
# node, behind Traefik. Configuration and sessions live in named volumes,
# so the container can be recreated. Perl modules of this directory
# (custom functions and plugins) are bind-mounted from /root/llng/perl.
#
# Usage: run-container.sh PORTAL_HOST MANAGER_HOST [PORT]
#

set -e

portal=${1:?portal host name}
manager=${2:?manager host name}
port=${3:-9180}
nproc=${NPROC:-2}   # FastCGI workers, about 60-70 MB each
image=docker.io/lemonldapng/lemonldap-ng:2.23.4

for v in llng-etc llng-conf llng-sessions llng-psessions; do
    podman volume exists "$v" || podman volume create "$v" >/dev/null
done

podman run -d --name llng --replace -p "127.0.0.1:${port}:80" \
    -e SSODOMAIN="${portal#*.}" -e PORTAL_HOSTNAME="$portal" -e MANAGER_HOSTNAME="$manager" \
    -e HANDLER_HOSTNAME=reload.llng.invalid -e IPV4_ONLY=true -e LOGLEVEL=info \
    -e PROXY_RANGE=127.0.0.1/32 -e NPROC="$nproc" \
    -v llng-etc:/etc/lemonldap-ng -v llng-conf:/var/lib/lemonldap-ng/conf \
    -v llng-sessions:/var/lib/lemonldap-ng/sessions -v llng-psessions:/var/lib/lemonldap-ng/psessions \
    -v /root/llng/perl/NS8:/usr/share/perl5/NS8:ro,Z \
    "$image"

# Traefik routes, with Let's Encrypt certificates
for route in "llng-portal:$portal" "llng-manager:$manager"; do
    api-cli run module/traefik1/set-route --data "{\"instance\":\"${route%%:*}\",\"url\":\"http://127.0.0.1:${port}\",\"host\":\"${route#*:}\",\"lets_encrypt\":true,\"http2https\":true}" >/dev/null
done
