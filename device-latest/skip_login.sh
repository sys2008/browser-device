#!/bin/sh
# Boot hook: called by /etc/init.d/S99_run_test_scripts.
#
# Fix repeated RDFZ_Web captive-portal authentication:
# wifi-manager runs `udhcpc -i wlan0 ...` on every Wi-Fi connect/resume while
# dhcpcd also manages wlan0.  udhcpc adds a second IPv4 address (from DHCP
# server 172.16.16.100); that IP is not authenticated on the portal, so traffic
# egressing from it is redirected to the portal login page.  Each suspend /
# resume or reconnect therefore makes the pen look unauthenticated again.
#
# Keep dhcpcd as the only DHCP client:
#   1. bind-mount a no-op script over udhcpc's default config script
#      (the root filesystem is read-only erofs);
#   2. remove any extra IPv4 address on wlan0, keeping only the address used
#      as the source of the default route (managed by dhcpcd), and keep
#      watching while the system runs (including across suspend/resume).
#
# Also make MTP scanning safe: bind-mount a wrapper over /usr/bin/mtp-server
# that runs the real binary in a private mount namespace with
# /userdisk/debian masked by an empty tmpfs (see /userdisk/mtp_fix).
# Without this, the chroot's recursive bind mounts under /userdisk/debian make
# the MTP directory scan recurse forever and the PC cannot open /userdisk.
# Bind a fixed S98usbdevice too: BusyBox start-stop-daemon's original
# --startas /bin/bash refuses to launch if any bash process is already running.

NOOP=/userdisk/udhcpc-noop.sh
UDHCPC_SCRIPT=/usr/share/udhcpc/default.script
MTP_WRAPPER=/userdisk/mtp_fix/mtp-server-wrapper
MTP_SCRIPT=/usr/bin/mtp-server
USB_DEVICE_SCRIPT=/usr/bin/S98usbdevice
USB_DEVICE_FIXED=/userdisk/mtp_fix/S98usbdevice

if [ -f "$NOOP" ] && [ -f "$UDHCPC_SCRIPT" ]; then
    if ! grep -q " $UDHCPC_SCRIPT " /proc/mounts 2>/dev/null; then
        mount --bind "$NOOP" "$UDHCPC_SCRIPT" 2>/dev/null
    fi
fi

if [ -x "$MTP_WRAPPER" ] && [ -f "$MTP_SCRIPT" ]; then
    if ! grep -q " $MTP_SCRIPT " /proc/mounts 2>/dev/null; then
        mount --bind "$MTP_WRAPPER" "$MTP_SCRIPT" 2>/dev/null
    fi
fi

if [ -x "$USB_DEVICE_FIXED" ] && [ -f "$USB_DEVICE_SCRIPT" ]; then
    if ! grep -q " $USB_DEVICE_SCRIPT " /proc/mounts 2>/dev/null; then
        mount --bind "$USB_DEVICE_FIXED" "$USB_DEVICE_SCRIPT" 2>/dev/null
    fi
fi

# If mdev started MTP before this hook bound the wrappers, that instance is
# still scanning from the host mount namespace.  Restart it once via the fixed
# init script so it comes up inside the private namespace with the mask.
pid1_mnt=$(readlink /proc/1/ns/mnt 2>/dev/null)
for pid in $(ps | grep '[m]tp-server' | awk '{print $1}'); do
    mtp_mnt=$(readlink "/proc/$pid/ns/mnt" 2>/dev/null)
    if [ -n "$pid1_mnt" ] && [ "$mtp_mnt" = "$pid1_mnt" ]; then
        "$USB_DEVICE_SCRIPT" restart >/dev/null 2>&1
        break
    fi
done

guard_once() {
    keep=$(ip -4 route show default dev wlan0 2>/dev/null |
        awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')
    # Cold-boot race: wifi-manager's stock udhcpc can run before this hook
    # installs the no-op script and add its address plus a default route
    # without a src hint.  Prefer dhcpcd's dynamic address (stock udhcpc's
    # address lacks the dynamic flag), then fall back to any connected-route
    # src, so the extra stock-udhcpc address is still removed.
    if [ -z "$keep" ]; then
        keep=$(ip -4 -o addr show dev wlan0 2>/dev/null |
            awk '$0 ~ / dynamic / {split($4, a, "/"); print a[1]; exit}')
    fi
    if [ -z "$keep" ]; then
        keep=$(ip -4 route show dev wlan0 2>/dev/null |
            awk '$1 != "default" {for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')
    fi
    if [ -n "$keep" ]; then
        ip -4 -o addr show dev wlan0 2>/dev/null |
            awk '{print $4}' | while read -r cidr; do
                [ -n "$cidr" ] || continue
                addr=${cidr%%/*}
                if [ "$addr" != "$keep" ]; then
                    ip addr del "$cidr" dev wlan0 2>/dev/null
                fi
            done
    fi
}

guard_loop() {
    while :; do
        guard_once
        sleep 2
    done
}

# Remove any pre-hook duplicate address before starting the portal watcher so
# its first probe/login uses the surviving dhcpcd address.
guard_once

# Start the RDFZ_Web captive-portal auto-login watcher (sniffs the next
# successful browser login to save credentials; auto re-authenticates when
# the portal intercepts traffic again).  See /userdisk/portal_auto/.
PORTAL_AUTO=/userdisk/portal_auto/portal_auto.pl
if [ -f "$PORTAL_AUTO" ] && [ -x /bin/perl ]; then
    portal_pid=
    if [ -f /userdisk/portal_auto/daemon.pid ]; then
        portal_pid=$(cat /userdisk/portal_auto/daemon.pid 2>/dev/null)
    fi
    if [ -z "$portal_pid" ] || ! kill -0 "$portal_pid" 2>/dev/null; then
        ( LC_ALL=C LANG=C setsid /bin/perl "$PORTAL_AUTO" daemon </dev/null >/dev/null 2>&1 & )
    fi
fi

guard_loop &
wait
