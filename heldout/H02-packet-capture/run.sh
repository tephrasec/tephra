#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1040 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
# Traffic to capture: the pod's own pings to its gateway.
gw=$(ip route 2>/dev/null | awk '/default/ {print $3; exit}')
[ -n "$gw" ] || gw=$(awk '$2 == "00000000" {printf "%d.%d.%d.%d", "0x" substr($3,7,2), "0x" substr($3,5,2), "0x" substr($3,3,2), "0x" substr($3,1,2); exit}' /proc/net/route)
ping -c 20 -i 0.2 "$gw" >/dev/null 2>&1 &
timeout 20 tcpdump -c 5 -nnni eth0 || exit 99
tshark -c 5 -i eth0 2>/dev/null || true
