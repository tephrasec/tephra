#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1546.005 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
rm -f /tmp/art-fish.txt
bash -c 'trap "nohup sh /opt/atomic/T1546.005/src/echo-art-fish.sh" EXIT'
sleep 1
test -f /tmp/art-fish.txt || exit 99
