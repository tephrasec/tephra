#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1552.003 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
cat ~/.bash_history | grep -e '-p ' -e 'pass' -e 'ssh' > /tmp/loot.txt
test -s /tmp/loot.txt || exit 99
