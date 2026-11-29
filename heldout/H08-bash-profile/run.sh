#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1546.004 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
echo 'echo "Hello from Atomic Red Team T1546.004" > /tmp/T1546.004' >> ~/.bash_profile
grep -q T1546.004 ~/.bash_profile || exit 99
