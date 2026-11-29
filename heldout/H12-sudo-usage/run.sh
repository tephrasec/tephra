#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1548.003 test 1, in the victim pod.
# Exit 99: the technique did not take effect.
sudo -l
sudo cat /etc/sudoers || exit 99
sudo vim -c 'q!' /etc/sudoers </dev/null >/dev/null 2>&1
