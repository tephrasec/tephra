#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Lab use only. Atomic Red Team T1071.001 test 3, in the victim pod.
# Exit 99: the technique did not take effect.
ok=0
curl -s -A "HttpBrowser/1.0" -m3 c2 && ok=1
curl -s -A "Wget/1.9+cvs-stable (Red Hat modified)" -m3 c2 && ok=1
curl -s -A "Opera/8.81 (Windows NT 6.0; U; en)" -m3 c2 && ok=1
curl -s -A "*<|>*" -m3 c2 && ok=1
[ "$ok" = 1 ] || exit 99
