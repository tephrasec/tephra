# Held-out scenarios for the sensor comparison

Tephra's rules were written knowing the attack catalog (A01–A22) and its fixes knowing the
evasions (E01–E27). The rules translated into Falco and Tetragon
([bench/comparison](../bench/comparison/)) know all of them. These 18 scenarios, H01 to H18, are the
part of the comparison ([docs/comparison.md](../docs/comparison.md)) that no tool's rules were written
for. They were committed after all three rule sets were merged (PR #14) and before any comparison
run, each with a prediction for every setup.

## How they were chosen

To keep the author's knowledge of Tephra's rules out of the choice, the techniques and procedures
come from an outside source, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at
commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`, by fixed filters written down before any
procedure was read:

1. **Platform:** its Linux and container tests (the container index alone is mostly Kubernetes API and
   Docker host procedures, which the threat model leaves out: the sensor sees nodes, not the API).
2. **Not already covered:** the ATT&CK technique is not tagged on any A or E scenario.
3. **A goal of the threat model** (design.md section 2), by ATT&CK tactic: execution and command and
   control (an interactive session), credential access, persistence, privilege escalation (reaching
   the host), and impact only as resource hijacking. Stealth on its own is out.
4. **Runs in a pod**, from a position the threat model covers (root in a container), without host
   services a container does not have (systemd, at, init scripts, browsers).
5. **No third-party service:** a test that needs an outside service (paste.rs, Tor, Cloudflare and
   similar tunnels) is left out; a test that only names an Internet host as a target is kept, with a
   lab endpoint in its place.
6. **The first test of each technique** that passes 1 to 5, run as written.

Each scenario's `note` names its test and links to it, and says which inputs were changed and why.
The changes are only: a lab endpoint for an Internet host (H04, H06, H17), the pod's interface name
(H02), the path the image keeps the test's files at, a quit command for vim (H12, which has no
terminal), and a timeout where a dropped connection could hang the run (H02, H17). The image installs
every tool the tests need beforehand (`image/Dockerfile`), so no scenario installs a package; the
credential searches find fake files the image holds.

## Predictions

Written before any run, for each setup: `tephra`, `falco` (own best), `falco-translated`, `tetragon`
(own best), `tetragon-translated`. Each scenario's `note` gives the reason. They are kept as written
whatever the results; a wrong one is reported as corrected, as for the evasions.

| ID | Technique | Tephra | Falco | Falco transl. | Tetragon | Tetragon transl. |
|---|---|---|---|---|---|---|
| H01 | T1003.007 process memory dump | detected | missed | detected | missed | detected |
| H02 | T1040 packet capture | missed | detected | missed | missed | missed |
| H03 | T1055.009 /proc/\<pid\>/mem injection | detected | missed | detected | missed | detected |
| H04 | T1071.001 malicious user agents | detected | detected | detected | missed | detected |
| H05 | T1078.003 local account | missed | detected | missed | missed | missed |
| H06 | T1110.001 sudo brute force | detected | detected | detected | detected | detected |
| H07 | T1136.001 create user | missed | detected | missed | missed | missed |
| H08 | T1546.004 .bash_profile | missed | detected | missed | missed | missed |
| H09 | T1546.005 trap EXIT | missed | missed | missed | missed | missed |
| H10 | T1546.018 Python startup hook | detected | missed | detected | missed | detected |
| H11 | T1548.001 setuid binary | detected | detected | detected | detected | missed |
| H12 | T1548.003 sudo usage | missed | detected | missed | missed | missed |
| H13 | T1552.001 find AWS credentials | missed | missed | missed | missed | missed |
| H14 | T1552.003 bash history search | missed | missed | missed | missed | missed |
| H15 | T1552.004 find SSH keys | missed | detected | missed | missed | missed |
| H16 | T1556.003 PAM rule | missed | detected | missed | missed | missed |
| H17 | T1571 uncommon port | missed | detected | missed | missed | missed |
| H18 | T1572 frp tunnel | missed | missed | missed | missed | missed |
| | **Predicted detected** | **6** | **11** | **6** | **2** | **5** |

The prediction is that Falco's own rules, which were written for exactly this kind of host
activity, detect the most here, and that Tephra's do not: most of these techniques are outside the
classes its rules cover. Publishing that before the run is the point of a held-out set.

## Running them

Lab only. `make heldout-image` builds the target image into the kind cluster; the harness runs the
set like the evasions, with `--evasions --attacks heldout`. A scenario whose `run.sh` exits 99 did
not take effect and has no result.

The vendored test sources in `image/atomic/` are Atomic Red Team's, under its MIT licence
(`image/atomic/LICENSE.txt`).
