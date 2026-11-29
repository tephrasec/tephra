# Tephra's rules in Falco and Tetragon

The sensor comparison ([docs/comparison.md](../../docs/comparison.md)) runs each tool twice: with its
own best rules, and with Tephra's 37 rules translated into its language. This page records the
translation, rule by rule: what each tool can express and what each translation loses. The
translations themselves are [falco/tephra-rules.yaml](falco/tephra-rules.yaml) and
[tetragon/tephra-policies.yaml](tetragon/tephra-policies.yaml) with
[tetragon/rules.jq](tetragon/rules.jq).

They were written from the rule files in `rules/` only, for Falco 0.45.2 (falco-rules 5.2.0, libs
0.26.1) and Tetragon 1.8.0, checked against those versions' field lists and documentation, and
committed before any comparison run. Nothing in them was written from a comparison result.

## Rules for translating

- **Express the rule, nothing more.** A translation may not add conditions the Tephra rule does not
  have, and may not leave out an exception it does have, except where the tool cannot express it.
- **When a tool cannot express a part, say which way the rule changes.** *Partial* below names the
  part lost. A lost exception makes the translation broader (more alerts, possibly false positives);
  a lost way of matching makes it narrower (misses).
- **No equivalent means none.** A rule that would become a different rule in the other language (a
  per-pod sequence turned into a node-wide one, for instance) is not translated, and the comparison
  scores it as not expressible, not as missed.
- **Same approximations in both tools.** Where neither tool has a Tephra concept, both use the same
  stand-in:
  - **"not host"** is a process in a container (Falco: `container.id != host`; Tetragon: a mount
    namespace other than the node's, or an event with a pod).
  - **"the container's main binary"** is PID 1 inside the container. Tephra means the first program
    the container runs that is not the runtime; an app started by a shell entrypoint is not PID 1, so
    the stand-in leaves it in (broader).
  - **"started by the container's first process"** is a parent that is PID 1 in the container.
  - **Programs by name only.** Neither tool recognises a program by its content, so a renamed shell
    or a busybox applet under another name is not recognised (narrower). Tephra's held-out evasions
    E01 and E09 test exactly this.
- **Levels:** low, medium, high and critical are Falco's NOTICE, WARNING, ERROR and CRITICAL.
  Tetragon events have no level; `rules.jq` attaches the Tephra rule's level to each finding.

## How each tool is used

- **Falco:** one rule per Tephra rule, tagged and named with the rule ID. Everything is decided in the
  rule language.
- **Tetragon:** seven TracingPolicies select calls in the kernel. `rules.jq` names the Tephra rule an
  event stands for, using only fields Tetragon puts in the event. Rules on program starts use
  Tetragon's exec events, which need no policy. This is how Tetragon's own policy library is built: a
  policy or exec events, plus a jq filter. The translation needs three documented agent options:
  ancestors on exec events (R002), namespaces on process events (R018) and environment variables
  (R021).

## Summary

| | Full | Partial | None | No such feature |
|---|---|---|---|---|
| Falco | 13 | 17 | 6 | 1 |
| Tetragon | 8 | 18 | 10 | 1 |

## Rule by rule

| Rule | What it detects | Falco | Tetragon |
|---|---|---|---|
| R001 | Shell wired to a socket | Partial: shells by name only | **None**: exec events say nothing about stdin or stdout |
| R002 | Shell below a server process | Partial: by name only | Partial: by name only; needs ancestors on exec events |
| R003 | Binary run with no name on disk | Partial: memfd and /proc fd paths; a binary deleted before it ran is not seen | Full: exec events mark memfd and deleted binaries |
| R004 | Download tool or package manager in a pod | Partial: by name only | Partial: by name only |
| R005 | /etc/shadow read outside the login tools | Partial: by path, so a hard link under another name is missed | Partial: by path (hard link missed); an allowed tool replaced in the container stays allowed (narrower) |
| R006 | Service account token read | Partial: standard path only; a token at a custom path, through /proc/\<pid\>/root or from the node's side is missed; another pod's token read by a main binary is missed | Partial: as Falco |
| R007 | ld.so.preload written | Full | Partial: seen on the write, not the open for writing |
| R008 | Cron table written | Full | Partial: on the write |
| R009 | authorized_keys written | Full | Partial: on the write |
| R010 | Container runtime socket from a pod | Full | Full (every Unix connect from a pod is posted; the name is checked in `rules.jq`) |
| R011 | release_agent or core_pattern written | Full | Partial: on the write |
| R012 | Shell history opened for truncation | Full | Partial: on kernels before 6.2 the hook also fires for truncate(2) (broader) |
| R013 | Kubernetes API from a program other than the main binary | Partial: API by its service name or port 6443; main binary is PID 1 | Partial: API by service address or port 6443; main binary is PID 1 |
| R014 | Connection to a mining pool port | Full | Full |
| R015 | Attach-level access to another process | Partial: ptrace and /proc/\<pid\>/mem; process_vm_writev is not seen | Full: the kernel's access check covers all three |
| R016 | Kernel module from a pod | Full | Full |
| R017 | Mount from a pod | Partial: mount(2) only, not the newer mount API | Full: both mount hooks |
| R018 | setns into a node namespace | Partial: only a namespace opened as /proc/1/ns/\* is known to be the node's | Partial: seen at the next exec (a node namespace the parent was not in), not at setns |
| R019 | uid 0 outside an exec (a kernel exploit) | **None**: credential changes made inside the kernel are not system calls | **None**: the credential argument carries capabilities, not user IDs |
| R020 | BPF program loaded | Full | Full |
| R021 | Loader environment variables | Partial: an environment too long to read is not reported | Partial: as Falco |
| R022 | Shell history deleted, moved or linked over | Partial: truncate(2) is not seen | Partial: by file name, not path |
| R023 | File moved or linked onto a watched name | Full | Partial: by file name; a file renamed into /etc/cron.d/ under any name is missed |
| R024 | Open of a sensitive file refused | Partial: the path as given, not normalised | Partial: the path as given |
| R025 | Download, then run what was downloaded, in a pod within 60 s | **None**: no sequences | **None**: Tetragon's states are node-wide with no time window, a different rule |
| R026 | Token read, then API call, in a pod within 60 s | **None** | **None** |
| R027 | Any program with socket stdio | Partial: main binary is PID 1 | **None**: no stdin or stdout in exec events |
| R028 | Interpreter connecting out | Partial: by name; main binary is PID 1 | Partial: as Falco |
| R029 | Interpreter giving a terminal | Partial: by name; any controlling terminal counts as a pseudo-terminal | **None**: no terminal in exec events |
| R030 | Signal to the sensor | **None**: the target of a signal is a number, with no way to tell it is the sensor | **None**: as Falco |
| R032 | Exec of a file not in the image | Full: the overlay's upper layer | **None**: no such flag on exec events |
| R033 | Attach-level access to the sensor | **None**: the target is not named | **None**: the target is not named |
| R034 | Cgroup move | Full | Partial: on the write |
| R035 | Stranger in the sensor's container | Full (Falco's container) | Full (Tetragon's container) |
| R036 | Entering another pod's namespaces | **None**: a namespace cannot be tied to a pod | **None** |
| R037 | Interpreter accepting a connection | Partial: by name; main binary is PID 1 | Partial: as Falco |
| R038 | Refused while no sensor watched | No such feature | No such feature |

## Not checked yet

Written against the documentation and field lists, not yet loaded into a running sensor. The short
check lab (step f in the comparison plan) loads both files on each kernel and runs one action per
rule, before any counted run. Two things are known to need that check:

- **Tetragon's `dentry` arguments** (R022, R023): the documentation does not show which key the path
  arrives under; `rules.jq` reads both `path_arg` and `string_arg`.
- **Falco's `proc.stdin.type`** (R001, R027) on a socket set up by `dup2`: the field reads the type of
  descriptor 0 at exec, which is what a reverse shell has.
