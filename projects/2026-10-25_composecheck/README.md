# composecheck

Static hardening linter for `Dockerfile` and `docker-compose` files.
Reads a `Dockerfile` and / or a `docker-compose.yml` the developer has
saved and reports posture defects against public container-security
guidance - CIS Docker Benchmark v1.6.0 (sections 4 and 5), NIST SP
800-190 (Application Container Security Guide, sections 3.4, 4.1.4 and
4.4), the OWASP Docker Security Cheat Sheet, and MITRE CWE-250 / 732 /
798. Zero dependencies, Python 3.9+.

Part of [defense-lab](https://github.com/epimystic-dev/defense-lab).

## What it is - and what it is not

- **It is**: a parser-plus-rulepack that reads two file surfaces
  (`Dockerfile`, `docker-compose.yml`) and emits findings keyed by
  rule id, with a public source (CIS Docker Benchmark section, NIST
  SP 800-190 section, OWASP Docker Security Cheat Sheet rule, CWE id,
  Docker or YAML documentation) on every rule.
- **It is not**: a container runtime scanner, image scanner, or
  Docker-daemon client. composecheck never pulls an image, never
  builds a container, never connects to a Docker daemon. A clean run
  on your saved files does not prove the running container is
  hardened; it means **the committed files do not match any rule**.
  The image may still contain unpatched packages, the runtime may
  override compose settings via docker run flags, and the host may
  grant privileges the compose file does not request. Verify the
  running state separately.

## Install

```
python -m pip install -e .
```

Standard library only; no `pip install` is required for a one-off run
if you keep this folder on `PYTHONPATH`.

## Run

```
# Scan one Dockerfile:
python -m composecheck Dockerfile

# Scan one compose file:
python -m composecheck docker-compose.yml

# Scan a directory with its subfolders (only files with one of the
# names listed below are read):
python -m composecheck ./deploy/

# Force a file to be treated as a given kind (useful when the file
# name does not match a canonical pattern):
python -m composecheck --as dockerfile  my-build-recipe
python -m composecheck --as compose     stack.yaml

# JSON output:
python -m composecheck --json Dockerfile > posture.json

# Surface INFO rules and treat INFO-only outcomes as needs-attention:
python -m composecheck --strict Dockerfile

# Disable or isolate a rule:
python -m composecheck --disable DKF-008 Dockerfile
python -m composecheck --only  DC-001   docker-compose.yml
```

The CLI exits:

- `0` healthy
- `1` needs-attention (MEDIUM findings only, or INFO under `--strict`),
  or unknown (no file was checked, because no file name in the folder
  was recognised); under `--strict`, unknown gives `2`
- `2` unhealthy (any HIGH finding, or unreadable input), and for a
  usage error or an internal error, which prints one line on stderr

A directory scan reads files with these names, in upper or lower case:

- `Dockerfile`, `Containerfile`, `Dockerfile.*` and `*.Dockerfile`
- `compose.yml`, `compose.override.yml`, `docker-compose.yml`,
  `docker-compose.*.yml` and `*.compose.yml`, all of them also with the
  ending `.yaml`

Files with other names, such as `stack.yaml` or `compose.prod.yml`, are
passed over, and `--as` does not change that. If no name in a folder is
recognised, the text report says so. To check a file with another name,
name the file itself.

Results go to stdout; diagnostics go to stderr, so `--json` output can
be piped into another tool unread. `--disable` and `--only` accept only
the rule ids listed below; any other id is a usage error (exit code 2).

## Rules

Every rule cites the public control it implements. The citation is
printed alongside each finding under `cite:`, with the title of the
control. CIS numbers are those of CIS Docker Benchmark v1.6.0; earlier
editions number most of section 5 lower by one.

### Dockerfile (DKF-prefix)

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| DKF-001 | HIGH | No `USER` applies to the final build stage, or the last one is `0` / `root` (with or without a `:group`). A stage built from an earlier stage inherits its `USER` | CIS Docker Benchmark 4.1; CWE-250 |
| DKF-002 | HIGH | `FROM` uses `:latest` or has no tag (floating image reference). References to an earlier build stage are not images | Docker build best practices, "Pin base image versions" |
| DKF-003 | MEDIUM | `ADD` used for a local file (`COPY` is preferred; `ADD` has side effects) | CIS Docker Benchmark 4.9 |
| DKF-004 | MEDIUM | `apt-get install` missing `--no-install-recommends`, or missing a recursive `rm` of `/var/lib/apt/lists` (a cache mount on `/var/lib/apt` or `/var/cache/apt` also counts) | CIS Docker Benchmark 4.3; 4.7 |
| DKF-005 | HIGH | `ENV` declares a secret-shaped variable (PASSWORD / TOKEN / API_KEY / SECRET / ...) | CIS Docker Benchmark 4.10; CWE-798 |
| DKF-006 | MEDIUM | `RUN` passes `curl` / `wget` output to a shell or another interpreter (`curl ... \| sudo bash`, `bash -c "$(curl ...)"`, `bash <(curl ...)`) | OWASP Docker Security Cheat Sheet, rule 13 |
| DKF-007 | HIGH | `RUN` uses `sudo` as a command (Dockerfile builds already run as root) | Docker build best practices, "USER" |
| DKF-008 | INFO | Dockerfile has no `HEALTHCHECK` | CIS Docker Benchmark 4.6 |
| DKF-009 | HIGH | `RUN` sets world-writable permissions (`chmod 777`, `0777`, `a+rwx`, `o+w`, ...). Modes with the sticky bit, such as `1777`, are exempt | CWE-732 |
| DKF-010 | MEDIUM | `COPY` / `ADD` / `RUN` explicitly chown-s content to root | CIS Docker Benchmark 4.1 |

### docker-compose (DC-prefix)

| ID | Severity | What it catches | Citation |
|---|---|---|---|
| DC-001 | HIGH | Service runs with `privileged: true` | CIS Docker Benchmark 5.5; NIST SP 800-190 section 4.4.3 |
| DC-002 | HIGH | Service uses `network_mode: host` | CIS Docker Benchmark 5.10; NIST SP 800-190 section 4.4.3 |
| DC-003 | HIGH | Service shares the host `pid` or `ipc` namespace | CIS Docker Benchmark 5.16; 5.17; NIST SP 800-190 section 4.4.3 |
| DC-004 | HIGH | Service adds a sensitive Linux capability (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `NET_RAW`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `ALL`) | CIS Docker Benchmark 5.4; CWE-250 |
| DC-005 | MEDIUM | Service does not drop `ALL` capabilities (recommended posture is `cap_drop: [ALL]` + targeted `cap_add`) | CIS Docker Benchmark 5.4; CWE-250 |
| DC-006 | HIGH | Service bind-mounts a container-runtime socket (`docker.sock`, `podman.sock`, `containerd.sock`, `crio.sock`, the Windows pipe `docker_engine`) in short or long syntax, or sets `use_api_socket: true` | CIS Docker Benchmark 5.32; OWASP Docker Security Cheat Sheet, rule 1 |
| DC-007 | HIGH / MEDIUM | Service hard-codes a secret-shaped environment value (HIGH), or gives a `${VAR}` reference a literal fallback such as `${VAR:-changeme}` (MEDIUM) | CWE-798; NIST SP 800-190 section 4.1.4 |
| DC-008 | MEDIUM | Service has no `user:`, or the uid portion of `user: uid[:gid]` is `0` / `root` (gid is irrelevant to root-ness) | CIS Docker Benchmark 4.1 |
| DC-009 | MEDIUM | Service has no resource limits (`mem_limit`, `cpus`, or `deploy.resources.limits`) | CIS Docker Benchmark 5.11; 5.12 |
| DC-010 | HIGH | Service weakens `security_opt` (`seccomp`, `apparmor` or `systempaths` set to `unconfined`, `label` to `disable`, `no-new-privileges` to `false`; separator `=` or `:`) | CIS Docker Benchmark 5.22; 5.2; 5.3; 5.26 |
| DC-011 | HIGH / MEDIUM / INFO | Service bind-mounts `/` or a path at or below `/boot`, `/dev`, `/etc`, `/lib`, `/proc`, `/sys`, `/usr`, `/root`, `/var/lib/docker`, `/run` or `/var/run` (HIGH; MEDIUM if read-only), or lists a device (HIGH for host memory and disks, INFO for others). Read-only `/etc/localtime` and `/etc/timezone` are clean | CIS Docker Benchmark 5.6; 5.18 |
| DC-012 | MEDIUM | Part of the file was not evaluated: an alias, an anchor, a tag, a merge key, `extends:`, a top-level `include:`, or flow text that did not parse | YAML 1.2.2; Compose specification |

An internal rule `COMPOSE-000` surfaces IO errors, unknown file kinds
and files in which nothing was recognised (no instruction, no service)
as a HIGH finding so every result shares one verdict rollup. It also
adds an INFO line to a scanned override file (see below).

## Honest scope

- composecheck reads **saved files**. If the Dockerfile is overridden
  at build time (BuildKit `--build-arg`, `--target`), or the compose
  file is composed with `-f` overlays at `docker compose up`, the
  effective posture may differ. Pass each file explicitly for the
  overlay you care about.
- The compose parser is a **shape** parser, not a full YAML parser.
  It handles the subset of YAML that compose files commonly use:
  nested mappings, scalars, lists (indented or at the column of their
  key), flow syntax (`[a, b]`, `{a: 1}`) and quoted keys. Aliases,
  anchors, tags, merge keys (`<<:`), `extends:` and a top-level
  `include:` are not resolved. DC-012 reports a service or file that
  uses them, because a setting behind them may be missed. To check the
  resolved settings, scan the output of `docker compose config`. The
  text of block scalars (`|`, `>`) is not read and not reported.
- Top-level keys must start in the first column. A compose file that
  indents them, or that is written as one JSON object, is valid for
  Compose but gives COMPOSE-000 HIGH ("no services: key found at the
  start of a line") instead of being checked.
- DC-005, DC-008, DC-009 fire on a service with no sign of the
  recommended posture, also when the setting would come from
  `extends:` or a merge key.
- **Override files** (`docker-compose.override.yml`,
  `compose.override.yml` and the `.yaml` forms) are judged on their own
  and not merged with the base file. Missing settings (DC-005, DC-008,
  DC-009) are not reported there, because the base file normally
  supplies them; an INFO line under `--include-info` says so. A
  `user: root` written in the override file is still reported.
- Here-documents in a Dockerfile are checked when a shell runs them:
  `RUN <<EOF` and `RUN bash <<EOF`. The body of `RUN python3 <<EOF` or
  `COPY <<EOF` is skipped.
- DC-010 flags only the listed values; it does not judge a custom
  seccomp or AppArmor profile. If your deployment relies on an unusual
  security-opt form, open an issue with a shape sample.

## False-positive modes

- **DKF-008 (missing HEALTHCHECK)**: many base images declare their
  own HEALTHCHECK that your Dockerfile inherits. composecheck cannot
  see into the parent image. If your base image already has one,
  use `--disable DKF-008`.
- **DKF-004 (apt hygiene)**: your organisation may have a reason to
  keep the apt lists (debugging). Use `--disable DKF-004` and record
  the exception in your own policy.
- **DC-009 (resource limits)**: Kubernetes-targeted compose files
  often omit `mem_limit` / `cpus` because the orchestrator sets them.
  Use `--disable DC-009` if your deployment target enforces limits
  elsewhere.
- **DC-007 (secret-shaped env)**: a `${VAR}`, `$VAR` or
  `${VAR:?message}` reference is not flagged. A literal fallback such
  as `${VAR:-defaultvalue}` gives MEDIUM, because the committed value
  is used whenever the variable is unset. A value put together from
  several references, such as `${A}${B}`, counts as literal.
  `POSTGRES_PASSWORD_FILE=/run/secrets/db` and similar `_FILE` names
  with an absolute path are clean. Use `--disable DC-007`, or move the
  default to the host env.
- **DKF-006 (fetched content)**: `curl ... | python3 -m json.tool` only
  formats the download, and `sh -c 'V=$(curl ...); echo $V > /v'` only
  stores it, but both look the same as running it. Use
  `--disable DKF-006` if your build needs such a line.
- **DC-011 (host paths and devices)**: a monitoring agent may need
  `/proc` or `/sys`. A read-only mount lowers the finding to MEDIUM.
- **DC-012 (not evaluated)**: a file that relies on `x-` templates and
  merge keys gives one finding per service. Use `--disable DC-012` if
  you accept that part of the file is not checked.

## Changes in 0.2.2

- When no file name in a folder is recognised, the text report says so
  in one line and lists the names that a directory scan reads. Before,
  it gave only the verdict, or nothing at all when other files were
  checked in the same run. Verdicts, exit codes and the JSON output are
  unchanged.

## Changes in 0.2.1

- An internal error ends with exit code 2 and one line on stderr.
  Before, it printed a traceback and ended with 1, the code for
  warnings only.
- A folder that cannot be listed is reported as COMPOSE-000 HIGH (exit
  2), like a file that cannot be read; before, it was left out without a
  word. If that is expected, name the files instead of the folder. An
  unexpected error in one file is reported the same way, and the other
  files are still judged.
- Symbolic links to folders are not followed. A folder that a Windows
  junction leads to is read once; before, a junction back to a folder
  above it made the scan read the same files up to 64 times.
- A compose file with more than 256 levels of indented mappings and lists
  is refused with COMPOSE-000 HIGH on every Python version. Flow text
  (`[...]`, `{...}`) nested deeper than 50 levels is not evaluated; inside
  a service DC-012 reports it.
- `examples/weak_Dockerfile` no longer holds the line that pipes a
  download into a shell (DKF-006), because this lab keeps such lines out
  of its example files. The tests add it in memory.
- Building from source needs setuptools 77.0.3 or later, because the
  package states its licence in the current form.

## Changes in 0.2.0

Exit codes can change for existing files. This release reads ordinary
files that 0.1.0 misread.

Reported now, silent before:

- settings in lists written at the column of their key, in flow syntax,
  under quoted keys, or in a file with a byte-order mark or in UTF-16;
- `RUN` lines after a comment inside a continued instruction, shell
  here-documents, and Dockerfiles with an `# escape=` directive;
- a final build stage without `USER`, and `USER 0:0` (DKF-001);
- `apt-get -y install`, `chmod 0777`, `chmod a+rwx`, and downloads
  passed to `/bin/bash`, `sudo bash` or another interpreter (DKF-004,
  DKF-006, DKF-009);
- runtime sockets in long syntax or at another path, and
  `use_api_socket` (DC-006); `seccomp=unconfined`, `label=disable` and
  `systempaths=unconfined` (DC-010);
- literal fallback passwords, as MEDIUM (DC-007);
- sensitive host paths and devices (new rule DC-011), and parts of a
  file that are not evaluated (new rule DC-012);
- `compose.override.yml` / `.yaml` in a directory scan;
- a file in which nothing is recognised: COMPOSE-000 HIGH, exit 2,
  instead of `healthy`.

No longer reported:

- `FROM --platform=...` and `FROM <earlier stage>` as untagged images
  (DKF-002);
- names that only contain a secret word as part of another word, such
  as `MAX_TOKENS`, `PASSENGER_APP_ENV` or `DBPASS`, and `_FILE` names
  with an absolute path (DKF-005, DC-007);
- `sudo` as an argument, as in `apt-get install sudo` (DKF-007). This
  also hides a `sudo` that another command starts, as in `env sudo id`;
- files named `docker-compose.*` without a `.yml` or `.yaml` ending,
  such as `docker-compose.env`, in a directory scan;
- lines inside a here-document as Dockerfile instructions;
- missing settings in override files (DC-005, DC-008, DC-009).

Also changed: citations now follow CIS Docker Benchmark v1.6.0, INFO
findings appear only under `--include-info` or `--strict`, and an
unknown rule id after `--only` or `--disable` is a usage error.

## A tool like this exists because

Container-image and container-service posture is the single most-
common defender gap on developer-authored deployments, and the fix
lives in the file the developer has already committed. CIS Docker
Benchmark, NIST SP 800-190, and the OWASP Docker Security Cheat Sheet
are public documents that defenders already cite; composecheck turns their
recommendations into a `grep`-able rulepack. It does not replace an
image-SBOM scanner, a running-container audit, or a runtime policy
engine; it catches the shape defects **before** any of those run.

## Clean room

This is an **independent implementation**, not affiliated with or
endorsed by the Center for Internet Security, NIST, OWASP, MITRE, or
Docker Inc., nor by the authors of any other container-image or
compose linter. The rules are derived from the public text of the
CIS Docker Benchmark (sections 4 and 5), NIST SP 800-190 (sections
3.4, 4.1.4 and 4.4), the public OWASP Docker Top 10 project pages and
the OWASP Docker Security Cheat Sheet, the MITRE CWE-250 / 732 / 798
pages, the YAML 1.2.2 and Compose specifications, and the public Docker
reference documentation for the Dockerfile instruction set and the
docker-compose file (versions 3 and 3.8); no reference implementation
of any container-image or compose linter was read, vendored, or
mirrored.

## License

MIT. See `LICENSE`.
