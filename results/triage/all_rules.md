# Triage report (rules)

2888 findings grouped into 894 issues. 7 actionable.

| | critical | high | medium | low | none/info |
|---|---|---|---|---|---|
| scanner | 4 | 89 | 417 | 384 | 0 |
| in context | 1 | 4 | 41 | 636 | 212 |

## Actionable

### AZU-0013@arm/main.json:308 — critical (scanner: critical, x1)

AZU-0013: Key vault should have the network acl block specified. Network ACLs allow you to reduce your exposure to risk by limiting what can access your key vault.

The default action of the Network ACL should be set to deny for when IPs are not matched. Azure services can be allowed to bypass.
 Set a network ACL for the key vault

*Why:* Infrastructure misconfiguration applies to every deployment.

*Fix (iac_patch):* Network ACLs allow you to reduce your exposure to risk by limiting what can access your key vault.

The default action of the Network ACL should be set to deny for when IPs are not matched. Azure serv

### CVE-2026-76642@bsdutils,libblkid-dev,libblkid1,liblastlog2-2,libmount-dev,libmount1,libsmartcols1,libuuid1,login,mount,util-linux,uuid-dev — high (scanner: high, x21)

CVE-2026-76642 in bsdutils, libblkid-dev, libblkid1, liblastlog2-2, libmount-dev, libmount1, libsmartcols1, libuuid1, login, mount, util-linux, uuid-dev: util-linux: util-linux: failed external mount helper still runs privileged X-mount post-hooks

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78408@bsdutils,libblkid-dev,libblkid1,liblastlog2-2,libmount-dev,libmount1,libsmartcols1,libuuid1,login,mount,util-linux,uuid-dev — high (scanner: high, x21)

CVE-2026-78408 in bsdutils, libblkid-dev, libblkid1, liblastlog2-2, libmount-dev, libmount1, libsmartcols1, libuuid1, login, mount, util-linux, uuid-dev: util-linux: util-linux: nsenter --join-cgroup leaks root cgroup migration authority

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78409@bsdutils,libblkid-dev,libblkid1,liblastlog2-2,libmount-dev,libmount1,libsmartcols1,libuuid1,login,mount,util-linux,uuid-dev — high (scanner: high, x21)

CVE-2026-78409 in bsdutils, libblkid-dev, libblkid1, liblastlog2-2, libmount-dev, libmount1, libsmartcols1, libuuid1, login, mount, util-linux, uuid-dev: util-linux: util-linux: X-mount.subdir detached-tree resolution can escape via intermediate symlinks

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78410@bsdutils,libblkid-dev,libblkid1,liblastlog2-2,libmount-dev,libmount1,libsmartcols1,libuuid1,login,mount,util-linux,uuid-dev — high (scanner: high, x21)

CVE-2026-78410 in bsdutils, libblkid-dev, libblkid1, liblastlog2-2, libmount-dev, libmount1, libsmartcols1, libuuid1, login, mount, util-linux, uuid-dev: util-linux: util-linux: restricted bind mounts do not pin the source, allowing X-mount.owner/group/mode redirection

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### python:S8786@triage/providers.py:186 — medium (scanner: medium, x1)

python:S8786: Simplify this regular expression to reduce its runtime, as it has super-linear performance due to backtracking.

*Why:* Code finding in a other file.

*Fix (none):* Needs a code change; no safe automatic rewrite.

### python:S9152@app/main.py:69 — medium (scanner: medium, x1)

python:S9152: Cleanup after this "yield" may be skipped on early exit.

*Why:* Code finding in a app file.

*Fix (none):* Needs a code change; no safe automatic rewrite.
