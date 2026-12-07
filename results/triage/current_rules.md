# Triage report (rules)

187 findings grouped into 85 issues. 4 actionable.

| | critical | high | medium | low | none/info |
|---|---|---|---|---|---|
| scanner | 0 | 11 | 33 | 41 | 0 |
| in context | 0 | 4 | 20 | 58 | 3 |

## Actionable

### CVE-2026-76642@bsdutils,libblkid1,liblastlog2-2,libmount1,libsmartcols1,libuuid1,login,mount,util-linux — high (scanner: high, x9)

CVE-2026-76642 in bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux: util-linux: util-linux: failed external mount helper still runs privileged X-mount post-hooks

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78408@bsdutils,libblkid1,liblastlog2-2,libmount1,libsmartcols1,libuuid1,login,mount,util-linux — high (scanner: high, x9)

CVE-2026-78408 in bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux: util-linux: util-linux: nsenter --join-cgroup leaks root cgroup migration authority

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78409@bsdutils,libblkid1,liblastlog2-2,libmount1,libsmartcols1,libuuid1,login,mount,util-linux — high (scanner: high, x9)

CVE-2026-78409 in bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux: util-linux: util-linux: X-mount.subdir detached-tree resolution can escape via intermediate symlinks

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.

### CVE-2026-78410@bsdutils,libblkid1,liblastlog2-2,libmount1,libsmartcols1,libuuid1,login,mount,util-linux — high (scanner: high, x9)

CVE-2026-78410 in bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux: util-linux: util-linux: restricted bind mounts do not pin the source, allowing X-mount.owner/group/mode redirection

*Why:* libuuid1 is mapped into the running API process.

*Fix (none):* No fixed package in the distribution yet; re-check on the next rebuild.
