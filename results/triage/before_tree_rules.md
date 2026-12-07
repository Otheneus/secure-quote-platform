# Triage report (rules)

191 findings grouped into 89 issues. 8 actionable.

| | critical | high | medium | low | none/info |
|---|---|---|---|---|---|
| scanner | 0 | 11 | 33 | 45 | 0 |
| in context | 0 | 4 | 20 | 62 | 3 |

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

### B101@app/rating/engine.py:24 — low (scanner: low, x1)

An `assert` is used for a runtime check; asserts are removed when Python runs with -O.

*Why:* Used for type narrowing after spec validation, so -O would not skip a security check, but an explicit raise is clearer.

*Fix (code_patch):* Replace assert with an explicit check.

### B101@app/rating/engine.py:27 — low (scanner: low, x1)

An `assert` is used for a runtime check; asserts are removed when Python runs with -O.

*Why:* Used for type narrowing after spec validation, so -O would not skip a security check, but an explicit raise is clearer.

*Fix (code_patch):* Replace assert with an explicit check.

### B101@app/rating/engine.py:31 — low (scanner: low, x1)

An `assert` is used for a runtime check; asserts are removed when Python runs with -O.

*Why:* Used for type narrowing after spec validation, so -O would not skip a security check, but an explicit raise is clearer.

*Fix (code_patch):* Replace assert with an explicit check.

### B101@app/rating/engine.py:37 — low (scanner: low, x1)

An `assert` is used for a runtime check; asserts are removed when Python runs with -O.

*Why:* Used for type narrowing after spec validation, so -O would not skip a security check, but an explicit raise is clearer.

*Fix (code_patch):* Replace assert with an explicit check.
