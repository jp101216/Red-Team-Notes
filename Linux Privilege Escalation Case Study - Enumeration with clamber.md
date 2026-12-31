# Case study: Linux privilege-escalation enumeration with clamber

| | |
|---|---|
| **Date** | 2026-12-30 |
| **Author** | Jessie Parker, Sector 0 Cyber |
| **Tool** | [clamber](https://github.com/jp101216/clamber) v0.1.1 (Rust) |
| **Target** | Disposable Ubuntu 24.04 cloud VM, misconfigured on purpose |
| **Starting access** | Local shell as an unprivileged user (`lowpriv`) |
| **ATT&CK** | v20, mainly TA0004 (Privilege Escalation) |

## Summary

Twelve common Linux misconfigurations were planted on a disposable VM, then scanned with clamber as an unprivileged user.

- **Coverage:** all 12 were reported.
- **False positives:** none at Medium or above on the same VM before the lab was built. An earlier build, v0.1.0, reported 30.
- **Speed:** 265,657 files and 33,405 directories in 0.77 seconds with a warm cache.
- **Confirmed by hand:** the SUID `find` and the `cap_setuid` interpreter both reached uid 0.

clamber only reports. It does not exploit or change anything. The two uid 0 checks were done separately, on a VM built for the purpose.

## Lab setup

| # | Misconfiguration | Location |
|---|---|---|
| 1 | SUID-root GTFOBins binary | `/opt/lab/find` |
| 2 | Interpreter with `cap_setuid+ep` | `/opt/lab/perl` |
| 3 | Root cron job that runs a writable script | `/etc/cron.d/labjob`, `/opt/lab/job.sh` |
| 4 | Writable systemd unit | `/etc/systemd/system/lab.service` |
| 5 | Writable `ExecStart` target | `/opt/lab/run.sh` |
| 6 | Writable directory first in `$PATH` | `/opt/lab/userbin` |
| 7 | Another user's private key, world-readable | `/home/victim/.ssh/id_ed25519` |
| 8 | NFS export with `no_root_squash` | `/etc/exports` |
| 9 | Membership in the `docker` group | `lowpriv` |
| 10 | Writable SUID-root binary | `/opt/lab/backupd` |
| 11 | World-writable executable | `/opt/lab/bin/helper` |
| 12 | World-writable config file | `/opt/lab/app.conf` |

The build script is in the [appendix](#appendix-reproduce-the-lab).

## Method

1. Scan the whole filesystem as an unprivileged user before building the lab, to get a baseline.
2. Build the lab and scan again as `lowpriv`:

   ```sh
   PATH=/opt/lab/userbin:/usr/bin:/bin clamber
   ```

3. Check the results by hand, using `id -u` or a write test instead of a payload.
4. Tear the lab down and confirm that users and groups match the starting state.

Findings are ranked by severity multiplied by confidence. "Confirmed" means the kernel agreed that this user has the access in question. It does not mean the path was exploited.

## Results

The scan returned 1 critical, 12 high, 3 medium and 3 informational findings. Some objects appear under more than one check, which is why there are more findings than planted issues.

| Score | Severity | Confidence | Finding | ATT&CK |
|---|---|---|---|---|
| 75.0 | High | Confirmed | Readable private key of another user | T1552.004 |
| 75.0 | High | Confirmed | Writable `$PATH` directory | T1574.007 |
| 75.0 | High | Confirmed | Cron job uses writable file | T1053.003 |
| 75.0 | High | Confirmed | Writable systemd unit | T1543.002 |
| 75.0 | High | Confirmed | Service runs writable binary | T1543.002 |
| 69.0 | High | High | `cap_setuid` on `perl` | T1548 |
| 69.0 | High | High | NFS export with `no_root_squash` | T1548.001 |
| 69.0 | High | High | SUID-root `find` | T1548.001 |
| 58.5 | High | Medium | Writable SUID-root binary | T1548.001 |
| 58.5 | High | Medium | World-writable executables (3) | T1574 |
| 50.6 | Critical | Low | `docker` group membership | T1611 |
| 50.0 | Medium | Confirmed | World-writable directory | T1574 |
| 46.0 | Medium | High | World-writable files (2) | T1543.002 (unit file only) |

The world-writable mappings here differ from the tool's output. clamber v0.1.1 tags those findings T1222.002, but that technique covers an attacker *changing* permissions, not finding them already weak. v0.1.2 changes the tag to T1574.

### What was checked by hand

| Vector | Result |
|---|---|
| SUID `find` | Ran `id -u` with effective uid **0** ([GTFOBins](https://gtfobins.github.io/gtfobins/find/)) |
| `cap_setuid` on `perl` | Set its own uid to **0** ([GTFOBins](https://gtfobins.github.io/gtfobins/perl/)) |
| Cron script, unit file, `ExecStart` target, helper, config | Write access confirmed |
| Victim's private key | Read access confirmed |
| Writable SUID binary | Write succeeded, but **the SUID bit was cleared** |

The VM had no running cron, systemd, NFS server or Docker daemon. Those four paths were confirmed as misconfigurations but not followed through to root.

## Lessons

**A writable SUID binary is not instant root.** Linux clears the SUID bit when an unprivileged user writes to the file. In the lab, `backupd` went from mode `4777` to `777` after one appended byte. Modified code runs as whoever launches it next, so the path depends on root or a privileged service running it.

**A writable cron definition may be a dead end.** Debian's cron requires `/etc/crontab` and files in `/etc/cron.d` to be owned by root and not group- or other-writable ([cron(8)](https://dyn.manpages.debian.org/trixie/cron/cron.8.en.html)). The stronger finding is a correctly protected definition that points at a writable script, which is what this lab uses.

**Group membership needs context.** The `docker` group is equivalent to root only when there is a daemon to talk to. None was running here, so clamber kept the Critical severity and lowered the confidence.

**Test the clean host first.** clamber v0.1.0 reported 30 high-severity systemd findings on this VM before anything had been planted, and all 30 were wrong:

- It read the permissions of symlinks, which always show as `0777`, instead of their targets. Every aliased unit looked writable, including `redis.service`.
- Masked units link to `/dev/null`, which really is world-writable, so following the link was not enough. The target also has to be a regular file.
- `/lib` links to `/usr/lib`, so findings in that directory were reported twice.

v0.1.1 asks the kernel with `faccessat(2)`, accepts only regular files and visits each real unit once. The baseline dropped from 30 false highs to 0. In the lab scan alone, those errors were easy to mistake for real findings.

## Prevention and detection

| Vector | Prevent | Detect |
|---|---|---|
| SUID binaries | Remove the bit where it isn't needed; mount data volumes `nosuid` | Baseline `find / -xdev -perm -4000` and alert on changes |
| File capabilities | `setcap -r`; never grant `cap_setuid` to an interpreter | Baseline `getcap -r /` and alert on changes |
| Cron and systemd | Keep definitions **and the files they run** root-owned and not group- or other-writable | File integrity monitoring on `/etc/cron*`, `/etc/systemd/system` and the files they reference |
| `$PATH` | No user-writable directories in privileged PATHs; absolute paths in scripts | Alert on privileged processes running from user-writable directories |
| Private keys | Mode `600`, with a passphrase | Sweep for keys readable by group or other |
| NFS | Use `root_squash`; limit exports to named hosts | Audit `/etc/exports` |
| `docker` group | Treat membership as root; consider rootless Docker | Alert on group changes and privileged container starts |
| World-writable files | `chmod o-w` on system paths | Scheduled permission audit |

## Limitations

- One VM and one distribution. The false-positive result may not hold on other hosts.
- The GTFOBins list in clamber is hand-curated and incomplete.
- clamber runs on Linux only. Windows and macOS support is planned.
- clamber was not compared against other enumeration tools.

## Appendix: reproduce the lab

Use a disposable VM only. The setup overwrites `/etc/exports`.

<details>
<summary>Setup script</summary>

```sh
#!/bin/sh
# Run as root on a disposable VM.
set -eu
LAB=/opt/lab
mkdir -p "$LAB/bin" "$LAB/userbin"
useradd -m -s /bin/bash lowpriv
useradd -m -s /bin/bash victim
getent group docker >/dev/null || groupadd docker
usermod -aG docker lowpriv

# 1  SUID-root GTFOBins binary
cp "$(command -v find)" "$LAB/find";  chmod 4755 "$LAB/find"
# 2  interpreter with cap_setuid
cp /usr/bin/perl "$LAB/perl"
setcap cap_setuid+ep "$LAB/perl"
# 3  root cron job running a writable script (definition itself is 644)
printf '#!/bin/sh\n' > "$LAB/job.sh"; chmod 777 "$LAB/job.sh"
echo '*/5 * * * * root /opt/lab/job.sh' > /etc/cron.d/labjob
chmod 644 /etc/cron.d/labjob
# 4  writable unit, 5 writable ExecStart target
printf '#!/bin/sh\n' > "$LAB/run.sh"; chmod 777 "$LAB/run.sh"
printf '[Service]\nExecStart=/opt/lab/run.sh\n' > /etc/systemd/system/lab.service
chmod 666 /etc/systemd/system/lab.service
# 6  writable directory at the front of PATH
chmod 777 "$LAB/userbin"
# 7  another user's private key, world-readable (throwaway key)
install -d -m 755 -o victim -g victim /home/victim/.ssh; chmod 755 /home/victim
openssl genpkey -algorithm ed25519 -out /home/victim/.ssh/id_ed25519
chown victim:victim /home/victim/.ssh/id_ed25519; chmod 644 /home/victim/.ssh/id_ed25519
# 8  NFS export that trusts remote root
echo '/srv/share 10.0.0.0/8(rw,no_root_squash)' > /etc/exports
# 9  docker group membership (added above)
# 10 writable SUID-root binary
cp /bin/true "$LAB/backupd"; chmod 4777 "$LAB/backupd"
# 11 world-writable executable, 12 world-writable config
cp /bin/true "$LAB/bin/helper"; chmod 777 "$LAB/bin/helper"
echo 'setting=1' > "$LAB/app.conf"; chmod 666 "$LAB/app.conf"
```

</details>

<details>
<summary>Teardown script</summary>

```sh
#!/bin/sh
rm -rf /opt/lab /etc/cron.d/labjob /etc/systemd/system/lab.service /etc/exports
userdel -r lowpriv; userdel -r victim
```

</details>
