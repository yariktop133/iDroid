#!/bin/sh
# Runs the guest tests that check themselves (each prints "done" when everything held) on
# the device, one ikernel per test, and the host-side tests. Needs scripts/build.sh and
# scripts/build-guest.sh to have run. Stops a system booted with scripts/boot.sh; with
# IDROID_TARGET=app the tests run on the app's firmware beside the app's system, which goes
# on (scripts/run.sh).
#   scripts/test-guest.sh [test...]
cd "$(dirname "$0")/.."
TESTS="${*:-foundation spawn fork xpcreply xpcburst manyports portsets bigdir volattr clone mementry workloops workloop_sync bootfixes killed mincore persona portchurn devid workgroup remapshare vmcopy sendonce rwlock}"
failed=0
for t in $TESTS; do
  if scripts/run.sh /usr/local/bin/$t 2>&1 | grep -q '^done$'; then
    echo "ok      $t"
  else
    echo "FAILED  $t"
    failed=1
  fi
done
if [ -z "$*" ]; then
  if scripts/test-host.sh 2>&1 | grep -q '^done$'; then echo "ok      locktest (host)"; else echo "FAILED  locktest (host)"; failed=1; fi
fi
exit $failed
