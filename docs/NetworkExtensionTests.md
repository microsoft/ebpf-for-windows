# Network Extension Tests

This document describes tests for the eBPF network extension.

## Socket process-exit stress tests

`sock_addr_process_exit_ipv4` and `sock_addr_process_exit_ipv6` in `socket_tests.exe` verify that
forcibly terminating a process that loads sock_addr eBPF programs cleans up the programs and links
without disrupting connectivity or causing crashes or hangs.

The test harness spawns a child process that loads sock_addr eBPF programs. These programs inspect
new connections and record connections matching a policy-map entry in a cookie map. The harness adds
a soft-permit policy for its loopback connection, connects, and verifies that the cookie map is updated.
It then forcibly terminates the child and makes a final loopback connection to verify that connectivity
still works after process-exit cleanup.

Both variations run by default, repeating this sequence 100 times per case. Each iteration loads a
uniquely named native driver copy so it does not depend on the previous driver's unload completing.
`--process-exit-iterations <count>` controls the iteration count.
Run these tests without other eBPF programs loaded.
