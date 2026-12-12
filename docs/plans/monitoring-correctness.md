# Monitoring correctness and rollout

## Implemented and tested locally

1. Keep IPv4 addresses and masks in network byte order. Test socket addresses, prefix boundaries, and shorter filter lists on reload.
2. Apply enabled event flags before charging the shared UID quota. Keep log deletion alerts independent of file telemetry.
3. Validate the entire configuration value, including comma-separated IPv4 networks and rotation sizes. Check all supplied configurations.
4. Decode process termination status and keep JSON valid for malformed UTF-8 and short output buffers.
5. Select one rotation mechanism during installation. Preserve customized rules and warn about conflicts.
6. Separate BPF configuration from the daemon event loop. Run C tests and rotation installer tests without requiring bpftool.

## Kernel integration before deployment

Use an isolated Linux test host with a supported kernel and explicit authorization for privileged operations. Keep the installed service unchanged until the new build passes these checks.

- Load the compiled programs and check the verifier and attachment results.
- Compare process events and rate-limit counters with file monitoring disabled during a read-only workload. Check that enabling file monitoring on reload restores eligible write events.
- Confirm IPv4 filtering against known test endpoints, then shorten and clear the list on reload.
- Compare normal and signal-based process termination in JSON and syslog.
- Exercise internal and external rotation separately and verify that writes continue in the active file. Review any customized rule before enabling internal rotation.

## Follow-up maintenance

Extract the attachment and reload code into separate modules. Keep changes to event formatting separate and compare emitted records against regression fixtures.
