# Documentation and example maintenance

1. Keep the published v1.11.1 archives usable with explicit manual instructions.
   Package the installer, rotation helper, production defaults, examples and
   guides together in subsequent releases. Retain the flat binary path.
2. Show how to validate a candidate configuration before changing the live
   file. Explain immutable files, profile differences, sizing estimates and
   retention by file count.
3. Match the JSON examples to the logger, including both process termination
   outcomes. Align Vector and ClickHouse and provide an additive migration.
4. Check shipped configurations, JSON examples, integration fields and a
   locally built archive in CI. Run the existing tests and verify the new
   checks before pushing to main. Leave published release assets unchanged.
