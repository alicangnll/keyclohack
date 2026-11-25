# Bundled YAML check modules

This directory is embedded into the keyclohack binary at build time.
Each *.yaml file is a declarative check; see docs/MODULES.md for the schema.

Users can also load extra YAML modules at runtime with --modules-dir.
