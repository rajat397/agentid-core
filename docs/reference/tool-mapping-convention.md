# Tool-name mapping convention past 50 tools

**Status:** validator + convention. `CheckMCPConfigFile` enforces this in
`agentid config check`. `LoadMCPWrapper` remains the permissive runtime
loader; run `agentid config check` first to gate a config, or pre-validate
with `checkToolMappings`. No new version tag claimed; config schema remains
`v1` with backward-compatible additions.

## Rules

1. **Name shape** every `tools[].name` must match `^[a-z][a-z0-9_]*$` and
   be 1–64 chars. Applies at any count.
2. **Uniqueness** names must be unique. Duplicate fails closed:
   `config invalid: tools[i] (name): duplicate name also at tools[j]`.
3. **Namespacing past 50** when `len(tools) > 50`, every name must be
   `<system>__<tool>`. System is normalized: `-` → `_`. `meta-ads` becomes
   `meta_ads`. Example: `meta_ads__purchase`, `zendesk__ticket_resolve`.
   Fails: `config invalid: tools[i] (name): for >50 tools, name must be
   namespaced as <system>__<tool> (expected prefix "meta_ads__")`.
4. **System must be set** `system` is already required; prefix derives
   from it.

## Why

Blocks real B1 deployments past the 50-tool mock. Prevents collisions
across systems at scale and keeps `allowed_args`, `credential_env`,
`downstream_url`, `stage`, `provenance`, and `schema_digest` mappings
unambiguous. No schema change for ≤50 configs; only >50 requires
prefixing.

## Falsifier

A config with duplicate names passes, a 51-tool config without
`<system>__` prefix passes, or `name` with `-`/uppercase/leading digit
passes — rejected in `tool_mapping_convention_test.go`.

## Backward compatibility

Existing ≤50-tool configs keep working. Names that already match
`^[a-z][a-z0-9_]*$` pass. Only adding new validation, no renames
required. `allowed_args` values are not renamed.
