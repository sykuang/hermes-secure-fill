# Hermes Secure Fill

`hermes-secure-fill` fills owner-configured HTTPS `<input type="text">` fields in the local built-in Hermes Browser without passing sensitive values or environment variable names through model tool arguments, and redacts exact configured secret values from string tool outputs.

## Features

- **Opaque rule selection**: `secure_fill` (alias `secure_fill_chat`) accepts `operation` (`check`, `fill`, `clear`) plus either `rule_id` or a unique `field` ID — never a secret value or environment variable name.
- **No automatic form submission**: Filling, clearing, and submitting stay separate; the plugin never submits a form.
- **Visual input masking**: Applies and verifies computed CSS `-webkit-text-security: disc` in an isolated world before setting the native input value and dispatching bubbling `input` and `change` events. `clear` empties only inputs owned by the same rule and restores the previous inline style.
- **Tool-output text redaction**: Registers `transform_tool_result` to replace exact values (4+ characters, raw and JSON-escaped) of enabled rules with `[SECURE-FILL-MASKED]` across string tool outputs.
- **Desktop settings support**: Declares `config_schema` for `rules` so rules can be edited directly in **Settings → Plugins → Hermes Secure Fill** or via `hermes plugins config hermes-secure-fill`.
- **Bundled workflow skill**: Registers `hermes-secure-fill:secure-fill` via `ctx.register_skill()`.

## Configuration

Configure allowed HTTPS rules under `plugins.entries.hermes-secure-fill.settings.rules` in `config.yaml` (or in Desktop **Settings → Plugins**):

```yaml
plugins:
  entries:
    hermes-secure-fill:
      settings:
        rules:
          - id: account-reference
            enabled: true
            origin: https://portal.example.com
            path: /account/verify
            field_id: member-code
            env_key: SECURE_FILL_MEMBER_CODE
```

Store the secret value itself under the matching `SECURE_FILL_*` key in the active Hermes profile's secret store (never in `config.yaml` or chat).

### Rule Fields

| Key | Required | Description |
|---|---|---|
| `id` | Yes | Unique rule identifier. |
| `enabled` | Yes | Boolean (`true` / `false`). Disabled rules neither fill, clear, nor redact. |
| `origin` | Yes | Canonical `https://` origin without default port `:443`, path, query, or userinfo. |
| `path` | Yes | Exact `location.pathname` starting with `/`. |
| `field_id` | Yes | Unique DOM `id` of a visible, editable `<input type="text">`. |
| `env_key` | Yes | Profile secret name matching `SECURE_FILL_[A-Z0-9_]+`. |
| `form_id` | No | Optional DOM `id` of the `<form>` that must own the input. |
| `query` | No | Optional exact `location.search` (e.g. `?step=2`, or `""` to require no query). |
| `revoked` | No | Boolean (default `false`). Blocks `check` and `fill` while keeping text redaction and ownership-checked `clear` available (when `enabled: true`). |
| `expires_at` | No | Optional Unix timestamp in seconds after which `check` and `fill` return `expired`; text redaction and ownership-checked `clear` remain available (when `enabled: true`). |

## Tool Usage

```json
{"operation": "check", "rule_id": "account-reference"}
```

1. `check` validates the active local Browser tab URL, form/input eligibility, first-position `transform_tool_result` precedence plus a synthetic canary redaction pass, and secret presence, returning `{"status": "ready"}` or `{"status": "missing_secret"}` (or `{"status": "text_hook_unavailable"}` / another refusal status) without resolving the secret value into the handler.
2. `fill` re-verifies hook precedence and synthetic canary redaction, resolves the bound `SECURE_FILL_*` secret through `agent.secret_scope.get_secret`, verifies `-webkit-text-security: disc`, writes the value, and returns `{"status": "filled"}`.
3. `clear` clears an input populated by the same rule on the current document (including after rule expiry or revocation while `enabled: true`), restores its original inline style, and returns `{"status": "cleared"}`.

## Security & Disclosure

- **Local CDP attachment**: Attaches only to local loopback CDP endpoints (`ws://127.0.0.1`, `localhost`, `::1`) for the current tab driven by Hermes's `SUPERVISOR_REGISTRY`.
- **Credential access**: Reads `SECURE_FILL_*` secrets for enabled rules strictly via `agent.secret_scope.get_secret` (honoring multi-profile isolation); never reads credential files directly or writes secrets.
- **Fail-closed hook precedence**: Hermes selects the first string returned by `transform_tool_result` callbacks. Both `check` and `fill` verify that Secure Fill's callback is the first active `transform_tool_result` listener and pass a synthetic canary through hook dispatch before permitting writes, returning `text_hook_unavailable` if any earlier `transform_tool_result` callback is registered ahead of it (any other plugin using `transform_tool_result` must load after `hermes-secure-fill`, e.g. by declaring `requires_plugins: [hermes-secure-fill]`).
- **Boundary limits**: `transform_tool_result` redacts exact string matches (length ≥ 4) in text tool results only. It is not DOM or OS process isolation: the destination page's JavaScript can read the populated input and receives `input`/`change` events, and screenshots, binary attachments, pre-hook observers, or fragmented/re-encoded strings are outside scope.
- **Zero external traffic**: Makes no outbound third-party network calls, spawns no background daemons or shell commands, makes no LLM calls, and collects no telemetry.

## Testing

```bash
python3 -I -B -m unittest discover -s tests -p 'test_*.py'
python3 -I -B tests/verify_e2e.py --hermes /path/to/hermes --chromium /path/to/chromium --scratch /path/to/scratch
```
