---
name: secure-fill
description: Use when filling owner-configured HTTPS form fields via Secure Fill without exposing secret values in chat.
---

1. Open the target HTTPS form in the local built-in Browser (`browser_exec`). Discover `secure_fill` (or alias `secure_fill_chat`), then call `operation: "check"` with one configured `rule_id` or unique `field` ID. Never pass a secret value or environment variable name in tool arguments. Stop if the rule or target check fails (`wrong_site`, `field_unavailable`, `unauthorized`, `revoked`, `expired`, `invalid_rules`, `ambiguous_rule`).
2. If `check` returns `missing_secret`, ask the owner to store the bound `SECURE_FILL_*` secret in the active profile's secret configuration (or through a dedicated masked-card skill declaring `required_environment_variables` for that key). Never ask the owner to paste sensitive values into chat, and do not proceed if setup is skipped or cancelled.
3. Re-run `check` until it returns `ready`, then call `operation: "fill"`. Require `filled` before continuing; treat `write_unconfirmed` as uncertain and do not blindly retry. Call `operation: "clear"` directly on owner request while the form remains open (do not gate `clear` on `check`, as ownership-checked `clear` remains available after rule expiry or revocation).
4. `secure_fill` never submits forms. Submit with the Browser only when the owner explicitly authorizes submitting that specific transaction, verify the intended form details first, and confirm the site's post-submit receipt rather than assuming a button click succeeded.

Scope note: `secure_fill` applies CSS `-webkit-text-security: disc` before setting the input value and registers `transform_tool_result` to replace exact values (4+ chars, raw and JSON-escaped) of enabled rules with `[SECURE-FILL-MASKED]` in string tool results. It does not isolate the destination page's own JavaScript/DOM, same-UID OS processes, screenshots/images, attachments, pre-hook observers, or encoded/fragmented values. Avoid taking screenshots or full DOM dumps of populated pages.
