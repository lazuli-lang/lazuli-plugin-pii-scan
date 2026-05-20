# @plugin/pii-scan

Richer PII detection for Lazuli observability redaction: CPF, CNPJ,
email, phone, credit card, custom dictionaries, and common operational
secrets.

Status: Go adapter in development.

The plugin implements `observability.Redactor` and auto-registers from
`init()`, replacing the runtime's baseline regex redactor when imported by
the generated Go app.

This pairs with the future `@cap.PII` IR vocabulary when BIG-IR ships.
