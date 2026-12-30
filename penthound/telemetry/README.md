# Telemetry

Telemetry is **off by default**, and no analytics key ships with the product. Nothing is
sent to anyone unless you turn it on and point it at your own account.

## Turning on PostHog

Both are needed:

```bash
export PENTHOUND_POSTHOG_API_KEY="phc_..."   # your own PostHog project key
export PENTHOUND_POSTHOG_TELEMETRY=1         # or PENTHOUND_TELEMETRY=1 for all channels
```

Events go to PostHog's US cloud (`us.i.posthog.com`).

## What is sent

- **System:** OS, architecture, Python and package version
- **Scan:** scan mode, whitebox or blackbox, model name, duration
- **Totals:** findings by severity, agent and tool counts, tokens and estimated cost
- **Errors:** the error type. Sandbox and tool errors also include the error message,
  which can contain details such as paths or hostnames.

Each process uses a random ID that is not saved. Finding descriptions, source code, and
LLM prompts and responses are not sent.

See `posthog.py` for the exact events, and
[docs/integrations.md](../../docs/integrations.md) for OTLP trace export.

## Turning it off

```bash
export PENTHOUND_TELEMETRY=0
```
