# net-redact

**Offline, reversible redaction for network configs and logs, before you paste them into an AI assistant, a ticket, or a vendor case.**

[Live demo](https://net-redact.pages.dev) · [The Patch Pitfalls Report](https://netopsweekly.substack.com) · Companion tool: [patch-runbook](https://patch-runbook.pages.dev)

> 繁體中文：net-redact 是 100% 在瀏覽器本機執行的設定檔／日誌去敏與還原工具，資料不會上傳，可離線使用。

## What it does

Paste a config or log (or drop a file) and net-redact replaces sensitive values with consistent tokens, so the structure and subnet relationships stay readable. After an AI assistant or colleague replies with tokens such as `LAN_A_H1` or `SECRET_01`, paste the reply into the **Restore** tab to put the real values back.

- **Sanitize**: masks IPs, hostnames, domains, MACs, emails, credentials and vendor-specific secrets, and shows a redaction summary and mapping table.
- **Leak check**: flags values that may still be exposed in the sanitized output. Highlight any remaining text and use **Mask highlighted text** to add it to the custom dictionary and re-run the full redaction.
- **Restore**: single-pass, longest-match restore that tolerates common formatting changes in AI replies (backticks, brackets, case). Reports how many places were restored.
- **Mapping export / import**: the mapping table lives in memory only. You can export it as JSON and import it later. The exported JSON contains the **real values in plaintext**, so keep it local.
- English UI with a 繁體中文 toggle, plus built-in synthetic samples.

## Supported platforms and inputs

Vendor modes: **Auto**, **Cisco IOS & ASA**, **FortiGate**, **Palo Alto (set / XML)**, **Windows & IIS**, **Generic Syslog**.

| Area | What gets redacted |
| --- | --- |
| Generic | IPv4 / CIDR, IPv6, MAC addresses, FQDNs / domains, email addresses, Bearer / API keys, multi-line PEM private key blocks |
| Cisco IOS / ASA | `hostname`, `ip domain-name`, `enable secret/password`, `username ... secret/password`, `snmp-server community`, SNMP trap communities, SNMPv3 auth/priv passwords, BGP neighbor passwords, OSPF keys, HSRP key strings, TACACS/RADIUS keys, ISAKMP / IKEv2 pre-shared keys, interface descriptions (optional) |
| FortiGate | `set hostname`, `set alias`, single-line and multi-line `ENC` values, `auth-pwd`, `priv-pwd`, `passphrase`, `private-key`, SNMP community, VPN peer |
| Palo Alto (set / XML) | hostname, `-AQ==` encrypted values (such as `phash`, keys, secrets, bind passwords, SNMPv3 passwords), pre-shared keys, shared secrets, SNMP community strings |
| Windows / IIS | `web.config` values such as `machineKey` keys and connection-string credentials, plus W3C log fields such as client/server IPs and usernames |
| Custom dictionary | Your own terms (company names, site codes, customer abbreviations), one per line, case-insensitive |

Options:

- **IP mode**: readable tokens (`LAN_A_H1`, `PUB_NET1_H1`) or fake IPs that keep subnet grouping (TEST-NET / RFC 2544 ranges for public space, CGNAT `100.64.0.0/10` for private space). Hosts in the same /24 map to the same group.
- **Keep public DNS** resolvers such as 8.8.8.8 and 1.1.1.1.
- **Keep MAC OUI** (first 3 bytes).
- **Mask interface description / alias** (on by default).

Guardrails to avoid false positives: subnet and wildcard masks, `0.0.0.0`, `127.0.0.1`, SNMP OIDs, version numbers and firmware file names are left alone.

File input: `.conf`, `.cfg`, `.log`, `.txt`, `.xml`, `.config` (read locally).

## Run locally

No install is needed to use the tool:

1. Download or clone this repository.
2. Open [`cf-pages-deploy/index.html`](cf-pages-deploy/index.html) in any modern browser, directly from disk (`file://`). This is the built single-file offline version, the same file served at the live demo.

> The `index.html` in the repository root is the Vite source entry and needs a build. Use `cf-pages-deploy/index.html` to run the tool as is.

To build from source (Node.js):

```bash
npm ci
npm test              # Vitest suite
npm run build         # type-check + single-file build into dist/
npm run check:external  # static check: no external resources in the build
```

`npm run dev` starts the Vite dev server for development.

## Security and privacy model

- **100% client-side.** All processing happens in your browser. There is no backend, no account, no analytics and no telemetry.
- **Strict Content-Security-Policy** in the built file: `default-src 'none'` and `connect-src 'none'`, with scripts and styles allowed only by SHA-256 hash. The page cannot make network requests.
- **Works offline** from local disk. Use **Download offline version** to save a copy, then open it with Wi-Fi off to verify.
- Nothing you paste is stored by the tool. The mapping table is kept in memory for the current session unless you export it.

## Disclaimer

Automated redaction can miss values. Always review the sanitized output yourself before sharing it, and check restored commands before applying them. This tool is provided as is, without warranty (see [LICENSE](LICENSE)).

## License

[MIT](LICENSE) © 2026 netopsweekly
