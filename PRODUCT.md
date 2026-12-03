# PatchProof Product Truth

## Product Identity
- Name: PatchProof
- Audience: MSP network engineers, security engineers, and IT operations teams auditing firewall and router firmware against CISA KEV and NVD CVEs.
- Live URL: https://sz3lp.github.io/patchproof/
- Repository: c:\Users\lukep\SentientZone\patchproof

## Verified Supported Inputs & Parsers
- FortiGate FortiOS 6.0 through 7.6 `.conf` backups (`config system global` / header version detection)
- Cisco ASA / FTD / IOS-XE running-config text files
- RMM / documentation CSV exports (Auvik, Domotz, IT Glue, Liongard)
- Manual single-device lookup (vendor + firmware version + optional hostname)
- Do NOT claim Palo Alto PAN-OS XML parsing, SonicWall, or WatchGuard support unless implemented and tested.

## Verified Architecture & Security Boundaries
- Free browser audit runs 100% locally in browser memory; passwords, PSKs, and sensitive keys are stripped before evaluation and never transmitted to a server during free scans.
- Pro tier uses Supabase Auth (`pro-auth` Edge Function) and daily scheduled cloud monitoring (`daily-monitor` Edge Function, 06:30 UTC) with Slack OAuth / incoming webhook, Discord, or Microsoft Teams alert routing.
- Database tables use Row Level Security (RLS); service-role keys live only in Edge Function secrets, never in `web/`.

## Proof & Copy Rules
- Never invent customer quotes, testimonials, SLA numbers, or compliance badges (e.g. SOC 2).
- Banned AI tics: em-dashes in UI copy, "seamless", "effortlessly", "supercharge", "unlock the power", "elevate your", "next-gen", "game-changer", "delve", "tapestry".
- Only cite advisory counts or KEV counts dynamically loaded from `web/data/advisories.json` (or verified runtime output).
