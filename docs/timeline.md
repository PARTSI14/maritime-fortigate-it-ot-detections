# Timeline

Confidence legend: **[O]** official (USCG/FBI/CISA/vendor PSIRT) · **[P]** major press · **[U]** unverified / single-source

| Date | Event | Conf. |
|---|---|---|
| Dec 2025 | Fortinet patches FortiCloud SSO bypasses CVE-2025-59718 / CVE-2025-59719. | O |
| 20–22 Jan 2026 | FortiGate customers report rogue admin accounts on fully patched devices; attackers log in via FortiCloud SSO (`cloud-init@mail.io`), create local admins and VPN users, exfiltrate configs within seconds. Fortinet locks two malicious FortiCloud accounts on 22 Jan. | O |
| 27 Jan 2026 | **CVE-2026-24858** (CVSS 9.4) published; added to CISA KEV. | O |
| 28 Feb 2026 | Start of US–Israel / Iran war; heavy GNSS jamming in Gulf region. | P |
| 21 Aug 2026 | USCG Cyber Protection Team + FBI Cyber Action Team board first inbound foreign-flagged tanker (Gulf of Mexico) after indications of network compromise. | O |
| 24 Aug 2026 | Second vessel boarded. | O |
| 4 Sep 2026 | **USCG/FBI Maritime Cyber Alert 02‑26**: nation-state actors exploiting FortiGate devices on vessels and facilities in the Marine Transportation System. Names CVE-2026-24858, CVE-2025-25252, FortiBleed. | O |
| 9 Sep 2026 | CISA adds FortiOS CVE-2025-25249 (cw_acd heap overflow) to KEV. *(related, not named in MCA 02‑26)* | O |
| 16 Sep 2026 | FBI/USCG joint statement on the boardings; no operational disruption, no danger to crew. | O |
| 2 Oct 2026 | Report of attacker reach into propulsion-related systems – assessed as visibility, not control. | U |
| 19–20 Oct 2026 | USCG NVIC 02‑26 guidance published. | O |
| 17–20 Nov 2026 | Equinor IT systems attacked (production unaffected). *(possibly unrelated)* | P |
| 23–24 Nov 2026 | **WSJ**: up to 50 tankers targeted; Iran primary suspect; Coast Guard cyber teams sent to ≥4 ships; bomb threats and ransom note to *VL Prosperity* ("planned execution"). | P |
| 25 Nov 2026 | FBI/USCG: no current reports of operational disruption. US official: "up to 50" is an intelligence estimate. | P |
| 2 Dec 2026 | Continued coverage: attackers reportedly pivoted from IT to OT on some vessels; Russia also considered. | P |
| 16 Jul 2027 | USCG maritime cybersecurity rule compliance deadline (US-flag vessels / facilities). | O |

## Open questions
- Exact initial access per vessel (CVE vs. stolen credentials).
- Dwell time and commands executed on OT.
- Full list of affected ships.
- Source of ransom note / Farsi-language threats.
