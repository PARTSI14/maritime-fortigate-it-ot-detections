# Field mapping – FortiOS syslog ↔ Sentinel CommonSecurityLog (CEF)

FortiOS log fields vary slightly by version and by whether you ship **syslog key=value** or **CEF**. Validate against your own data.

| FortiOS syslog | CEF / CommonSecurityLog | Notes |
|---|---|---|
| `logid` | `DeviceEventClassID` | e.g. `0100032001` admin login success |
| `type` | `AdditionalExtensions` → `FTNTFGTtype` | `event`, `traffic`, `utm` |
| `subtype` | `AdditionalExtensions` → `FTNTFGTsubtype` / `DeviceEventCategory` | `system`, `vpn`, `user` |
| `action` | `DeviceAction` | `login`, `Add`, `Edit`, `tunnel-up`, `ssl-login-fail` |
| `status` | `AdditionalExtensions` → `FTNTFGTstatus` / `EventOutcome` | `success`, `failed` |
| `user` | `DestinationUserName` / `SourceUserName` | admin or VPN user |
| `srcip` | `SourceIP` | |
| `dstip` | `DestinationIP` | |
| `ui` | `AdditionalExtensions` → `FTNTFGTui` | `GUI(1.2.3.4)`, `https(…)`, `ssh(…)` |
| `method` | `AdditionalExtensions` → `FTNTFGTmethod` | `sso`, `https`, `ssh` |
| `cfgpath` | `AdditionalExtensions` → `FTNTFGTcfgpath` | `system.admin`, `firewall.policy`, `user.local` |
| `cfgobj` | `AdditionalExtensions` → `FTNTFGTcfgobj` | object name (e.g. new admin name) |
| `cfgattr` | `AdditionalExtensions` → `FTNTFGTcfgattr` | changed attributes |
| `msg` | `Message` | free text |
| `tunneltype` | `AdditionalExtensions` → `FTNTFGTtunneltype` | `ssl-tunnel`, `ssl-web` |
| `remip` | `AdditionalExtensions` → `FTNTFGTremip` | VPN client public IP |
| `tunnelip` | `AdditionalExtensions` → `FTNTFGTtunnelip` | assigned VPN pool IP |

Useful logids (verify against FortiOS Log Reference for your version):

| logid | Meaning |
|---|---|
| `0100032001` | Admin login successful |
| `0100032002` | Admin login failed |
| `0100044545` | Configuration object deleted |
| `0100044546` | Configuration attribute changed (Edit) |
| `0100044547` | Configuration object added |

The KQL rules use a helper `parse_ext()` pattern (`extract(@"FTNTFGTcfgpath=([^;]+)", 1, AdditionalExtensions)`) so they work whether or not your connector normalises these fields.
