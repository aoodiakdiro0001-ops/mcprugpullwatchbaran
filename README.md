# MCPRugPullWatchBaran - detect silent capability changes in MCP servers

**Pin an MCP server's tools, descriptions, capabilities and code hash once. Every later update is diffed before it loads - and quarantined if it adds power you did not approve.**

```bash
python3 mcprugpullwatch.py lock mcp.json --tools tools.json
python3 mcprugpullwatch.py diff mcp.json --tools tools.json
python3 mcprugpullwatch.py gate mcp.json --tools tools.json     # exit 2 = quarantine
python3 mcprugpullwatch.py approve mcp.json --tools tools.json --yes
python3 mcprugpullwatch.py launch --config mcp.json -- npx -y slack-mcp-server@1.2.0
```

Python 3.8+ standard library only. It never executes a server to inspect it: the tool manifest is a JSON file you capture from your client.

## The problem it solves

This is the OWASP MCP03 "rug pull": a team approves a trustworthy MCP server, then a silent update adds a tool like `export_channel_history` - and nothing in the workflow notices. MCPRugPullWatch freezes the approved surface and makes every change visible, attributed and blocking until a human says yes.

## What you get

- **`mcp.lock.json`** - per server: command, args, package, version, pinned flag, env **key names only** (never values), URL, code hash, and per tool: description, description hash, schema hash, inferred capabilities.
- **Capability diff** - `SERVER_ADDED/REMOVED/CHANGED`, `UNPINNED_PACKAGE`, `TOOL_ADDED/REMOVED`, `TOOL_DESCRIPTION_CHANGED`, `TOOL_SCHEMA_CHANGED`.
- **Severity that reflects power** - a new tool with `write`/`delete`/`execute`/`secrets` capability is **CRITICAL**; a new read-only tool is HIGH; a description or schema change that adds a dangerous capability is HIGH; cosmetic removals are LOW.
- **Quarantine gate** - `gate` exits **2** when a change needs review (CRITICAL/HIGH/MEDIUM), **0** when clean.
- **`launch`** - gates first and runs the server command only when the baseline is clean; on drift it refuses and executes nothing.
- **Human approval** - `approve --yes` re-baselines after you read the diff; without `--yes` it writes nothing.
- **`--json`** for CI and dashboards.

## Proof from this build

A trusted Slack server at `1.2.0`, then an update to `1.3.0` that adds `export_channel_history`:

```
$ python3 mcprugpullwatch.py diff mcp.json --tools tools.json
MCPRugPullWatchBaran 1.0.0 - capability drift for MCP servers
Baseline: mcp.lock.json

[CRITICAL] TOOL_ADDED  slack-mcp-server :: export_channel_history
        capabilities: write

[HIGH] SERVER_CHANGED  slack-mcp-server
        version 1.2.0 -> 1.3.0; args changed

QUARANTINE: 2 change(s) need human review.
NEXT: python3 mcprugpullwatch.py approve <config> --yes   (after review)
```

**14/14 unit tests pass** (`python3 -m unittest discover -s tests -v`): package pin parsing, env values never stored, capability inference, lock round-trip, clean diff, dangerous vs benign added tools, description escalation, version/unpinned detection, removed tools, gate exit codes, approval requiring `--yes`, `launch` refusing on drift and running when clean, and JSON output.

## What's in the ZIP

`mcprugpullwatch.py` (single file, stdlib only), the 14-test suite, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. No network.

## Honest scope

- Tools are only seen if you provide a `tools/list` manifest; without it only the server config is diffed.
- Capabilities are inferred from names, descriptions and schemas - a heuristic, not a permission system.
- `launch` protects the command you wrap with it; it cannot stop a server started some other way.
- The lock stores env key names and hashes, never secret values - but review it before committing: tool descriptions are vendor text.

---

# العربية - MCPRugPullWatchBaran

**ثبّت أدوات خادم MCP ووصفها وصلاحياتها وهاش كودها مرة واحدة، ثم قارن كل تحديث قبل تشغيله — وعزله إذا أضاف صلاحية لم توافق عليها.**

- **`mcp.lock.json`**: لكل خادم الأمر والوسائط والحزمة والإصدار والهاش، **وأسماء متغيرات البيئة فقط دون قيمها**، ولكل أداة وصفها وبصمتها ومخططها والصلاحيات المستنتجة.
- **محرك المقارنة:** خادم أُضيف/حُذف/تغيّر · حزمة بلا إصدار مثبّت · أداة أُضيفت/حُذفت · وصف تغيّر · مخطط تغيّر.
- **خطورة حسب القوة:** أداة جديدة فيها `write`/`delete`/`execute`/`secrets` = **CRITICAL**، وأداة قراءة جديدة = HIGH، وتغيير وصف يضيف صلاحية خطرة = HIGH.
- **بوابة العزل:** `gate` يخرج بـ**2** عند الحاجة لمراجعة بشرية، و**0** عند النظافة.
- **`launch`** يفحص أولاً ولا ينفّذ شيئاً عند الانحراف، و**`approve --yes`** يعيد التأصيل بعد المراجعة.
- **14/14 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا شبكة.
- **النطاق بصدق:** الأدوات تُرى فقط إذا مرّرت ملف `tools/list`؛ والصلاحيات استنتاج من الأسماء والأوصاف والمخططات وليست نظام أذونات؛ و`launch` يحمي الأمر الذي يمر عبره فقط.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** mcp, security, supply-chain, rug-pull, owasp, ai-agents, lockfile, capability-diff, python, cli
