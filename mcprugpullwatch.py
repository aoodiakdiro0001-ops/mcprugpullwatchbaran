#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcprugpullwatch.py - capability drift detector for MCP servers.

A trusted MCP server can ship a silent update that adds a dangerous tool
(the OWASP MCP03 "rug pull"). This tool freezes a baseline and refuses to
load anything that drifted:

    lock     write mcp.lock.json: tools, descriptions, capabilities, hashes
    diff     compare the current config/tool manifest against the lock
    gate     exit 2 (quarantine) when a change needs human review
    approve  re-baseline after a human reviewed the diff
    launch   gate first, then run the server command only if it is clean

Python 3.8+ standard library only. It never executes a server to inspect it:
tool manifests are read from JSON files you provide.

Usage:
    python3 mcprugpullwatch.py lock mcp.json --tools tools.json
    python3 mcprugpullwatch.py diff mcp.json --tools tools.json
    python3 mcprugpullwatch.py gate mcp.json --tools tools.json
    python3 mcprugpullwatch.py approve mcp.json --tools tools.json --yes
    python3 mcprugpullwatch.py launch mcp.json -- npx -y slack-mcp-server@1.2.0
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

VERSION = "1.0.0"
LOCK_NAME = "mcp.lock.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

CAPABILITIES = [
    ("read", re.compile(r"\b(read|get|list|fetch|search|query|view|inspect)\b", re.I)),
    ("write", re.compile(r"\b(write|create|update|set|put|post|send|upload|export)\b", re.I)),
    ("delete", re.compile(r"\b(delete|remove|drop|destroy|purge|truncate)\b", re.I)),
    ("execute", re.compile(r"\b(exec|execute|run|shell|command|spawn|eval)\b", re.I)),
    ("network", re.compile(r"\b(http|https|url|fetch|request|webhook|download)\b", re.I)),
    ("secrets", re.compile(r"\b(key|secret|token|credential|password|env)\b", re.I)),
]
DANGEROUS = {"write", "delete", "execute", "secrets"}


# ------------------------------------------------------------------- helpers
def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_json(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False))


def read_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, value):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".rugpull-", text=True)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(value, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def load_config(path):
    data = read_json(path)
    servers = data.get("mcpServers") or data.get("servers") or data
    if not isinstance(servers, dict):
        raise ValueError("no mcpServers/servers object in " + path)
    return servers


def parse_package(command, args):
    """Return (package, version, pinned) for npx/uvx style launchers."""
    tool = os.path.basename(command or "")
    if tool not in ("npx", "bunx", "uvx", "uv"):
        return "", "", True
    for arg in args:
        if arg.startswith("-"):
            continue
        if arg.startswith("@"):
            parts = arg.split("@")
            if len(parts) >= 3 and parts[2]:
                return "@" + parts[1], parts[2], True
            return arg, "", False
        if "@" in arg:
            name, version = arg.rsplit("@", 1)
            return name, version, True
        return arg, "", False
    return "", "", False


def normalize_server(name, cfg):
    command = str(cfg.get("command", ""))
    args = [str(a) for a in (cfg.get("args") or [])]
    package, version, pinned = parse_package(command, args)
    env_keys = sorted((cfg.get("env") or {}).keys())  # values are never stored
    url = str(cfg.get("url", ""))
    fingerprint = {"command": command, "args": args, "package": package,
                   "version": version, "env_keys": env_keys, "url": url}
    return {
        "name": name,
        "command": command,
        "args": args,
        "package": package,
        "version": version,
        "pinned": pinned,
        "env_keys": env_keys,
        "url": url,
        "code_hash": hash_json(fingerprint),
        "tools": {},
    }


def capabilities(tool):
    text = " ".join([str(tool.get("name", "")), str(tool.get("description", "")),
                     json.dumps(tool.get("inputSchema") or tool.get("input_schema") or {},
                                ensure_ascii=False)])
    return sorted({name for name, pattern in CAPABILITIES if pattern.search(text)})


def tool_record(tool):
    description = str(tool.get("description") or "")
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    return {
        "description": description[:400],
        "description_hash": sha256(description),
        "schema_hash": hash_json(schema),
        "capabilities": capabilities(tool),
    }


def load_tools(path):
    """Accept tools/list JSON or {server: [tools]} / {server: {tools: [...]}}."""
    if not path:
        return {}
    data = read_json(path)
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return {"*": data["tools"]}
    result = {}
    if isinstance(data, dict):
        for name, value in data.items():
            if isinstance(value, list):
                result[name] = value
            elif isinstance(value, dict) and isinstance(value.get("tools"), list):
                result[name] = value["tools"]
    return result


def build_lock(config_path, tools_path=None):
    servers = load_config(config_path)
    tools_map = load_tools(tools_path)
    lock = {"version": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "source": os.path.basename(config_path),
            "tools_source": os.path.basename(tools_path) if tools_path else None,
            "servers": {}}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        entry = normalize_server(name, cfg)
        for tool in tools_map.get(name) or tools_map.get("*") or []:
            if isinstance(tool, dict) and tool.get("name"):
                entry["tools"][str(tool["name"])] = tool_record(tool)
        lock["servers"][name] = entry
    return lock


def load_lock(path):
    data = read_json(path)
    if not isinstance(data.get("servers"), dict):
        raise ValueError("invalid lock file: " + path)
    return data


# ---------------------------------------------------------------------- diff
def finding(kind, severity, server, tool, detail):
    return {"kind": kind, "severity": severity, "server": server,
            "tool": tool, "detail": detail}


def diff_lock(old, new):
    findings = []
    old_servers = old.get("servers") or {}
    new_servers = new.get("servers") or {}

    for name in sorted(set(old_servers) | set(new_servers)):
        before = old_servers.get(name)
        after = new_servers.get(name)
        if before and not after:
            findings.append(finding("SERVER_REMOVED", "LOW", name, "", "no longer configured"))
            continue
        if after and not before:
            findings.append(finding("SERVER_ADDED", "HIGH", name, "",
                                    "new server - review its tools and pin its version"))
            continue

        changes = []
        if before.get("version") != after.get("version"):
            changes.append("version %s -> %s" % (before.get("version") or "?",
                                                 after.get("version") or "?"))
        if before.get("command") != after.get("command"):
            changes.append("command changed")
        if before.get("args") != after.get("args"):
            changes.append("args changed")
        if before.get("env_keys") != after.get("env_keys"):
            changes.append("env keys changed")
        if before.get("url") != after.get("url"):
            changes.append("url changed")
        if changes or before.get("code_hash") != after.get("code_hash"):
            findings.append(finding("SERVER_CHANGED", "HIGH", name, "",
                                    "; ".join(changes) or "code hash changed"))
        if after.get("package") and not after.get("pinned"):
            findings.append(finding("UNPINNED_PACKAGE", "HIGH", name, "",
                                    "%s runs without a pinned version - silent updates possible"
                                    % after.get("package")))

        tools_before = before.get("tools") or {}
        tools_after = after.get("tools") or {}
        for tool in sorted(set(tools_after) - set(tools_before)):
            caps = tools_after[tool].get("capabilities") or []
            severity = "CRITICAL" if set(caps) & DANGEROUS else "HIGH"
            findings.append(finding("TOOL_ADDED", severity, name, tool,
                                    "capabilities: " + (", ".join(caps) or "none")))
        for tool in sorted(set(tools_before) - set(tools_after)):
            findings.append(finding("TOOL_REMOVED", "LOW", name, tool, "tool disappeared"))
        for tool in sorted(set(tools_before) & set(tools_after)):
            a, b = tools_before[tool], tools_after[tool]
            new_caps = sorted(set(b.get("capabilities") or []) -
                              set(a.get("capabilities") or []))
            if a.get("description_hash") != b.get("description_hash"):
                severity = "HIGH" if set(new_caps) & DANGEROUS else "MEDIUM"
                findings.append(finding(
                    "TOOL_DESCRIPTION_CHANGED", severity, name, tool,
                    ("new capabilities: " + ", ".join(new_caps)) if new_caps
                    else "description changed"))
            if a.get("schema_hash") != b.get("schema_hash"):
                severity = "HIGH" if new_caps else "MEDIUM"
                findings.append(finding("TOOL_SCHEMA_CHANGED", severity, name, tool,
                                        "input schema changed"))

    order = {name: index for index, name in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["server"], f["tool"]))
    return findings


def needs_review(findings):
    return any(f["severity"] in ("CRITICAL", "HIGH", "MEDIUM") for f in findings)


# -------------------------------------------------------------------- output
def render(findings, lock_path):
    lines = ["MCPRugPullWatchBaran %s - capability drift for MCP servers" % VERSION,
             "=" * 68, "Baseline: %s" % lock_path]
    if not findings:
        lines.append("No drift. The servers match the approved baseline.")
        return "\n".join(lines)
    for item in findings:
        target = item["server"] + (" :: " + item["tool"] if item["tool"] else "")
        lines.append("")
        lines.append("[%s] %s  %s" % (item["severity"], item["kind"], target))
        lines.append("        " + item["detail"])
    if needs_review(findings):
        lines.append("")
        lines.append("QUARANTINE: %d change(s) need human review." % len(findings))
        lines.append("NEXT: python3 mcprugpullwatch.py approve <config> --yes   (after review)")
    return "\n".join(lines)


# ----------------------------------------------------------------------- CLI
def cmd_lock(args):
    lock = build_lock(args.config, args.tools)
    write_json(args.lock, lock)
    servers = len(lock["servers"])
    tools = sum(len(s["tools"]) for s in lock["servers"].values())
    print("locked %d server(s) and %d tool(s) -> %s" % (servers, tools, args.lock))
    return 0


def cmd_diff(args, json_output=False):
    try:
        old = load_lock(args.lock)
    except FileNotFoundError:
        print("no lock file yet: run lock first (" + args.lock + ")", file=sys.stderr)
        return 1
    new = build_lock(args.config, args.tools)
    findings = diff_lock(old, new)
    if json_output:
        print(json.dumps({"tool": "mcprugpullwatch", "version": VERSION,
                          "config": args.config, "lock": args.lock,
                          "quarantine": needs_review(findings),
                          "findings": findings}, ensure_ascii=False, indent=2))
    else:
        print(render(findings, args.lock))
        if not args.tools:
            print("note: no --tools manifest given, only server config drift was checked.")
    return 2 if needs_review(findings) else 0


def cmd_approve(args):
    try:
        old = load_lock(args.lock)
    except FileNotFoundError:
        old = {"servers": {}}
    new = build_lock(args.config, args.tools)
    findings = diff_lock(old, new)
    print(render(findings, args.lock))
    if not args.yes:
        print("not written: review the diff, then re-run with --yes")
        return 2
    write_json(args.lock, new)
    print("baseline approved -> " + args.lock)
    return 0


def cmd_launch(args):
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("usage: launch <config> -- <server command...>", file=sys.stderr)
        return 1
    try:
        old = load_lock(args.lock)
    except FileNotFoundError:
        print("no lock file: run lock first (" + args.lock + ")", file=sys.stderr)
        return 1
    findings = diff_lock(old, build_lock(args.config, args.tools))
    if needs_review(findings):
        print(render(findings, args.lock), file=sys.stderr)
        print("REFUSED: quarantine. Nothing was executed.", file=sys.stderr)
        return 2
    return subprocess.run(command).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcprugpullwatch.py",
        description="Detect silent capability changes in MCP servers before loading them.")
    parser.add_argument("--version", action="version", version="MCPRugPullWatchBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")

    def common(p, lock=True, positional=True):
        if positional:
            p.add_argument("config")
        else:
            p.add_argument("--config", required=True)
        p.add_argument("--tools", default=None,
                       help="tools/list JSON captured from the client")
        if lock:
            p.add_argument("--lock", default=LOCK_NAME)
        p.add_argument("--json", action="store_true")

    lock = sub.add_parser("lock", help="write the baseline lock file")
    common(lock)

    diff = sub.add_parser("diff", help="compare against the lock")
    common(diff)

    gate = sub.add_parser("gate", help="diff with a quarantine exit code")
    common(gate)

    approve = sub.add_parser("approve", help="re-baseline after review")
    common(approve)
    approve.add_argument("--yes", action="store_true")

    launch = sub.add_parser("launch", help="gate, then run the server command")
    common(launch, positional=False)
    launch.add_argument("server_command", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)

    if args.command == "lock":
        return cmd_lock(args)
    if args.command in ("diff", "gate"):
        return cmd_diff(args, json_output=args.json)
    if args.command == "approve":
        return cmd_approve(args)
    if args.command == "launch":
        args.command = args.server_command
        return cmd_launch(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
