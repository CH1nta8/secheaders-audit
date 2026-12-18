from __future__ import annotations
import json, sys
from typing import Any, Dict

def to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=True)

def to_console(result: Dict[str, Any]) -> str:
    if result.get("error"):
        return f"ERROR scanning {result['url']}: {result['error']}"
    use_color = sys.stdout.isatty()
    colors = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
             "low": "\033[36m", "info": "\033[90m"}
    reset = "\033[0m"
    out = [f"SecHeaders-Audit | {result['url']}",
          f"Status: {result['status']}   Risk score: {result['risk_score']}/100   Grade: {result['grade']}",
          ""]
    for f in result["findings"]:
        tag = f"[{f['severity'].upper()}]"
        if use_color:
            tag = colors.get(f["severity"], "") + tag + reset
        out.append(f"{tag} {f['rule_id']} {f['title']}")
        out.append(f"    evidence: {f['evidence']}")
        out.append(f"    fix:      {f['recommendation']}")
        out.append("")
    if not result["findings"]:
        out.append("No findings.")
    return "\n".join(out)
