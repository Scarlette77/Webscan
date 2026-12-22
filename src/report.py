"""Turn findings into something a human can act on."""
import json
from dataclasses import asdict

from .models import Finding, Severity

COLOURS = {
    Severity.HIGH: "\033[91m", Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[96m", Severity.INFO: "\033[90m",
}
RESET = "\033[0m"


def counts(findings: list[Finding]) -> dict:
    return {str(s): sum(1 for f in findings if f.severity == s) for s in reversed(Severity)}


def to_console(findings: list[Finding], target: str, colour: bool = True) -> str:
    lines = [f"\nScan report for {target}", "=" * 60]
    if not findings:
        lines.append("No issues found by the checks that are implemented.")
        lines.append("That does NOT mean the site is secure -- see the README.")
        return "\n".join(lines)

    for f in findings:
        tag = f"[{f.severity}]"
        if colour:
            tag = f"{COLOURS[f.severity]}{tag}{RESET}"
        lines += [f"\n{tag} {f.title}", f"    where: {f.url}", f"    saw:   {f.evidence}", f"    fix:   {f.fix}"]
        if f.owasp:
            lines.append(f"    owasp: {f.owasp}")

    summary = ", ".join(f"{n} {sev}" for sev, n in counts(findings).items() if n)
    lines += ["", "=" * 60, f"{len(findings)} findings ({summary})"]
    return "\n".join(lines)


def to_json(findings: list[Finding], target: str) -> str:
    payload = {
        "target": target,
        "summary": counts(findings),
        "findings": [{**asdict(f), "severity": str(f.severity)} for f in findings],
    }
    return json.dumps(payload, indent=2)


def exit_code(findings: list[Finding], fail_on: Severity = Severity.HIGH) -> int:
    """Non-zero when something at or above `fail_on` was found, so CI can fail a build."""
    return 1 if any(f.severity >= fail_on for f in findings) else 0
