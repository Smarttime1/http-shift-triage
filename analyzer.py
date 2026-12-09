"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from collections import Counter

from datetime import datetime, timezone, timedelta

import ipaddress

import json

import re

def _lines(text):
    lines = text.splitlines()
    if len(lines) > 25000:
        raise ValueError("عدد الأسطر يتجاوز الحد (25,000).")
    return [(i, s.strip()) for i, s in enumerate(lines, 1) if s.strip()]

def _constant(_):
    raise ValueError("قيم الأرقام غير المحدودة أو NaN غير مدعومة.")

def _object_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("أحد كائنات JSON يحوي مفتاحاً مكرراً.")
        out[key] = value
    return out

def _json(text):
    try:
        value = json.loads(text, parse_constant=_constant, object_pairs_hook=_object_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("المدخل ليس JSON صالحاً أو يتجاوز عمق التداخل المقبول.") from exc
    return _object(value)

def _object(value):
    if not isinstance(value, dict):
        raise ValueError("توقعت كائن JSON.")
    return value

def _bounded_int(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"أحد الحقول ليس عدداً صحيحاً بين {minimum} و{maximum}.")
    return value

def _f(severity, message, fix):
    return {"severity": severity, "message": message, "fix": fix}

class _Review:
    """Keep full finding counts and prioritize severity when viewer output is bounded."""
    _LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
    def __init__(self):
        self.findings = []
        self.total = 0
        self.severity_counts = Counter()

    def flag(self, severity, message, fix):
        self.total += 1
        self.severity_counts[severity] += 1
        item = _f(severity, message, fix)
        if len(self.findings) < 60:
            self.findings.append(item)
        else:
            weakest = min(self._LEVELS[f["severity"]] for f in self.findings)
            if self._LEVELS[severity] > weakest:
                for i in range(len(self.findings) - 1, -1, -1):
                    if self._LEVELS[self.findings[i]["severity"]] == weakest:
                        self.findings.pop(i)
                        self.findings.append(item)
                        break

    def result(self, summary, **details):
        return {"summary": summary, "findings": self.findings,
                "details": {"total_findings": self.total, "shown_findings": len(self.findings),
                            "severity_counts": dict(self.severity_counts), **details}}

_WEB = re.compile(r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:[^"\\]|\\.)*"\s+([1-5][0-9]{2})(?:\s|$)')

def _web_access(text):
    buckets = Counter()
    skipped = 0
    for _, line in _lines(text):
        match = _WEB.match(line)
        status = int(match[1]) if match else None
        if status is None and line.startswith("{"):
            try:
                status = _bounded_int(_json(line).get("status"), 100, 599)
            except ValueError:
                pass
        if status is None:
            skipped += 1
            continue
        buckets[str(status)] += 1
    total = sum(buckets.values())
    if not total:
        raise ValueError("ما وجدت أسطر سجل ويب بصيغة مدعومة.")
    r = _Review()
    server_errors = sum(n for status, n in buckets.items() if status.startswith("5"))
    denied = buckets["401"] + buckets["403"]
    if server_errors >= 3 and server_errors / total >= .05:
        r.flag("medium", "أخطاء الخادم 5xx بلغت 5% على الأقل، مع 3 حالات أو أكثر.",
               "اربط وقت السجل مع حالة التطبيق والنشر الأخير قبل تشخيص السبب.")
    if denied >= 5 and denied / total >= .10:
        r.flag("low", "ردود 401 و403 بلغت 10% على الأقل، مع 5 حالات أو أكثر.",
               "راجع سياسات المصادقة وحركة العملاء المصرح لهم قبل اعتبارها حادثة.")
    return r.result("مراجعة توزيع رموز HTTP في السجل اكتملت.", parsed=total, skipped=skipped,
                    status_counts=dict(sorted(buckets.items())), denied=denied, server_errors=server_errors)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("النص المدخل غير صالح أو يتجاوز مليوني محرف.")
    return _web_access(text)
