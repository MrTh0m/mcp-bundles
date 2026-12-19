"""Safeguards shared by the servers (see GUIDELINES.md).

The text of a server guides the assistant; these checks protect the system
when the text is not followed:

  Window       hours when the riskiest changes may start (maintenance window)
  confirm      a change that cuts access names its target again, once the
               user agreed
  describe     the description of a change: EFFECT, BEFORE, RULES, AFTER
  rules        the instructions of a server: what it reaches, then numbered rules

A refusal raises Refused, whose text starts with "refused:" and says why and
what to do instead.
"""
from __future__ import annotations

import datetime
import re
from typing import Any, Iterable

from mcp_stdio import ToolError


class Refused(ToolError):
    def __init__(self, text: str) -> None:
        super().__init__("refused: " + text)


CONFIRM_ARG = {"type": "string", "description": ("The name of the target, repeated once the user agreed to the change: "
                                                 "a safeguard against acting on the wrong one")}

WINDOW_SETTING = {"type": "string", "title": "Maintenance window", "required": False, "default": "",
                  "description": ("Hours when reboots and upgrades may start, e.g. 01:00-06:00 or "
                                  "01:00-06:00 Europe/Paris. Empty: any time.")}
WINDOW_SETTING_FR = {"title": "Fenêtre de maintenance",
                     "description": ("Heures où les redémarrages et mises à jour peuvent démarrer, par exemple "
                                     "01:00-06:00 ou 01:00-06:00 Europe/Paris. Vide : à toute heure.")}


class Window:
    """Hours when the actions that cut the service may start, e.g.
    "01:00-06:00" or "01:00-06:00 Europe/Paris"; empty: any time. A window
    may cross midnight ("23:00-02:00")."""

    def __init__(self, text: str | None) -> None:
        self.text = (text or "").strip()
        self.start: int | None = None
        self.end: int | None = None
        self.zone: Any = None
        if not self.text:
            return
        match = re.fullmatch(r"(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})(?:\s+(\S+))?", self.text)
        if not match or int(match[1]) > 23 or int(match[3]) > 24 or int(match[2]) > 59 or int(match[4]) > 59:
            raise ToolError(f"invalid maintenance window {self.text!r}: expected e.g. 01:00-06:00 Europe/Paris")
        self.start, self.end = int(match[1]) * 60 + int(match[2]), int(match[3]) * 60 + int(match[4])
        if match[5]:
            try:
                from zoneinfo import ZoneInfo
                self.zone = ZoneInfo(match[5])
            except Exception:  # noqa: BLE001 (unknown zone, or no time zone data)
                raise ToolError(f"unknown time zone {match[5]!r} in the maintenance window") from None

    def describe(self) -> str:
        return self.text or "none (any time)"

    def now_minutes(self) -> int:
        now = datetime.datetime.now(self.zone) if self.zone else datetime.datetime.now()
        return now.hour * 60 + now.minute

    def inside(self) -> bool:
        if self.start is None or self.end is None:
            return True
        now = self.now_minutes()
        if self.start <= self.end:
            return self.start <= now < self.end
        return now >= self.start or now < self.end

    def check(self, action: str) -> None:
        if not self.inside():
            raise Refused(f"{action} only in the maintenance window ({self.text}); "
                          "the user can change the window in the server settings")


def _norm(value: Any) -> str:
    return re.sub(r"[\s:_-]+", "", str(value or "")).lower()


def confirm(args: dict[str, Any], *names: Any, what: str = "target") -> None:
    """Refuse unless args['confirm'] repeats one of the names of the target
    (case, spaces and MAC separators ignored)."""
    given = _norm(args.get("confirm"))
    accepted = [n for n in names if str(n or "").strip()]
    if not given or given not in {_norm(n) for n in accepted}:
        shown = str(accepted[0]) if accepted else what
        raise Refused(f"'confirm' must repeat the {what} ({shown!r}), once the user agreed to the change")


def confirm_all(args: dict[str, Any], items: Iterable[Any], what: str = "targets") -> None:
    """Refuse unless args['confirm'] lists every item (separated by commas or spaces)."""
    given = {_norm(p) for p in re.split(r"[,;\s]+", str(args.get("confirm") or "")) if p.strip()}
    missing = [str(i) for i in items if _norm(i) not in given]
    if missing:
        raise Refused(f"'confirm' must list the {what} again ({', '.join(missing)}), once the user agreed")


def describe(summary: str, effect: str = "", before: str = "", rules: str = "", after: str = "") -> str:
    """Description of a change, in the order of GUIDELINES.md."""
    parts = [summary.strip()]
    for label, text in (("EFFECT", effect), ("BEFORE", before), ("RULES (enforced)", rules), ("AFTER", after)):
        if text.strip():
            parts.append(f"{label}: {text.strip()}")
    return " ".join(parts)


def rules(scope: str, *items: str) -> str:
    """Instructions of a server: what it reaches, then numbered rules."""
    if not items:
        return scope
    return scope + " Rules: " + " ".join(f"({i}) {text.strip()}" for i, text in enumerate(items, 1))


# Rules shared by every server that can change something.
RULE_AGREEMENT = ("Before a change that cuts access, say what it cuts, for whom and for how long, and get the "
                  "user's agreement; the tools that cut access ask for 'confirm', the name of the target, "
                  "repeated after that agreement.")
RULE_READ_FIRST = "Read the current state first, change only what is asked, and read it again afterwards to check."
RULE_WINDOW = ("Respect the maintenance window when one is set; never ask the user to widen it to go faster.")
