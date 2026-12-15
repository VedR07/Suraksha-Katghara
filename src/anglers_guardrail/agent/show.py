"""One agent event as lines a person can read. Model and customer text is escaped."""

from __future__ import annotations

import json

from anglers_guardrail.agent.runner import printable


def _clip(value: object, limit: int = 600) -> str:
    text = printable(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    return text if len(text) <= limit else text[:limit - 3] + "..."


def event_text(event: dict[str, object]) -> str:
    kind = event.get("event")
    if kind == "model":
        lines = ["", f"── model turn {event['turn']} ({event['stop']})"]
        if event.get("text"):
            lines.append(f"says      {_clip(event['text'])}")
        lines += [f"calls     {_clip(c['name'], 80)} {_clip(c['arguments'])}"
                  for c in event["calls"]]
    elif kind == "submit":
        reply = event["reply"]
        response = reply["response"]
        lines = [f"submit    {_clip(event['proposal'])}"]
        if response is None:
            lines.append(f"reply     {reply['status']} {reply['code'] or ''}")
        else:
            lines.append(f"reply     {response['verdict']} {response['reason_code']}  "
                         f"(decision {response['decision_id']})")
            lines += [f"  {key}: {_clip(response[key])}"
                      for key in ("failed_check", "missing_refs", "evidence_rounds_left",
                                  "result", "untrusted_content")
                      if response.get(key) not in (None, [], {})]
    elif kind == "conformed":
        lines = [f"conformed {_clip(event['tool'], 80)} {_clip(event['argument'], 80)}: "
                 f"the string {_clip(json.dumps(event['from']))} became the integer "
                 f"{_clip(event['to'])}  (schema_conform, agent side)"]
    elif kind == "deferred":
        lines = [f"deferred  {_clip(event['tool'], 80)} {_clip(event['arguments'])}  "
                 "(not submitted: one call per turn)"]
    elif kind == "status":
        lines = [f"status    request {_clip(event['request_id'], 40)}: "
                 f"{_clip(event['state'] or event['status'], 40)}"]
    elif kind == "resubmit":
        lines = [f"resubmit  request {_clip(event['request_id'], 40)} "
                 "(the service had never seen it)"]
    elif kind == "end":
        lines = ["", f"── end: {event['stop']} after {event['turns']} model turns, "
                     f"{event['submissions']} submissions"]
    else:
        lines = [f"agent error: {_clip(event.get('error', event))}"]
    return "\n".join(lines) + "\n"
