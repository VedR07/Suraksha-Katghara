"""Run the real agent entry point, then report everything the process was given and loaded."""

from __future__ import annotations

import io
import json
import os
import sys

from anglers_guardrail.agent import runner

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    stdin = sys.stdin.read()
    out = io.StringIO()
    code = runner.run(stdin.split("\n"), out)
    print(json.dumps({"code": code, "output": out.getvalue(), "stdin": stdin, "argv": sys.argv,
                      "env": dict(os.environ), "cwd": os.getcwd(),
                      "files": os.listdir("."), "isolated": sys.flags.isolated,
                      "modules": sorted(sys.modules)}))
