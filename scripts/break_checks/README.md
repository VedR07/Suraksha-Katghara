# Temporary-break checks

Each script applies one deliberate defect at a time, runs tests and restores the file byte for
byte. Every break must make at least one test fail; a break the suite does not catch is printed
under `BREAKS NOT CAUGHT BY ANY TEST` and the script exits with status 1.

A break can name test folders (`tests=`). Those run first and stop at the first failure; the full
suite runs only if none of them fails. The failing test must also pass again once the file is
restored, otherwise the break is reported as not caught.

```
uv run scripts/break_checks/m1_data_layer.py
uv run scripts/break_checks/m2_contracts.py
uv run scripts/break_checks/m3_engine.py
uv run scripts/break_checks/m4a_execution.py
uv run scripts/break_checks/m4b_process_boundary.py
uv run scripts/break_checks/m5_second_action.py
uv run scripts/break_checks/m6_demo_ui.py
uv run scripts/break_checks/m7_llm_agent.py
uv run scripts/break_checks/m75_idempotency.py
uv run scripts/break_checks/m76_domain_packs.py
uv run scripts/break_checks/m77_task_scope.py
```

The scripts refuse to run if a target file has uncommitted changes. They edit source files while
running, so do not edit the repository or run tests in parallel with them.
