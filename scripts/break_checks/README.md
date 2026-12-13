# Temporary-break checks

Each script applies one deliberate defect at a time, runs the full test suite and restores the
file byte for byte. Every break must make at least one test fail; a break the suite does not
catch is printed under `BREAKS NOT CAUGHT BY ANY TEST` and the script exits with status 1.

```
uv run scripts/break_checks/m1_data_layer.py
uv run scripts/break_checks/m2_contracts.py
uv run scripts/break_checks/m3_engine.py
uv run scripts/break_checks/m4a_execution.py
uv run scripts/break_checks/m4b_process_boundary.py
```

The scripts refuse to run if a target file has uncommitted changes. They edit source files while
running, so do not edit the repository or run tests in parallel with them.
