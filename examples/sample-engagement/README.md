# Sample engagement fixture (redacted / synthetic)

Synthetic mini-app + partial `security-review/` used for demos and CI.
**Not** a real company. No live secrets.

```bash
python3 tools/compute_release_grade.py \
  --report examples/sample-engagement/security-review \
  --commit sample000deadbeef --llm-na --write
```
