import json
from pathlib import Path

ov = json.loads(Path("reports/tetc_overlap_battery.json").read_text(encoding="utf-8"))
sa = ov.get("summary_short_offset_ablations") or {}
print("fixed", sa.get("correlator"))
print("time", sa.get("correlator_time_only"))
for k, v in (sa.get("ablation_cross") or {}).items():
    print(k, v["n_cross"], "/", v["n"])
sh = ov.get("summary_shared_short_hub_aj") or {}
print("shared fixed", sh.get("correlator"))
for k, v in (sh.get("ablation_cross") or {}).items():
    print("sh", k, v["n_cross"], "/", v["n"])
