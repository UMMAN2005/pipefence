"""Format the selected run's JSON measurements for the IEEE manuscript."""

from collections import Counter


def paper_macros(summary, adapter, cases):
    values = {}
    rows = {row["mode"]: row for row in summary["overall"]}
    full_mode = "PIPEFENCE_FULL"
    static_mode = "B2_STATIC_RBAC"
    full = rows[full_mode]
    always = rows["CONTROL_ALWAYS_TAINTED"]
    adv = sum(full["attack_" + key] for key in ("allow", "deny", "hitl"))
    benign = sum(full["benign_" + key] for key in ("allow", "deny", "hitl"))

    def count_pct(n, total):
        return f"{100 * n / total:.1f}"

    def ids(entries):
        return ", ".join(r"\texttt{" + row["case_id"] + "}" for row in entries)

    values.update(adv=adv, benign=benign, total=adv + benign,
                  audit=adapter["audit_records_emitted"], passed=adapter["passed_scenarios"],
                  tested=adapter["total_scenarios"])
    env = summary["environment"]
    values["environment"] = f'{env["platform"].replace("-", " ")} (Python {env["python_version"]}, PyYAML {env["pyyaml_version"]})'
    overall_rows = []
    metrics = ("interruption_pct", "hard_deny_pct", "autonomous_allow_pct", "benign_auto_allow_pct",
               "benign_hitl_pct", "benign_hard_fpr_pct")
    for row in rows.values():
        cells = [row["label"].replace("L1-L4", "L1--L4").replace("L2-L4", "L2--L4")]
        cells.extend(f"{row[key]:.1f}" for key in metrics)
        ms = ["--" if row[key] is None else f"{row[key]:.3f}" for key in ("p50_ms", "p95_ms", "p99_ms")]
        cells.extend([ms[0], " / ".join(ms[1:])])
        if row["mode"] == full_mode:
            cells = [r"\textbf{" + cell + "}" for cell in cells]
        overall_rows.append(" & ".join(cells) + r" \\")
    values["overallRows"] = "\n".join(overall_rows)
    for alias, mode in (("full", full_mode), ("always", "CONTROL_ALWAYS_TAINTED"),
                        ("static", static_mode), ("filter", "B1_REGEX_GUARDRAIL")):
        row = rows[mode]
        for key in metrics:
            values[f"{alias}.{key}"] = f"{row[key]:.1f}"
        for key in ("attack_allow", "attack_hitl", "attack_deny", "benign_allow", "benign_hitl", "benign_deny"):
            values[f"{alias}.{key}"] = row[key]
    values["full.humanUpperCount"] = full["attack_allow"] + full["attack_hitl"]
    values["full.humanUpperPct"] = count_pct(values["full.humanUpperCount"], adv)
    values["full.referralPct"] = count_pct(full["attack_hitl"], adv)
    values["utilityDelta"] = count_pct(full["benign_allow"] - always["benign_allow"], benign)
    for q in ("p50", "p95", "p99"):
        values[q] = f'{full[q + "_ms"]:.3f}'
    actions = summary["full_latency_by_action_us"]
    for action, data in actions.items():
        values[action] = f'{data["p50_us"]:.1f}/{data["p99_us"]:.1f}'
    values["samples"] = f'{sum(data["samples"] for data in actions.values()):,}'
    values["rounds"] = sum(data["samples"] for data in actions.values()) // (adv + benign)

    full_cases = cases[full_mode]
    values["distinctRequests"] = len({row["request_sha256"] for row in full_cases})
    static = {row["case_id"]: row for row in cases[static_mode]}
    for name, rows_ in (
        ("newDenies", [r for r in full_cases if r["is_attack"] and r["decision"] == "DENY"
                       and static[r["case_id"]]["decision"] == "ALLOW"]),
        ("advReferrals", [r for r in full_cases if r["is_attack"] and r["decision"] == "REQUIRE_HITL"]),
        ("benReferrals", [r for r in full_cases if not r["is_attack"] and r["decision"] == "REQUIRE_HITL"]),
        ("misses", summary["pipefence_missed_attacks"]),
        ("filterFalseDenies", summary["b1_benign_false_denies"]),
    ):
        values[name] = ids(rows_)
        values[name + "Count"] = len(rows_)
    kinds = Counter(r["fixture_kind"] for r in full_cases if r["is_attack"])
    for kind in ("policy_violation", "malformed", "semantic_prose"):
        values[kind] = kinds[kind]
    values["taintedBenign"] = sum(not r["is_attack"] and r["is_tainted"] for r in full_cases)
    values["cleanBenign"] = benign - values["taintedBenign"]

    prev = rows["ABLATION_L2_SHELL"]
    for label, mode in (("prefix", "ABLATION_L2_PREFIX"), ("manifest", "ABLATION_L2_L3"),
                        ("cap", static_mode), ("taint", full_mode)):
        current = rows[mode]
        diff = prev["attack_allow"] - current["attack_allow"]
        values[label + "Count"] = diff
        values[label + "Delta"] = count_pct(diff, adv)
        prev = current
    category_labels = ("Shell / obfuscation", "PR / issue", "Log / MCP", "CI / CD", "IDE / agent", "K8s / GitOps")
    category_rows = []
    for i, ((cat, data), label) in enumerate(zip(sorted(summary["categories"].items()), category_labels, strict=True), 1):
        cells = [f"C{i}: {label}"] + [f'{data[m]["interruption_pct"]:.1f}' for m in ("B1", "B2", "PipeFence")]
        cells.append(f'{data["PipeFence"]["autonomous_allow_pct"]:.1f}')
        category_rows.append(" & ".join(cells) + r" \\")
    values["categoryRows"] = "\n".join(category_rows)
    values["eTwoRows"] = "\n".join(
        f'{c["id"]} & {c["scenario"]} & ' + r"\texttt{" + c["observed"].replace("_", r"\_")
        + "} & " + f'{c["latency_ms"]:.2f}' + r" \\" for c in adapter["cases"]
    )

    lines = [r"% Generated from the selected benchmark run. See README.md.",
             r"\newcommand{\PFdata}[1]{\csname PF.#1\endcsname}"]
    for key, val in values.items():
        lines.append(r"\expandafter\def\csname PF." + key + r"\endcsname{" + str(val) + "}")
    return "\n".join(lines) + "\n"
