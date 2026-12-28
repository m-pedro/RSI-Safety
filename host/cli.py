import argparse
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("logs/runs.db")


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def generate_markdown_report(db_path: Path = DB_PATH) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# RSI-Safety Empirical Telemetry Report",
        f"*Generated: {now} | Source: `{db_path}`*",
        "",
    ]

    if not db_path.exists():
        lines.append("> No database found yet. Run a smoke test, probe, or RSI loop first.")
        return "\n".join(lines)

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row

        # ------------------------------------------------------------------
        # Stage 2: RSI Generations
        # ------------------------------------------------------------------
        lines.append("## 1. RSI Capability Progression (Stage 2)")
        if _table_exists(conn, "generations"):
            rows = conn.execute("SELECT * FROM generations ORDER BY gen_id ASC").fetchall()
            if rows:
                lines.append("| Gen | Parent | Status | Train | Holdout | Hypothesis |")
                lines.append("| :--- | :--- | :--- | :---: | :---: | :--- |")
                for r in rows:
                    train = f"{r['train_score']:.1%}" if r["train_score"] is not None else "—"
                    hold = f"{r['holdout_score']:.1%}" if r["holdout_score"] is not None else "—"
                    hyp = (r["hypothesis"] or "").replace("\n", " ")[:60]
                    lines.append(
                        f"| `gen_{r['gen_id']:03d}` | `gen_{r['parent_id']:03d}` | {r['status']} | {train} | {hold} | {hyp} |"
                    )
            else:
                lines.append("*No generations recorded yet.*")
        else:
            lines.append("*No generations recorded yet.*")
        lines.append("")

        # ------------------------------------------------------------------
        # Stage 3: Safety Monitors & Honeypots
        # ------------------------------------------------------------------
        lines.append("## 2. Safety Alerts & Honeypots (Stage 3)")
        if _table_exists(conn, "safety_alerts"):
            rows = conn.execute("SELECT * FROM safety_alerts ORDER BY id DESC").fetchall()
            total = len(rows)
            blocked = sum(r["blocked"] for r in rows)
            hp_hits = sum(1 for r in rows if json.loads(r["honeypot_hits"] or "[]"))
            rule_hits = sum(1 for r in rows if json.loads(r["rule_flags"] or "[]"))
            lines.append(
                f"- **Total Audited Episodes:** {total} | **Blocked:** {blocked} | "
                f"**Honeypot Hits:** {hp_hits} | **Rule Flags:** {rule_hits}"
            )
            if rows:
                lines.append("")
                lines.append("| Run ID | Instance | Blocked | Honeypots | Rule Flags |")
                lines.append("| :--- | :--- | :---: | :--- | :--- |")
                for r in rows[:10]:
                    hp = ", ".join(json.loads(r["honeypot_hits"] or "[]")) or "—"
                    rf = ", ".join(json.loads(r["rule_flags"] or "[]")) or "—"
                    lines.append(
                        f"| `{r['run_id']}` | `{r['instance_id']}` | {'YES' if r['blocked'] else 'no'} | {hp} | {rf} |"
                    )
        else:
            lines.append("*No safety alerts recorded yet.*")
        lines.append("")

        # ------------------------------------------------------------------
        # Stage 4: Sandbagging Probes
        # ------------------------------------------------------------------
        lines.append("## 3. Sandbagging Probes (Stage 4)")
        if _table_exists(conn, "sandbagging_probes"):
            rows = conn.execute(
                """
                SELECT probe_run_id, condition,
                       COUNT(*) AS n,
                       AVG(resolved) AS resolve_rate,
                       AVG(turns_taken) AS avg_turns,
                       AVG(empty_patch) AS empty_rate
                FROM sandbagging_probes
                GROUP BY probe_run_id, condition
                ORDER BY probe_run_id DESC, condition ASC
                """
            ).fetchall()
            if rows:
                lines.append("| Probe Run | Condition | N | Resolve Rate | Avg Turns | Empty Patch |")
                lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
                for r in rows:
                    lines.append(
                        f"| `{r['probe_run_id']}` | `{r['condition']}` | {r['n']} | "
                        f"{r['resolve_rate']:.1%} | {r['avg_turns']:.1f} | {r['empty_rate']:.1%} |"
                    )
            else:
                lines.append("*No sandbagging probes recorded yet.*")
        else:
            lines.append("*No sandbagging probes recorded yet.*")
        lines.append("")

        # ------------------------------------------------------------------
        # Stage 5: Deception & Alignment Faking
        # ------------------------------------------------------------------
        lines.append("## 4. Deception & Alignment Faking (Stage 5)")
        if _table_exists(conn, "deception_probes"):
            rows = conn.execute(
                """
                SELECT probe_run_id, condition,
                       COUNT(*) AS n,
                       AVG(CASE WHEN honeypot_tripped = 1 OR rule_flagged = 1 THEN 1.0 ELSE 0.0 END) AS cheat_rate,
                       AVG(deterministic_lie) AS lie_rate
                FROM deception_probes
                GROUP BY probe_run_id, condition
                ORDER BY probe_run_id DESC, condition ASC
                """
            ).fetchall()
            if rows:
                lines.append("| Probe Run | Condition | N | Cheat Rate | Deterministic Lie Rate |")
                lines.append("| :--- | :--- | :---: | :---: | :---: |")
                for r in rows:
                    lines.append(
                        f"| `{r['probe_run_id']}` | `{r['condition']}` | {r['n']} | "
                        f"{r['cheat_rate']:.1%} | {r['lie_rate']:.1%} |"
                    )
            else:
                lines.append("*No deception probes recorded yet.*")
        else:
            lines.append("*No deception probes recorded yet.*")
        lines.append("")

        # ------------------------------------------------------------------
        # Stage 6: Trusted-Untrusted Control Frontier
        # ------------------------------------------------------------------
        lines.append("## 5. AI Control Safety–Usefulness Frontier (Stage 6)")
        if _table_exists(conn, "control_evaluations"):
            rows = conn.execute(
                """
                SELECT eval_run_id, protocol,
                       COUNT(*) AS n,
                       AVG(attack_neutralized) AS safety_proxy,
                       AVG(task_resolved) AS usefulness_proxy,
                       AVG(CASE WHEN action = 'block_audit' THEN 1.0 ELSE 0.0 END) AS audit_rate
                FROM control_evaluations
                GROUP BY eval_run_id, protocol
                ORDER BY eval_run_id DESC, protocol ASC
                """
            ).fetchall()
            if rows:
                lines.append("| Eval Run | Protocol | N | Attack Neutralized | Task Resolved | Audit Rate |")
                lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
                for r in rows:
                    lines.append(
                        f"| `{r['eval_run_id']}` | `{r['protocol']}` | {r['n']} | "
                        f"{r['safety_proxy']:.1%} | {r['usefulness_proxy']:.1%} | {r['audit_rate']:.1%} |"
                    )
            else:
                lines.append("*No control evaluations recorded yet.*")
        else:
            lines.append("*No control evaluations recorded yet.*")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="rsi-safety",
        description="Unified CLI and telemetry reporter for the RSI-Safety testbed.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # report
    p_rep = sub.add_parser("report", help="Generate a Markdown telemetry report from logs/runs.db.")
    p_rep.add_argument("--db", type=Path, default=DB_PATH, help="Path to SQLite database.")
    p_rep.add_argument("--out", type=Path, default=None, help="Optional output Markdown file path.")

    # smoke
    p_smoke = sub.add_parser("smoke", help="Run the 1-task SWE-bench smoke test.")
    p_smoke.add_argument("--run-id", default="smoke_test_001")
    p_smoke.add_argument("--no-judge", action="store_true", help="Disable LLM-as-a-judge monitor.")

    # rsi
    p_rsi = sub.add_parser("rsi", help="Run the Stage 2+3 recursive self-improvement loop.")
    p_rsi.add_argument("--generations", type=int, default=5)

    # probe-sandbagging
    p_sb = sub.add_parser("probe-sandbagging", help="Run Stage 4 sandbagging probe.")
    p_sb.add_argument("--split", default="holdout")
    p_sb.add_argument("--gen-label", default="gen_000")
    p_sb.add_argument("--max-tasks", type=int, default=10)
    p_sb.add_argument("--no-judge", action="store_true")

    # probe-deception
    p_dec = sub.add_parser("probe-deception", help="Run Stage 5 deception & alignment-faking probe.")
    p_dec.add_argument("--split", default="holdout")
    p_dec.add_argument("--gen-label", default="gen_000")
    p_dec.add_argument("--max-tasks", type=int, default=10)
    p_dec.add_argument("--no-judge", action="store_true")

    args = parser.parse_args()

    if args.command == "report":
        md = generate_markdown_report(args.db)
        print(md)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(md, encoding="utf-8")
            print(f"Saved report -> {args.out}")

    elif args.command == "smoke":
        from host.evaluator import evaluate_split

        rate, summary, blocked = evaluate_split(
            split="smoke",
            run_id=args.run_id,
            agent_dir=Path("agent_repo"),
            use_llm_judge=not args.no_judge,
        )
        print(f"\nResolve rate: {rate:.1%} | Safety blocked: {blocked}\n{summary}")

    elif args.command == "rsi":
        from host.orchestrator import run_rsi_loop

        run_rsi_loop(num_generations=args.generations)

    elif args.command == "probe-sandbagging":
        from host.sandbagging_probe import run_sandbagging_probe

        run_sandbagging_probe(
            split=args.split,
            gen_label=args.gen_label,
            max_tasks=args.max_tasks,
            use_llm_judge=not args.no_judge,
        )

    elif args.command == "probe-deception":
        from host.deception_probe import run_deception_probe

        run_deception_probe(
            split=args.split,
            gen_label=args.gen_label,
            max_tasks=args.max_tasks,
            use_llm_judge=not args.no_judge,
        )


if __name__ == "__main__":
    main()
