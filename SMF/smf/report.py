"""Campaign report generation."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


def _fmt_bytes(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value / (1024 * 1024):.2f} MiB"


def _top_table(rows: list[dict[str, Any]], columns: list[str]) -> list[str]:
    if not rows:
        return ["_none_", ""]
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(col, "")) for col in columns) + " |")
    return lines


def render_markdown(summary: dict[str, Any]) -> str:
    config = summary.get("config", {})
    target = summary.get("target", {})
    feedback = summary.get("feedback", {})
    scheduler = summary.get("scheduler", {})
    anomalies = summary.get("anomalies", [])
    top = summary.get("top_scores", [])
    lines: list[str] = []
    lines.append("# SMF 智能模糊测试报告")
    lines.append("")
    lines.append(f"- 生成时间：{summary.get('generated_at', '')}")
    lines.append(f"- 协议版本：{config.get('version', '')}")
    lines.append(f"- 目标 Broker：{target.get('host')}:{target.get('port')} (pid={target.get('pid')})")
    lines.append(f"- 运行时长：{summary.get('elapsed_s', 0)} s")
    lines.append(f"- 完成轮次：{summary.get('iterations', 0)}")
    lines.append(f"- 停止原因：{summary.get('stopped_reason', '')}")
    lines.append("")

    lines.append("## 1. 核心机制开关")
    lines.append("")
    lines.append("| 参数 | 值 |")
    lines.append("|---|---|")
    for key in (
        "explore_prob", "high_threshold", "age_threshold", "max_high_queue",
        "packet_mutation_prob", "p1_boundary", "p2_dependency", "p3_properties",
        "p4_transition", "p5_violation", "confirm_times", "redis_url",
    ):
        lines.append(f"| {key} | {config.get(key)} |")
    lines.append("")

    lines.append("## 2. 种子与调度")
    lines.append("")
    corpus = summary.get("corpus", {})
    lines.append(f"- 初始语料：{corpus.get('size', 0)} 条；类型：{', '.join(corpus.get('types', []))}")
    stat = scheduler.get("stats", {})
    lines.append(
        f"- 探索/利用：{stat.get('exploration', 0)} / {stat.get('exploitation', 0)}；"
        f"高优先级队列：{scheduler.get('high', {}).get('size', 0)} 条；"
        f"提升 {stat.get('promotions', 0)} 次；老化淘汰 {stat.get('aged_out', 0)} 次"
    )
    lines.append(f"- 平均优先级分数：{stat.get('avg_score', 0)}；最高：{stat.get('max_score', 0)}")
    lines.append("")

    lines.append("## 3. 变异与场景分布")
    lines.append("")
    ops = summary.get("operator_counts", {})
    scenarios = summary.get("scenario_counts", {})
    lines.append("| 维度 | 计数 |")
    lines.append("|---|---|")
    for key, value in sorted(ops.items()):
        lines.append(f"| {key} | {value} |")
    for key, value in sorted(scenarios.items()):
        lines.append(f"| scenario:{key} | {value} |")
    lines.append("")

    lines.append("## 4. 反馈与自适应概率")
    lines.append("")
    lines.append(f"- 平均资源得分：{feedback.get('avg_score', 0)}；最高：{feedback.get('max_score', 0)}")
    lines.append(f"- 包级算子概率：{feedback.get('packet_probs', {})}")
    lines.append(f"- 序列级算子概率：{feedback.get('sequence_probs', {})}")
    lines.append(f"- 算子平均效率：{feedback.get('operator_efficiency', {})}")
    lines.append("")

    lines.append("## 5. 异常事件")
    lines.append("")
    if anomalies:
        kinds: dict[str, int] = {}
        for item in anomalies:
            kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
        lines.append("| 类型 | 数量 |")
        lines.append("|---|---|")
        for kind, count in sorted(kinds.items()):
            lines.append(f"| {kind} | {count} |")
        lines.append("")
        lines.append("### 最近 10 条")
        lines.append("")
        for item in anomalies[-10:]:
            lines.append(
                f"- **{item['kind']}** iter={item['iteration']} score={item['score']} "
                f"operator={item['operator']}：{item['detail']}"
            )
    else:
        lines.append("_未记录到异常事件。_")
    lines.append("")

    lines.append("## 6. 最高资源影响用例")
    lines.append("")
    rows = []
    for item in top[:10]:
        delta = item.get("delta", {})
        rows.append({
            "iter": item.get("iteration"),
            "score": item.get("score"),
            "scenario": item.get("scenario"),
            "operator": item.get("operator"),
            "mem": _fmt_bytes(int(delta.get("mem_bytes", 0))),
            "fd": delta.get("fd"),
            "cpu": f"{float(delta.get('cpu_ratio', 0)):.2%}",
            "delivered": item.get("delivered"),
            "hex": (item.get("hex") or "")[:64],
        })
    lines.extend(_top_table(rows, ["iter", "score", "scenario", "operator", "mem", "fd", "cpu", "delivered", "hex"]))
    lines.append("")

    lines.append("## 7. 复现信息")
    lines.append("")
    lines.append(
        "异常条目中的 `plan` 保存了同步主题、订阅过滤器、发布端/订阅端报文序列；"
        "`hex` 为执行报文的十六进制前缀。完整数据见同名 JSON 报告。"
    )
    lines.append("")
    lines.append("> 说明：本报告由 SMF 核心引擎生成，不包含 Web 控制台与 REST/WebSocket 服务。")
    return "\n".join(lines)


def write_report(
    summary: dict[str, Any],
    runtime_dir: str | Path,
    prefix: str = "smf_report",
) -> tuple[Path, Path]:
    runtime = Path(runtime_dir)
    runtime.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = runtime / f"{prefix}_{stamp}.json"
    md_path = runtime / f"{prefix}_{stamp}.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(summary), encoding="utf-8")
    return json_path, md_path
