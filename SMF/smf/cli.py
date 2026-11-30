"""Command line interface for SMF."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any

from smf.config import DATA_DIR, REPO_ROOT, SMFConfig
from smf.engine.fuzzer import FuzzEngine
from smf.engine.topic import TopicGenerator
from smf.knowledge.extractor import KnowledgeExtractor
from smf.knowledge.layers import KnowledgeBase
from smf.knowledge.rules import RuleBase, export_rules
from smf.knowledge.templates import TemplateStore, export_templates
from smf.report import write_report
from smf.seed.generator import SeedGenerator
from smf.target import MockBrokerProcess


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mqtt-version", dest="version", choices=["v3.1.1", "v5.0"], default="v5.0")
    parser.add_argument("--iterations", type=int, default=120)
    parser.add_argument("--duration", type=float, default=None, help="wall-clock seconds")
    parser.add_argument("--wait-ms", type=int, default=500)
    parser.add_argument("--explore", type=float, default=0.40)
    parser.add_argument("--threshold", type=float, default=0.25)
    parser.add_argument("--redis", default=None, help="redis://host:port/0")
    parser.add_argument("--seed", type=int, default=20260521)
    parser.add_argument("--report-dir", default=str(REPO_ROOT / "runtime"))
    parser.add_argument("--no-confirm", action="store_true", help="disable 3-repeat confirmation")
    parser.add_argument("--verbose", action="store_true")


def _config_from_args(args: argparse.Namespace, **extra: Any) -> SMFConfig:
    overrides = {
        "version": args.version,
        "iterations": args.iterations,
        "duration_s": args.duration,
        "wait_ms": args.wait_ms,
        "explore_prob": args.explore,
        "high_threshold": args.threshold,
        "redis_url": args.redis,
        "random_seed": args.seed,
        "runtime_dir": args.report_dir,
        "confirm_high_priority": not args.no_confirm,
        "verbose": args.verbose,
    }
    overrides.update(extra)
    return SMFConfig.from_env(**overrides)


def _run_engine(config: SMFConfig, label: str) -> tuple[dict[str, Any], Path, Path]:
    engine = FuzzEngine(config)
    summary = engine.run(config.iterations, config.duration_s)
    summary["campaign"] = label
    json_path, md_path = write_report(summary, config.runtime_dir, config.report_prefix)
    return summary, json_path, md_path


def _print_campaign_summary(summary: dict[str, Any], json_path: Path, md_path: Path) -> None:
    print("")
    print("=" * 72)
    print(f"SMF campaign finished: {summary.get('iterations')} rounds, "
          f"{summary.get('elapsed_s')} s, stop={summary.get('stopped_reason')}")
    print(f"  seed corpus     : {summary.get('corpus', {}).get('size')}")
    print(f"  avg score       : {summary.get('scheduler', {}).get('stats', {}).get('avg_score')}")
    print(f"  high-priority   : {summary.get('scheduler', {}).get('high', {}).get('size')}")
    print(f"  anomalies       : {len(summary.get('anomalies', []))}")
    print(f"  delivery rate   : {summary.get('delivery_rate')}")
    print(f"  report (json)   : {json_path}")
    print(f"  report (md)     : {md_path}")
    print("=" * 72)


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def cmd_demo(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose)
    broker: MockBrokerProcess | None = None
    try:
        if args.port:
            port = args.port
        else:
            broker = MockBrokerProcess(
                host="127.0.0.1",
                leak_bytes=args.leak,
                log_path=Path(args.report_dir) / "mock_broker.log",
            ).start()
            port = broker.port
        config = _config_from_args(
            args,
            host="127.0.0.1",
            port=port,
            broker_pid=broker.pid if broker else args.pid,
            target_mode="mock",
            mock_leak_bytes=args.leak,
        )
        print(f"mock broker: 127.0.0.1:{port} pid={config.broker_pid} leak={args.leak}B")
        summary, json_path, md_path = _run_engine(config, "demo")
        _print_campaign_summary(summary, json_path, md_path)
        return 0
    finally:
        if broker is not None:
            broker.stop()


def cmd_fuzz(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose)
    config = _config_from_args(
        args,
        host=args.host,
        port=args.port,
        broker_pid=args.pid,
        broker_name=args.process,
        target_mode="external",
    )
    if config.broker_pid is None and not config.broker_name:
        logging.getLogger("smf").warning(
            "no --pid/--process given; resource feedback is disabled (score=0). "
            "Pass the Broker PID to enable resource feedback."
        )
    print(f"target: {config.host}:{config.port} pid={config.broker_pid} version={config.version}")
    summary, json_path, md_path = _run_engine(config, "fuzz")
    _print_campaign_summary(summary, json_path, md_path)
    return 0


def cmd_seeds(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose)
    config = SMFConfig.from_env(version=args.version, seeds_per_packet=args.count)
    generator = SeedGenerator(config)
    rules = RuleBase.load()
    if args.packet:
        seeds = generator.generate(args.version, args.packet.upper(), args.count)
    else:
        seeds = generator.generate_corpus(args.version, args.count)
    payload = []
    for seed in seeds:
        item = seed.to_dict(include_bytes=True)
        violations = rules.check_packet(seed.packet)
        item["violations"] = [v.to_dict() for v in violations]
        payload.append(item)
    print(f"generated {len(seeds)} seeds for {args.version}")
    counts: dict[str, int] = {}
    for seed in seeds:
        counts[seed.packet_type] = counts.get(seed.packet_type, 0) + 1
    for ptype, count in sorted(counts.items()):
        print(f"  {ptype:12s} {count}")
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"written {out}")
    if args.show_hex:
        for seed in seeds[: args.show_hex]:
            print(f"{seed.packet_type:12s} {seed.packet.hex()[:160]}")
    return 0


def cmd_knowledge(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose)
    if args.action == "build":
        templates = export_templates(DATA_DIR / "templates.json")
        rules = export_rules(DATA_DIR / "rules.json")
        print(f"templates: {templates} ({TemplateStore().count()} entries)")
        print(f"rules: {rules} ({RuleBase().count()} entries)")
        return 0
    if args.action == "show":
        store = TemplateStore.load()
        rules = RuleBase.load()
        print(f"templates: {store.count()} logical entries")
        print(f"rules: {rules.count()} (packet={sum(1 for r in rules.rules if r.scope == 'packet')}, "
              f"session={sum(1 for r in rules.rules if r.scope == 'session')})")
        if args.layers:
            print(json.dumps(KnowledgeBase(store, rules).layers(args.version).to_dict(),
                             ensure_ascii=False, indent=2))
        if args.packet:
            print(json.dumps(store.get(args.version, args.packet.upper()), ensure_ascii=False, indent=2))
        else:
            for key in store.keys():
                print(f"  {key}")
        return 0
    if args.action == "rules":
        rules = RuleBase.load()
        rows = []
        for rule in rules.rules:
            if args.packet and rule.packet not in (None, args.packet.upper()):
                continue
            if args.version not in rule.versions:
                continue
            rows.append(rule.data)
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if args.action == "extract":
        config = SMFConfig.from_env(
            version=args.version,
            offline=not args.online,
            llm_rounds=args.rounds,
        )
        extractor = KnowledgeExtractor(config)
        if args.online and not extractor.client.available:
            print("error: --online requires SMF_LLM_API_KEY (or OPENAI_API_KEY)", file=sys.stderr)
            return 2
        if args.packet:
            results = [extractor.extract(args.version, args.packet.upper())]
        else:
            results = extractor.extract_all()
        out = Path(args.out or (Path(config.runtime_dir) / "llm_knowledge.json"))
        extractor.save(results, out)
        print(f"extracted {len(results)} packet templates -> {out}")
        for result in results[:5]:
            print(f"  {result.version}/{result.packet_type}: source={result.source} "
                  f"agreement={result.agreement:.2f}")
        return 0
    print("unknown knowledge action", file=sys.stderr)
    return 2


def cmd_topics(args: argparse.Namespace) -> int:
    config = SMFConfig.from_env(
        version=args.version,
        topic_min_depth=args.min_depth,
        topic_max_depth=args.max_depth,
    )
    generator = TopicGenerator(config)
    events = generator.generate_many(args.count)
    for event in events:
        print(json.dumps(event.to_dict(), ensure_ascii=False))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    import unittest

    loader = unittest.TestLoader()
    suite = loader.discover(str(REPO_ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smf",
        description="SMF: a protocol-aware MQTT broker fuzzing engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run a self-contained campaign against the bundled mock broker")
    _add_common(demo)
    demo.add_argument("--port", type=int, default=0, help="use an existing port (skip mock broker)")
    demo.add_argument("--pid", type=int, default=None, help="broker PID when --port is given")
    demo.add_argument("--leak", type=int, default=768 * 1024,
                      help="demo-only per-message memory sink in bytes (0 disables)")
    demo.set_defaults(func=cmd_demo)

    fuzz = sub.add_parser("fuzz", help="run a campaign against an external MQTT broker")
    _add_common(fuzz)
    fuzz.add_argument("--host", default="127.0.0.1")
    fuzz.add_argument("--port", type=int, default=1883)
    fuzz.add_argument("--pid", type=int, default=None)
    fuzz.add_argument("--process", default=None, help="auto-discover PID by process name")
    fuzz.set_defaults(func=cmd_fuzz)

    seeds = sub.add_parser("seeds", help="generate and inspect initial seeds")
    seeds.add_argument("--mqtt-version", dest="version", choices=["v3.1.1", "v5.0"], default="v5.0")
    seeds.add_argument("--packet", default=None)
    seeds.add_argument("--count", type=int, default=6)
    seeds.add_argument("--out", default=None)
    seeds.add_argument("--show-hex", type=int, default=0)
    seeds.add_argument("--verbose", action="store_true")
    seeds.set_defaults(func=cmd_seeds)

    knowledge = sub.add_parser("knowledge", help="manage templates, rules and LLM extraction")
    knowledge.add_argument("action", choices=["build", "show", "rules", "extract"])
    knowledge.add_argument("--mqtt-version", dest="version", choices=["v3.1.1", "v5.0"], default="v5.0")
    knowledge.add_argument("--packet", default=None)
    knowledge.add_argument("--online", action="store_true")
    knowledge.add_argument("--layers", action="store_true", help="print the base/structure/behavior layers")
    knowledge.add_argument("--rounds", type=int, default=3)
    knowledge.add_argument("--out", default=None)
    knowledge.add_argument("--verbose", action="store_true")
    knowledge.set_defaults(func=cmd_knowledge)

    topics = sub.add_parser("topics", help="generate random synchronized topics")
    topics.add_argument("--mqtt-version", dest="version", choices=["v3.1.1", "v5.0"], default="v5.0")
    topics.add_argument("--count", type=int, default=10)
    topics.add_argument("--min-depth", type=int, default=1)
    topics.add_argument("--max-depth", type=int, default=6)
    topics.set_defaults(func=cmd_topics)

    selftest = sub.add_parser("selftest", help="run the unit/integration test suite")
    selftest.add_argument("--verbose", action="store_true")
    selftest.set_defaults(func=cmd_selftest)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
