#!/usr/bin/env python3
"""WebScanner - Web安全扫描工具

用法:
    python scanner.py -t http://example.com
    python scanner.py -t http://example.com -o report.html
    python scanner.py -t targets.txt --config config.yaml
"""

import argparse
import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.engine import ScannerEngine
from core.config_loader import Config
from reports.html_report import generate_report
from reports.json_report import generate_json_report
from reports.csv_report import generate_csv_report
from reports.sarif_report import generate_sarif_report


def main():
    parser = argparse.ArgumentParser(description="WebScanner - Web安全扫描工具")
    parser.add_argument("-t", "--target", required=True,
                        help="扫描目标URL，或包含URL列表的文件路径")
    parser.add_argument("-o", "--output", default=None,
                        help="报告输出路径 (默认: scan_report.<format>)")
    parser.add_argument("-c", "--concurrency", type=int, default=None,
                        help="并发数 (覆盖配置文件)")
    parser.add_argument("--timeout", type=int, default=None,
                        help="请求超时时间秒数 (覆盖配置文件)")
    parser.add_argument("-m", "--modules", default=None,
                        help="启用的模块，逗号分隔 (默认: info,asset,vuln)")
    parser.add_argument("--no-report", action="store_true",
                        help="不生成HTML报告，仅控制台输出")
    parser.add_argument("--config", default="config.yaml",
                        help="配置文件路径 (默认: config.yaml)")
    parser.add_argument("--proxy", dest="proxy", default=None,
                        help="HTTP代理，多个用逗号分隔")
    parser.add_argument("--cookie", dest="cookie", default=None,
                        help="登录Cookie (格式: name=value;name2=value2)")
    parser.add_argument("--format", dest="format", default=None,
                        choices=["html", "json", "csv", "sarif", "all"],
                        help="报告格式 (覆盖配置文件)")
    parser.add_argument("--verify-ssl", action="store_true", default=None,
                        help="验证SSL证书（默认不验证，适用于内网自签证书场景）")
    parser.add_argument("--profile", dest="profile", default=None,
                        choices=["fast", "standard", "deep"],
                        help="扫描策略: fast=快速(高危POC+不爬虫), standard=标准(默认), deep=深度(全量+子域名)")
    parser.add_argument("--passive", action="store_true", default=False,
                        help="被动扫描模式：不发送攻击payload，只分析正常响应（大幅降低WAF触发概率）")
    parser.add_argument("--resume", dest="resume", default=None,
                        help="断点续扫：指定进度文件路径（如 .webscanner_progress.json）")
    parser.add_argument("--oob", action="store_true", default=False,
                        help="启用 OOB 反连平台（用于盲打漏洞验证：盲SSRF/XXE/命令注入/Log4j等）")
    parser.add_argument("--oob-host", default="0.0.0.0",
                        help="OOB 服务监听地址（默认: 0.0.0.0）")
    parser.add_argument("--oob-http-port", type=int, default=8080,
                        help="OOB HTTP 回调端口（默认: 8080）")
    parser.add_argument("--oob-dns-port", type=int, default=5353,
                        help="OOB DNS 回调端口（默认: 5353）")
    parser.add_argument("--oob-domain", default="oob.local",
                        help="OOB DNS 回调域名后缀（默认: oob.local）")
    parser.add_argument("--oob-external-host", default=None,
                        help="OOB 外部可访问地址（用于生成回调URL，默认自动检测）")
    parser.add_argument("--auth-config", default=None,
                        help="认证配置文件路径（JSON格式，见文档示例）")
    parser.add_argument("--nuclei-templates", default=None,
                        help="Nuclei 模板目录路径（启用 Nuclei 模板兼容扫描）")
    parser.add_argument("--nuclei-max", type=int, default=0,
                        help="最大加载 Nuclei 模板数量（默认 0 = 不加载）")

    args = parser.parse_args()

    # 加载配置文件（先找本地，再找默认）
    config_paths = []
    if args.config:
        config_paths.append(args.config)
    config_paths.append("config.yaml")
    # 也支持从工具目录加载
    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_paths.append(os.path.join(base_dir, "config.yaml"))

    cfg = Config()
    for p in config_paths:
        if p and os.path.exists(p):
            cfg = Config(p)
            break

    # CLI 参数覆盖配置文件
    merged = cfg.merge_cli(args)

    # 解析目标
    targets = []
    if os.path.isfile(args.target):
        with open(args.target, "r", encoding="utf-8", errors="ignore") as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        targets = [args.target]

    if not targets:
        print("[!] 未找到有效目标")
        sys.exit(1)

    # 应用扫描策略（profile）
    profile = cfg.apply_profile(args.profile)
    if args.profile:
        print(f"[*] 扫描策略: {args.profile} — {profile['description']}")

    # 解析模块（profile 优先，CLI 参数可覆盖）
    modules = profile.get("modules", cfg.modules)
    if args.modules:
        modules = args.modules.split(",")

    # profile 参数（profile 定义了默认值，CLI 暂不支持覆盖）
    crawl_depth = profile.get("crawl_depth", cfg.crawl_depth)
    crawl_max_urls = profile.get("crawl_max_urls", cfg.crawl_max_urls)
    rate_limit = profile.get("rate_limit", cfg.rate_limit)
    only_pocs = profile.get("only_pocs")  # None = 全部POC

    # 解析代理
    proxies = cfg.proxies
    if args.proxy:
        proxies = [p.strip() for p in args.proxy.split(",") if p.strip()]

    # 解析 Cookie
    cookies = {}
    cookie_str = cfg.auth_cookie or (args.cookie or "")
    if cookie_str:
        for part in cookie_str.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                cookies[k.strip()] = v.strip()

    # 解析报告格式
    report_format = (args.format or cfg.report_format or "html").lower()

    # 断点续扫：读取进度文件
    resume_data = None
    if args.resume:
        if os.path.exists(args.resume):
            with open(args.resume, "r", encoding="utf-8") as f:
                resume_data = json.load(f)
            print(f"[*] 断点续扫: 从 {args.resume} 恢复进度")
        else:
            print(f"[!] 进度文件不存在: {args.resume}")

    engine = ScannerEngine(
        targets=targets,
        concurrency=args.concurrency or cfg.concurrency,
        timeout=args.timeout or cfg.timeout,
        modules=modules,
        proxies=proxies,
        retry=cfg.retry,
        retry_delay=cfg.retry_delay,
        cookies=cookies,
        crawl_depth=crawl_depth,
        crawl_max_urls=crawl_max_urls,
        allow_redirects=cfg.allow_redirects,
        skip_pocs=cfg.skip_pocs,
        rate_limit=rate_limit,
        delay_ms=cfg.delay_ms,
        verify_ssl=args.verify_ssl if args.verify_ssl is not None else cfg.verify_ssl,
        only_pocs=only_pocs,
        passive_mode=args.passive,
        resume_data=resume_data,
        oob_enabled=args.oob,
        oob_host=args.oob_host,
        oob_http_port=args.oob_http_port,
        oob_dns_port=args.oob_dns_port,
        oob_domain_suffix=args.oob_domain,
        oob_external_host=args.oob_external_host,
        auth_config_file=args.auth_config,
        nuclei_templates_dir=args.nuclei_templates,
        nuclei_max_templates=args.nuclei_max,
    )

    logger = asyncio.run(engine.run())

    if args.no_report or report_format == "none":
        return

    # 生成报告
    output_path = args.output or cfg.report_output
    # 自动补后缀
    if not output_path.endswith((".html", ".json", ".csv", ".sarif")):
        if report_format == "html":
            output_path = "scan_report.html"
        elif report_format == "json":
            output_path = "scan_report.json"
        elif report_format == "csv":
            output_path = "scan_report.csv"
        elif report_format == "sarif":
            output_path = "scan_report.sarif"
        elif report_format == "all":
            pass

    formats_to_generate = []
    if report_format == "all":
        formats_to_generate = ["html", "json", "csv", "sarif"]
    else:
        formats_to_generate = [report_format]

    for fmt in formats_to_generate:
        out_file = output_path
        if report_format == "all" and fmt != report_format:
            out_file = output_path.replace(".html", f".{fmt}")

        if fmt == "html":
            path = generate_report(logger, out_file)
        elif fmt == "json":
            path = generate_json_report(logger, out_file)
        elif fmt == "csv":
            path = generate_csv_report(logger, out_file)
        elif fmt == "sarif":
            path = generate_sarif_report(logger, out_file)
        else:
            continue

        abs_path = os.path.abspath(path)
        print(f"\n[+] 报告已保存: {abs_path}")


if __name__ == "__main__":
    main()
