"""HTML报告生成器（含 Chart.js 图表）"""

import os
import json
from datetime import datetime
from jinja2 import Template
from core.config import SEVERITY_COLORS


REPORT_TEMPLATE = '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Web安全扫描报告 - {{ scan_time }}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js"></script>
<style>
:root{ --bg:#f5f7fa; --card:#fff; --text:#333; --muted:#666; --border:#e0e0e0; }
*{box-sizing:border-box; margin:0; padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif; background:var(--bg); color:var(--text); line-height:1.6; padding:20px}
.container{max-width:1200px; margin:0 auto}
.header{background:linear-gradient(135deg,#1a1a2e 0%,#16213e 100%); color:#fff; padding:30px; border-radius:12px; margin-bottom:24px; box-shadow:0 4px 20px rgba(0,0,0,.15)}
.header h1{font-size:28px; margin-bottom:8px}
.header .meta{color:#a0aec0; font-size:14px}

/* 统计卡片 */
.summary{display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:16px; margin-bottom:24px}
.card{background:var(--card); border-radius:10px; padding:20px; box-shadow:0 2px 8px rgba(0,0,0,.06); text-align:center; border-top:4px solid #ccc}
.card .num{font-size:32px; font-weight:700; margin-bottom:4px}
.card .label{color:var(--muted); font-size:13px}
.card.critical{border-color:{{ colors.critical }}; color:{{ colors.critical }}}
.card.high{border-color:{{ colors.high }}; color:{{ colors.high }}}
.card.medium{border-color:{{ colors.medium }}; color:{{ colors.medium }}}
.card.low{border-color:{{ colors.low }}; color:{{ colors.low }}}
.card.info{border-color:{{ colors.info }}; color:{{ colors.info }}}

/* 图表区域 */
.charts{display:grid; grid-template-columns:1fr 1fr; gap:20px; margin-bottom:24px}
.chart-box{background:var(--card); border-radius:10px; padding:20px; box-shadow:0 2px 8px rgba(0,0,0,.06)}
.chart-box h2{font-size:16px; margin-bottom:12px; padding-bottom:8px; border-bottom:2px solid var(--border)}
.chart-box canvas{max-width:100%; height:280px !important}

/* 详情表格 */
.section{background:var(--card); border-radius:10px; padding:24px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,.06)}
.section h2{font-size:18px; margin-bottom:16px; padding-bottom:10px; border-bottom:2px solid var(--border)}
table{width:100%; border-collapse:collapse; font-size:13px}
th{background:#f8f9fa; padding:12px; text-align:left; font-weight:600; border-bottom:2px solid var(--border)}
td{padding:12px; border-bottom:1px solid var(--border); vertical-align:top}
tr:hover{background:#fafbfc}
.sev{display:inline-block; padding:3px 10px; border-radius:4px; color:#fff; font-size:11px; font-weight:600}
.sev-critical{background:{{ colors.critical }}}
.sev-high{background:{{ colors.high }}}
.sev-medium{background:{{ colors.medium }}; color:#333}
.sev-low{background:{{ colors.low }}}
.sev-info{background:{{ colors.info }}}
.target{font-family:monospace; color:#0366d6; word-break:break-all}
.detail{color:var(--muted); font-size:12px; margin-top:4px}
.evidence{background:#f6f8fa; border-left:3px solid #58a6ff; padding:10px 14px; margin-top:8px; font-family:monospace; font-size:12px; color:#444; white-space:pre-wrap; word-break:break-all; max-height:200px; overflow:auto; border-radius:0 4px 4px 0}
.solution{background:#fff8e1; border-left:3px solid #ffc107; padding:10px 14px; margin-top:8px; font-size:12px; border-radius:0 4px 4px 0}
.raw-traffic{margin-top:8px; border:1px solid #e0e0e0; border-radius:6px; overflow:hidden}
.raw-traffic summary{cursor:pointer; padding:8px 12px; background:#f8f9fa; font-size:12px; font-weight:600; color:#555}
.raw-traffic summary:hover{background:#f0f0f0}
.raw-block h4{margin:0; padding:6px 12px; font-size:11px; color:#666; background:#f0f0f0; border-top:1px solid #e0e0e0}
.raw-block pre{background:#1e1e1e; color:#d4d4d4; padding:12px; font-family:monospace; font-size:11px; white-space:pre-wrap; word-break:break-all; max-height:300px; overflow:auto; margin:0}
.empty{color:var(--muted); text-align:center; padding:40px; font-style:italic}
.logs{background:#1e1e1e; color:#d4d4d4; padding:16px; border-radius:8px; font-family:monospace; font-size:12px; max-height:400px; overflow:auto; white-space:pre-wrap}
.footer{text-align:center; color:#999; font-size:12px; margin-top:30px; padding:20px}
@media(max-width:768px){ .charts{grid-template-columns:1fr} }
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>Web 安全扫描报告</h1>
<div class="meta">扫描时间: {{ scan_time }} &nbsp;|&nbsp; 目标数: {{ target_count }} &nbsp;|&nbsp; 总发现: {{ total }} 条</div>
</div>

<!-- 统计卡片 -->
<div class="summary">
<div class="card critical"><div class="num">{{ summary.critical }}</div><div class="label">严重</div></div>
<div class="card high"><div class="num">{{ summary.high }}</div><div class="label">高危</div></div>
<div class="card medium"><div class="num">{{ summary.medium }}</div><div class="label">中危</div></div>
<div class="card low"><div class="num">{{ summary.low }}</div><div class="label">低危</div></div>
<div class="card info"><div class="num">{{ summary.info }}</div><div class="label">信息</div></div>
</div>

<!-- 图表 -->
{% if total > 0 %}
<div class="charts">
<div class="chart-box">
<h2>漏洞等级分布</h2>
<canvas id="pieChart"></canvas>
</div>
<div class="chart-box">
<h2>各目标漏洞数量</h2>
<canvas id="barChart"></canvas>
</div>
</div>
{% endif %}

<!-- 漏洞详情 -->
{% if results %}
<div class="section">
<h2>漏洞详情</h2>
<table>
<thead><tr><th width="80">等级</th><th width="140">模块</th><th>漏洞名称</th><th width="220">目标</th><th>详情 / 证据</th></tr></thead>
<tbody>
{% for r in results %}
<tr>
<td><span class="sev sev-{{ r.severity }}">{{ r.severity }}</span></td>
<td>{{ r.module }}</td>
<td><strong>{{ r.name }}</strong></td>
<td><span class="target">{{ r.target }}</span></td>
<td>
<div>{{ r.detail }}</div>
{% if r.evidence %}<div class="evidence">{{ r.evidence }}</div>{% endif %}
{% if r.solution %}<div class="solution">修复建议: {{ r.solution }}</div>{% endif %}
{% if r.request_raw or r.response_raw %}
<details class="raw-traffic">
<summary>原始报文</summary>
{% if r.request_raw %}
<div class="raw-block">
<h4>请求</h4>
<pre>{{ r.request_raw }}</pre>
</div>
{% endif %}
{% if r.response_raw %}
<div class="raw-block">
<h4>响应</h4>
<pre>{{ r.response_raw }}</pre>
</div>
{% endif %}
</details>
{% endif %}
</td>
</tr>
{% endfor %}
</tbody>
</table>
</div>
{% else %}
<div class="section empty">未发现漏洞或风险项</div>
{% endif %}

<!-- 扫描日志 -->
{% if logs %}
<div class="section">
<h2>扫描日志</h2>
<div class="logs">{{ logs }}</div>
</div>
{% endif %}

<div class="footer">本报告由 WebScanner 自动生成，仅供授权安全测试使用</div>
</div>

{% if total > 0 %}
<script>
(function() {
    // 饼图：漏洞等级分布
    var pieCtx = document.getElementById('pieChart').getContext('2d');
    new Chart(pieCtx, {
        type: 'pie',
        data: {
            labels: ['严重', '高危', '中危', '低危', '信息'],
            datasets: [{
                data: {{ chart_pie|safe }},
                backgroundColor: [
                    '{{ colors.critical }}',
                    '{{ colors.high }}',
                    '{{ colors.medium }}',
                    '{{ colors.low }}',
                    '{{ colors.info }}'
                ],
                borderWidth: 2,
                borderColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });

    // 柱状图：各目标漏洞数量
    var barCtx = document.getElementById('barChart').getContext('2d');
    new Chart(barCtx, {
        type: 'bar',
        data: {
            labels: {{ chart_bar_labels|safe }},
            datasets: [
                { label: '严重', data: {{ chart_bar_critical|safe }}, backgroundColor: '{{ colors.critical }}' },
                { label: '高危', data: {{ chart_bar_high|safe }}, backgroundColor: '{{ colors.high }}' },
                { label: '中危', data: {{ chart_bar_medium|safe }}, backgroundColor: '{{ colors.medium }}' },
                { label: '低危', data: {{ chart_bar_low|safe }}, backgroundColor: '{{ colors.low }}' },
                { label: '信息', data: {{ chart_bar_info|safe }}, backgroundColor: '{{ colors.info }}' }
            ]
        },
        options: {
            responsive: true,
            scales: {
                x: { stacked: true },
                y: { stacked: true, beginAtZero: true }
            },
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });
})();
</script>
{% endif %}
</body>
</html>
'''


def _build_chart_data(results):
    """构造图表所需的数据"""
    severity_map = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in results:
        k = r.severity if r.severity in severity_map else "info"
        severity_map[k] += 1
    pie_data = [
        severity_map["critical"],
        severity_map["high"],
        severity_map["medium"],
        severity_map["low"],
        severity_map["info"],
    ]

    # 按目标分组
    target_counts = {}
    for r in results:
        t = r.target.split("?")[0].rstrip("/")
        # 简化显示：只保留主机名+路径前30字符
        from urllib.parse import urlparse
        try:
            p = urlparse(r.target)
            simple = f"{p.scheme}://{p.netloc}"
            if p.path and p.path != "/":
                simple += p.path[:30]
        except Exception:
            simple = r.target[:40]
        target_counts.setdefault(simple, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        k = r.severity if r.severity in target_counts[simple] else "info"
        target_counts[simple][k] += 1

    # 取前 10 个目标，按总数排序
    sorted_targets = sorted(
        target_counts.items(),
        key=lambda x: sum(x[1].values()),
        reverse=True
    )[:10]
    labels = [t[0] for t in sorted_targets]
    bar_critical = [t[1]["critical"] for t in sorted_targets]
    bar_high      = [t[1]["high"] for t in sorted_targets]
    bar_medium    = [t[1]["medium"] for t in sorted_targets]
    bar_low       = [t[1]["low"] for t in sorted_targets]
    bar_info      = [t[1]["info"] for t in sorted_targets]

    return pie_data, labels, bar_critical, bar_high, bar_medium, bar_low, bar_info


def generate_report(logger, output_path: str):
    from urllib.parse import urlparse as _up

    template = Template(REPORT_TEMPLATE)
    results = logger.results
    pie_data, bar_labels, bc, bh, bm, bl, bi = _build_chart_data(results)

    html = template.render(
        scan_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        target_count=len(logger.info_data),
        summary=logger.summary(),
        total=logger.summary()["total"],
        results=[r.to_dict() for r in results],
        logs="\n".join(logger.logs),
        colors=SEVERITY_COLORS,
        # 图表数据（JSON 字符串，在模板中用 |safe 原样输出）
        chart_pie=json.dumps(pie_data, ensure_ascii=False),
        chart_bar_labels=json.dumps(bar_labels, ensure_ascii=False),
        chart_bar_critical=json.dumps(bc, ensure_ascii=False),
        chart_bar_high=json.dumps(bh, ensure_ascii=False),
        chart_bar_medium=json.dumps(bm, ensure_ascii=False),
        chart_bar_low=json.dumps(bl, ensure_ascii=False),
        chart_bar_info=json.dumps(bi, ensure_ascii=False),
    )
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path
