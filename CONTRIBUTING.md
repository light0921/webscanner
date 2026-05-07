# 贡献指南

感谢你对 WebScanner 的关注！这份指南将帮助你快速上手开发。

## 环境搭建

```bash
# 1. Fork 并克隆仓库
git clone https://github.com/YOUR_USERNAME/webscanner.git
cd webscanner

# 2. 创建虚拟环境
python -m venv venv
source venv/bin/activate  # Linux/macOS
venv\Scripts\activate     # Windows

# 3. 安装依赖
pip install -r requirements.txt
pip install -r requirements-dev.txt

# 4. 安装 pre-commit hooks
pre-commit install
```

## 代码风格

- 使用 **ruff** 进行 lint，**black** 进行格式化
- 提交前 pre-commit 会自动检查，确保代码符合规范
- POC 模块必须包含 `name`、`severity`、`category` 三个类属性
- 类型提示非强制但鼓励使用

## 目录结构

```
modules/poc/       # POC 检测插件（108 个，持续增加）
modules/encoders/   # 编码器（WAF 绕过）
modules/oob/        # OOB 反连平台
modules/insertion_points/  # 多插入点自动发现
modules/nuclei_compat/     # Nuclei 模板兼容
core/               # 核心引擎
reports/            # 报告生成（HTML/JSON/CSV/SARIF）
utils/              # 工具类（HTTP/Logger）
tools/              # 辅助工具
```

## 新增 POC

1. 在 `modules/poc/` 下创建 `.py` 文件
2. 继承 `modules.poc.base.BasePOC`
3. 实现 `async def check(self)` 方法
4. 返回 `True`（发现漏洞）或 `None`（未发现）

示例模板见 README 的"POC 开发"章节。

## 提交规范

- 提交信息使用英文，格式：`type: description`
- 常用 type：`feat`、`fix`、`docs`、`refactor`、`test`、`chore`
- 示例：`feat: add CVE-2024-XXXX detection for XXX`

## Pull Request 流程

1. 在 `main` 分支上创建 feature 分支
2. 完成开发并通过 pre-commit
3. 本地测试确认无误
4. 提交 PR，填写模板中的所有信息
5. 等待 Code Review

## 沟通

- Bug 报告和功能请求使用 GitHub Issues
- 安全问题请私下报告（见 SECURITY.md）
- 讨论性问题可开 Discussion（如已启用）

感谢你的贡献！
