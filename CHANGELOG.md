# 更新日志

## [未发布] - 2026-05-06

### 新增
- **40x 状态码绕过模块** (`modules/poc/bypass_40x.py`)
  - 6 种绕过策略：IP 伪造（18种Header）、Host 伪造、URL 伪造、HTTP 方法混淆、后缀混淆（22种）、路径混淆（17种）
  - 当目标返回 400-403/405-499 时自动触发
- **BasePOC 新增 `bypass_40x()` 方法** — 其他 POC 遇到 403 时可直接调用

### 优化
- **POC 去重** — 删除 9 个冗余 POC（117 → 108）
  - 删除 `lfi.py`（file_inclusion.py 超集）
  - 删除 `spring_actuator_poc.py`（spring_actuator.py 超集，类名冲突）
  - 删除 `cors_misconfig.py`（cors_advanced.py 超集，类名冲突）
  - 删除 `xxe_injection.py`（xxe.py 超集）
  - 删除 `ssrf_advanced.py`（绕过变体合入 ssrf.py）
  - 删除 `jwt_none_algorithm.py`（提取+基线对比合入 jwt_vuln.py）
  - 删除 `backup_file_exposure.py`（Magic Bytes 合入 backup_discovery.py）
  - 删除 `cmdi_advanced.py`（错误泄露检测合入 cmdi.py）
  - 清理 `deserialization.py` 中 Shiro 重叠部分
- **ssrf.py 增强** — 新增 10 种绕过变体（十六进制/DNS/IPv6 等）+ 16 个 SSRF 端点探测
- **jwt_vuln.py 增强** — 新增 Cookie/响应体 JWT 自动提取 + 基线对比验证 alg:none
- **backup_discovery.py 增强** — 新增 Magic Bytes 签名验证 + 日志/Swagger/phpInfo 检测（90+ 路径）

### 优化
- **sqli.py 时间盲注增强** — 新增 13 种时间盲注 payload
  - MySQL: SLEEP、OR SLEEP、子查询 SLEEP、BENCHMARK（4种）
  - PostgreSQL: pg_sleep、generate_series（2种）
  - SQL Server: WAITFOR DELAY、WAITFOR TIME（2种）
  - Oracle: dbms_pipe、utl_http（2种）
  - 通用: SELECT SLEEP、短延迟验证（3种）
  - 二次验证机制：首次检测延迟 ≥80% → 短延迟确认 ≥70%
- **sqli.py OOB 盲检测** — 新增 6 种 OOB payload
  - MySQL LOAD_FILE UNC（2种）、SQL Server xp_dirtree/xp_fileexist（2种）
  - PostgreSQL COPY PROGRAM、Oracle UTL_HTTP
  - 支持插入点驱动 + 传统参数两种模式
- **ssti.py OOB 盲检测** — 新增 8 种模板引擎命令执行 payload
  - Jinja2 os.popen、Jinja2 request、Jinja2 subprocess
  - Twig exec、Freemarker Execute、Velocity Runtime
  - Thymeleaf RCE、Smarty exec
- **deserialization.py OOB 盲检测**
  - Fastjson OOB: JdbcRowSetImpl RMI/LDAP + BasicDataSource MySQL（3种）
  - Log4j OOB: JNDI LDAP/DNS/RMI 注入（3种 × 4 Header + GET参数）
- **shiro_deserialization.py OOB 盲检测**
  - URLDNS gadget 构造（Java 序列化 java.net.URL hashCode=-1）
  - AES-CBC 加密（IV=key[:16]，PKCS7 padding）
  - 15 个常见默认 Key 逐一尝试

### 文档
- 新增 `CHANGELOG.md` 更新日志
- README.md 同步更新 POC 数量、合并后条目说明
- README.md 新增 Ghost Bits 编码器、40x 绕过章节
- README.md 新增 POC 内置能力表

---

## [Ghost Bits] - 2026-05-05

### 新增
- **Ghost Bits 编码器** (`modules/encoders/`)
  - `base.py` — BaseEncoder 抽象基类 + EncodedPayload 数据模型
  - `ghost_bits.py` — 4 种编码技术：jetty_hex、unicode_cast、fullwidth、combo
  - 自动发现机制：扫描 `modules/encoders/*.py` 下所有 BaseEncoder 子类
- **BasePOC 新增编码方法**
  - `encode_payload(payload)` — Ghost Bits 编码，返回变体列表
  - `encode_path_traversal(path)` — 路径穿越专用编码

### 集成
- `file_inclusion.py` — WAF 检测时自动生成路径穿越编码变体
- `lfi.py` — 同上（后已合并删除）
- `cmdi.py` — WAF 检测时自动生成命令注入编码变体
- `ssti.py` — WAF 检测时自动生成模板注入编码变体
- `sqli.py` — WAF 检测时自动生成 SQL 注入编码变体

### 参考
- Black Hat Asia 26 "Cast Attack: A New Threat Posed by Ghost Bits in Java"

---

## [修复] - 2026-05-05

### 修复
- **fanruan_finereport.py 误报修复**
  - 移除 `/favicon.ico` 指纹检测 — 原逻辑 `"favicon" in fp_path and len(text) > 0` 会导致所有有 favicon 的网站被误报为帆软
  - 移除 FINGERPRINT_PATHS 中的 `/favicon.ico`

---

## [GitHub 发布] - 2026-05-05

### 变更
- 代码推送到 `https://github.com/light0921/webscanner`（私有仓库）
- 新增 `.gitignore`、`DISCLAIMER.md`

---

## [渗透测试] - 2026-05-05

### 新增
- **QA Client 渗透测试报告** (`reports/xtbg_cptc56_qaclient_penetration_test_report.md`)
  - 目标：`https://xtbg.cptc56.com:6010/qaclient/`
  - 发现：纯 API 接口、无认证、IP 白名单、AES+salt+UUID 加密 payload、Tomcat 8.0.53
  - 覆盖：信息收集、认证测试、SQL 注入、IDOR、文件操作、配置探测

---

## [初始版本]

### 功能
- 五大扫描模块：信息收集、资产发现、漏洞检测、爬虫、子域名发现
- 115 个 POC 检测插件
- OOB 反连平台（HTTP/DNS）
- Nuclei 模板兼容（7000+ 社区模板）
- 登录态管理（表单/JSON/Basic/Bearer）
- 多插入点自动发现（10 种位置）
- 指纹识别（favicon hash + keyword + CMS）
