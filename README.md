Kali MCP Server — 企业增强版 v5.1   第二个是新版本
在主页
这是一个基于 FastMCP 框架的 Kali Linux 工具服务器，将系统工具暴露为 MCP (Model Context Protocol) 接口，方便 AI 助手调用。

🚀 启动服务无需任何依赖

# 启动服务（默认监听 5001 端口）
python3 kali_mcp_safe.py 这个是启动命令
```

服务启动后，会在 http://0.0.0.0:5001 提供 MCP 兼容的 HTTP 接口。

🔧 核心工具

1. 通用执行

```python
execute_command(command="whoami", timeout=30)
```

执行任意 shell 命令，万能接口。

2. 工具发现

```python
list_tools(category="web_scanner")  # 按分类列出工具
list_tools()                         # 列出全部
```

3. 智能扫描（AI 驱动）

```python
intelligent_scan(target="192.168.1.1", objective="comprehensive")
```

自动识别目标类型（Web/Windows/Linux/Cloud），推荐并执行合适的工具。

4. 目标分析

```python
analyze_target(target="example.com")
```

分析目标类型，推荐工具链和参数。

5. 预定义工作流

```python
workflow(workflow_type="web_scan", target="example.com")
```

支持的工作流：

· web_scan - Web 应用扫描
· network_recon - 网络侦察
· bugbounty_recon - 漏洞赏金侦察
· ctf_web - CTF Web 挑战

6. 状态仪表板

```python
get_dashboard()
```

查看系统状态、工具数量、分类统计等。

📦 动态工具调用

每个系统工具会自动注册为独立工具，例如：

```python
nmap(args="-sV -p 80,443 192.168.1.1", timeout=60)
gobuster(args="dir -u http://example.com -w /usr/share/wordlists/dirb/common.txt")
sqlmap(args="-u http://example.com?id=1 --batch")
```

🎯 使用场景示例

Web 应用渗透测试

```python
# 1. 分析目标
analyze_target(target="example.com")

# 2. 执行智能扫描
intelligent_scan(target="example.com")

# 3. 运行完整工作流
workflow(workflow_type="web_scan", target="example.com")
```

网络侦察

```python
# 端口扫描
nmap(args="-sV -T4 192.168.1.0/24")

# SMB 枚举
enum4linux(args="-a 192.168.1.100")
```

⚙️ 配置选项

文件开头的 CONFIG 字典可自定义：

```python
CONFIG = {
    "save_dir": "/tmp/kali_mcp_results",  # 结果保存目录
    "default_timeout": None,               # 默认超时（秒）
    "host": "0.0.0.0",                     # 监听地址
    "port": 5001,                          # 监听端口
    "tool_dirs": [...],                    # 工具搜索路径
    "max_tools": 10000,                    # 最大工具数
}
```

📝 注意事项

1. 需要 Kali Linux 环境，部分工具需安装
2. 某些扫描需要 root 权限，建议用 root 运行
3. nmap 特权模式自动降级到 -sT（非 root 时）
4. 工具名称中的特殊字符会被自动清理，生成安全函数名
