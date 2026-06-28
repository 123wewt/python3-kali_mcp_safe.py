#!/usr/bin/env python3
"""
Kali MCP Server - FastMCP 版本
MCP 协议由 FastMCP 框架自动处理，消除手写协议带来的各种 bug
"""
import json, os, subprocess, time, uuid, re, threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from mcp.server.fastmcp import FastMCP

CONFIG = {
    "save_dir": "/tmp/kali_mcp_results",
    "max_output": 999999999,
    "default_timeout": None,
    "log_retention": 999999999,
    "host": "0.0.0.0",
    "port": 5001,
    "tool_dirs": [
        "/usr/bin", "/usr/sbin", "/bin", "/sbin",
        "/usr/local/bin", "/usr/local/sbin", "/opt", "/usr/share/kali"
    ],
    "exclude_tools": [],
    "max_tools": 10000,
    "min_tool_size": 0,
}

class ColorPalette:
    RED = '\033[91m'; GREEN = '\033[92m'; YELLOW = '\033[93m'
    BLUE = '\033[94m'; MAGENTA = '\033[95m'; CYAN = '\033[96m'; WHITE = '\033[97m'
    BOLD = '\033[1m'; DIM = '\033[2m'; RESET = '\033[0m'
    BLOOD_RED = '\033[38;5;124m'; FIRE_RED = '\033[38;5;202m'; CRIMSON = '\033[38;5;160m'
    MATRIX_GREEN = '\033[38;5;46m'; CYBER_ORANGE = '\033[38;5;208m'; ELECTRIC_PURPLE = '\033[38;5;129m'
    SUCCESS = '\033[38;5;46m'; WARNING = '\033[38;5;208m'; ERROR = '\033[38;5;196m'
    INFO = '\033[38;5;51m'; DEBUG = '\033[38;5;240m'

class Logger:
    ICONS = {'INFO': '✅', 'WARNING': '⚠️', 'ERROR': '❌', 'SUCCESS': '✅', 'TOOL': '🔧', 'AI': '🤖', 'WORKFLOW': '⚡'}
    COLORS = {'INFO': ColorPalette.CYAN, 'WARNING': ColorPalette.CYBER_ORANGE, 'ERROR': ColorPalette.BLOOD_RED,
              'SUCCESS': ColorPalette.MATRIX_GREEN, 'TOOL': ColorPalette.ELECTRIC_PURPLE,
              'AI': ColorPalette.CRIMSON, 'WORKFLOW': ColorPalette.FIRE_RED}
    @staticmethod
    def log(level, msg, **kw):
        if not CONFIG["enable_color"]:
            print(f"[{level}] {msg}", **kw); return
        print(f"{Logger.COLORS.get(level, ColorPalette.WHITE)}{Logger.ICONS.get(level, '📝')} {level}{ColorPalette.RESET} {msg}", **kw)
    @staticmethod
    def info(msg): Logger.log('INFO', msg)
    @staticmethod
    def warning(msg): Logger.log('WARNING', msg)
    @staticmethod
    def error(msg): Logger.log('ERROR', msg)
    @staticmethod
    def success(msg): Logger.log('SUCCESS', msg)
    @staticmethod
    def tool(msg): Logger.log('TOOL', msg)
    @staticmethod
    def ai(msg): Logger.log('AI', msg)
    @staticmethod
    def workflow(msg): Logger.log('WORKFLOW', msg)

CONFIG["enable_color"] = True

class IntelligenceEngine:
    TARGET_SIGNATURES = {
        "web_application": {
            "keywords": ["http", "https", "web", "site", "portal", "app", ".com", ".cn"],
            "port_range": (80, 8080, 443, 8443, 8000, 9000),
            "recommended_tools": ["nmap", "whatweb", "wafw00f", "dirb", "gobuster", "sqlmap", "nikto", "nuclei"],
            "workflow": "web_scan"
        },
        "network_host": {
            "keywords": ["ip", "host", "server", "network", "router", "firewall", "192.168", "10.0"],
            "port_range": (22, 23, 3389, 445, 139, 135),
            "recommended_tools": ["nmap", "arp-scan", "nbtscan", "enum4linux", "smbmap", "rustscan"],
            "workflow": "network_recon"
        },
        "windows": {
            "keywords": ["windows", "win", "microsoft", "ms", "dc", "domain"],
            "recommended_tools": ["enum4linux", "smbmap", "rpcclient", "impacket", "winpeas", "nmap"],
            "workflow": "windows_enum"
        },
        "linux": {
            "keywords": ["linux", "unix", "centos", "ubuntu", "debian", "kali"],
            "recommended_tools": ["linpeas", "nmap", "ssh", "enum4linux", "chkrootkit"],
            "workflow": "linux_enum"
        },
        "cloud": {
            "keywords": ["aws", "azure", "gcp", "cloud", "s3", "lambda", "bucket"],
            "recommended_tools": ["prowler", "trivy", "scout-suite", "cloudmapper"],
            "workflow": "cloud_scan"
        }
    }

    @staticmethod
    def detect_target_type(target: str) -> Tuple[str, float]:
        target_lower = target.lower()
        scores = {}
        for ttype, sig in IntelligenceEngine.TARGET_SIGNATURES.items():
            score = 0
            for kw in sig["keywords"]:
                if kw in target_lower: score += 1
            port_match = re.search(r':(\d+)', target)
            if port_match:
                port = int(port_match.group(1))
                if port in sig.get("port_range", []): score += 2
            if score > 0: scores[ttype] = score
        if scores:
            best = max(scores, key=scores.get)
            return best, min(scores[best] / 3, 1.0)
        return "unknown", 0.0

    @staticmethod
    def recommend_tools(target: str, objective: str = "comprehensive") -> Tuple[List[Dict], str, float, str]:
        target_type, confidence = IntelligenceEngine.detect_target_type(target)
        if target_type in IntelligenceEngine.TARGET_SIGNATURES:
            sig = IntelligenceEngine.TARGET_SIGNATURES[target_type]
            tools = sig["recommended_tools"]
            workflow = sig.get("workflow", "basic")
        else:
            tools = ["nmap", "dirb", "enum4linux"]
            workflow = "basic"
        recommendations = []
        for i, tn in enumerate(tools[:8]):
            recommendations.append({"name": tn, "priority": i + 1, "confidence": confidence, "reason": f"适合 {target_type} 目标"})
        return recommendations, target_type, confidence, workflow

    @staticmethod
    def suggest_parameters(tool_name: str, target: str = "") -> Dict:
        suggestions = {
            "nmap": {"default": f"-sV -T4 {target}", "stealth": f"-sT -T2 -f {target}", "aggressive": f"-sV -sC -T5 {target}", "quick": f"-sV -T4 --top-ports 100 {target}"},
            "gobuster": {"dir": f"-u {target} -w /usr/share/wordlists/dirb/common.txt -t 50 -x php,html,js,txt", "dns": f"-d {target} -w /usr/share/wordlists/subdomains.txt"},
            "sqlmap": {"basic": f"-u {target} --batch --level=1 --risk=1", "aggressive": f"-u {target} --batch --level=3 --risk=2 --tamper=space2comment", "dump": f"-u {target} --batch --dbs"},
            "hydra": {"ssh": f"-l admin -P /usr/share/wordlists/rockyou.txt {target} ssh -t 4", "http_post": f"-l admin -P /usr/share/wordlists/rockyou.txt {target} http-post-form '/login:user=^USER^&pass=^PASS^:F=incorrect'"}
        }
        return suggestions.get(tool_name, {"default": f"{target}"})

    @staticmethod
    def generate_attack_chain(target_type: str) -> List[Dict]:
        chains = {
            "web_application": [
                {"step": 1, "tool": "nmap", "args": "-sV -p 80,443", "purpose": "端口扫描"},
                {"step": 2, "tool": "whatweb", "args": "", "purpose": "指纹识别"},
                {"step": 3, "tool": "wafw00f", "args": "", "purpose": "WAF检测"},
                {"step": 4, "tool": "dirb", "args": "-w /usr/share/wordlists/dirb/common.txt", "purpose": "目录枚举"},
                {"step": 5, "tool": "nuclei", "args": "-severity critical,high", "purpose": "漏洞扫描"}
            ],
            "network_host": [
                {"step": 1, "tool": "nmap", "args": "-sT -sV", "purpose": "主机发现"},
                {"step": 2, "tool": "enum4linux", "args": "-a", "purpose": "SMB枚举"},
                {"step": 3, "tool": "smbmap", "args": "-H", "purpose": "共享枚举"}
            ]
        }
        return chains.get(target_type, [{"step": 1, "tool": "nmap", "args": "-sV", "purpose": "基础扫描"}])

class WorkflowEngine:
    WORKFLOWS = {
        "web_scan": [
            {"tool": "nmap", "args": "-sV -p 80,443,8080", "desc": "端口扫描"},
            {"tool": "whatweb", "args": "", "desc": "指纹识别"},
            {"tool": "wafw00f", "args": "", "desc": "WAF检测"},
            {"tool": "dirb", "args": "-w /usr/share/wordlists/dirb/common.txt", "desc": "目录枚举"},
            {"tool": "nuclei", "args": "-severity critical,high", "desc": "漏洞扫描"}
        ],
        "network_recon": [
            {"tool": "nmap", "args": "-sT -sV -p-", "desc": "全面扫描"},
            {"tool": "arp-scan", "args": "-l", "desc": "ARP发现"},
            {"tool": "enum4linux", "args": "-a", "desc": "SMB枚举"},
            {"tool": "nbtscan", "args": "", "desc": "NetBIOS扫描"}
        ],
        "bugbounty_recon": [
            {"tool": "subfinder", "args": "-d", "desc": "子域发现"},
            {"tool": "amass", "args": "enum -d", "desc": "资产枚举"},
            {"tool": "httpx", "args": "-title -tech-detect", "desc": "HTTP探测"},
            {"tool": "katana", "args": "-d 3 -jc", "desc": "爬虫"},
            {"tool": "gau", "args": "", "desc": "URL历史"},
            {"tool": "arjun", "args": "", "desc": "参数发现"}
        ],
        "ctf_web": [
            {"tool": "nmap", "args": "-sV -p 80,443", "desc": "端口扫描"},
            {"tool": "gobuster", "args": "-w /usr/share/wordlists/dirb/common.txt", "desc": "目录爆破"},
            {"tool": "ffuf", "args": "-w /usr/share/wordlists/dirb/common.txt -e .php,.html,.js", "desc": "Fuzzing"},
            {"tool": "sqlmap", "args": "--batch --level=2", "desc": "SQL注入"},
            {"tool": "dalfox", "args": "", "desc": "XSS检测"}
        ]
    }

    @staticmethod
    def get_workflow(workflow_type: str) -> List[Dict]:
        return WorkflowEngine.WORKFLOWS.get(workflow_type, [])

class ToolDiscovery:
    TOOL_CATEGORIES = {
        "reconnaissance": ["nmap", "masscan", "rustscan", "theharvester", "amass", "subfinder"],
        "web_scanner": ["nuclei", "nikto", "wpscan", "wafw00f", "whatweb"],
        "web_fuzzer": ["gobuster", "dirb", "ffuf", "feroxbuster", "dirsearch"],
        "exploitation": ["sqlmap", "xsser", "dalfox", "hydra", "msfvenom"],
        "password": ["john", "hashcat", "hydra", "medusa"],
        "post_exploitation": ["mimikatz", "linpeas", "winpeas", "impacket"],
        "forensics": ["volatility", "autopsy", "binwalk", "exiftool", "foremost"],
        "reverse_eng": ["gdb", "radare2", "ghidra", "pwntools", "ropper"],
        "cloud": ["prowler", "trivy", "scout-suite", "cloudmapper"],
        "utility": ["tcpdump", "ssh", "git", "curl", "wget"]
    }

    def __init__(self):
        self.discovered_tools: List[Dict] = []
        self.tool_map: Dict[str, Dict] = {}
        self.category_map: Dict[str, List[Dict]] = {}

    def scan_directories(self) -> List[Dict]:
        tools = []
        seen_inodes = set()
        for directory in CONFIG["tool_dirs"]:
            if not os.path.exists(directory): continue
            try:
                for item in os.listdir(directory):
                    full_path = os.path.join(directory, item)
                    try:
                        stat_info = os.stat(full_path)
                        if stat_info.st_ino in seen_inodes: continue
                        seen_inodes.add(stat_info.st_ino)
                    except (PermissionError, OSError): continue
                    if item in CONFIG["exclude_tools"]: continue
                    if not os.path.isfile(full_path): continue
                    if os.path.islink(full_path): continue
                    if os.path.getsize(full_path) < CONFIG["min_tool_size"]: continue
                    if not os.access(full_path, os.X_OK): continue
                    category = self._get_category(item)
                    desc = self._get_description(item)
                    tools.append({
                        "name": item, "description": desc, "path": full_path,
                        "size": os.path.getsize(full_path), "category": category,
                        "tags": [category] + self._generate_tags(item)
                    })
            except (PermissionError, OSError): continue
        tools.sort(key=lambda x: (x["category"], x["name"].lower()))
        self.discovered_tools = tools[:CONFIG["max_tools"]]
        self.tool_map = {t["name"]: t for t in self.discovered_tools}
        for tool in self.discovered_tools:
            cat = tool["category"]
            if cat not in self.category_map: self.category_map[cat] = []
            self.category_map[cat].append(tool)
        return self.discovered_tools

    def _get_category(self, name: str) -> str:
        for cat, tools in ToolDiscovery.TOOL_CATEGORIES.items():
            if name.lower() in [t.lower() for t in tools]: return cat
        return "utility"

    def _get_description(self, name: str) -> str:
        known = {
            "nmap": "Network Mapper - 网络扫描", "sqlmap": "SQLMap - SQL注入自动化",
            "gobuster": "Gobuster - 目录/子域爆破", "dirb": "DIRB - Web目录枚举",
            "nikto": "Nikto - Web漏洞扫描", "wpscan": "WPScan - WordPress扫描",
            "enum4linux": "Enum4linux - Windows枚举", "hydra": "Hydra - 密码破解",
            "john": "John the Ripper - 哈希破解", "hashcat": "Hashcat - GPU加速破解",
            "nuclei": "Nuclei - 快速漏洞扫描", "ffuf": "Ffuf - Web Fuzzing",
            "amass": "Amass - 攻击面映射", "subfinder": "Subfinder - 子域发现",
            "whatweb": "WhatWeb - Web指纹识别", "wafw00f": "WAFW00F - WAF检测"
        }
        return known.get(name, f"系统工具: {name}")

    def _generate_tags(self, name: str) -> List[str]:
        tags = []
        n = name.lower()
        if any(kw in n for kw in ["scan", "nmap", "masscan"]): tags.append("扫描")
        if any(kw in n for kw in ["crack", "brute", "hydra", "john"]): tags.append("爆破")
        if any(kw in n for kw in ["web", "http", "sqlmap", "xss"]): tags.append("web")
        if any(kw in n for kw in ["enum", "recon"]): tags.append("枚举")
        return tags or ["通用"]

    def get_tool_by_name(self, name: str) -> Optional[Dict]:
        if name in self.tool_map: return self.tool_map[name]
        for t in self.discovered_tools:
            if t["name"].lower() == name.lower(): return t
        return None

    def get_tools_by_category(self, category: str) -> List[Dict]:
        return self.category_map.get(category, [])

    def get_categories(self) -> List[str]:
        return list(self.category_map.keys())

class KaliController:
    def __init__(self):
        self.history: List[Dict] = []
        self.discovery = ToolDiscovery()
        self.discovered_tools = self.discovery.scan_directories()
        Path(CONFIG["save_dir"]).mkdir(parents=True, exist_ok=True)
        Logger.info(f"扫描到 {len(self.discovered_tools)} 个可用工具")

    def _truncate(self, text: str) -> str:
        if CONFIG["max_output"] and len(text) > CONFIG["max_output"]:
            return text[:CONFIG["max_output"]] + f"\n... [截断，共{len(text)}字符]"
        return text

    def _record(self, tool: str, args: Dict, result: Dict):
        self.history.append({
            "id": str(uuid.uuid4())[:8], "timestamp": datetime.now().isoformat(),
            "tool": tool, "arguments": args, "result": result
        })
        if CONFIG["log_retention"] and len(self.history) > CONFIG["log_retention"]:
            self.history.pop(0)

    def _execute(self, cmd: str, timeout: int = None) -> Dict:
        result_container = {"success": False, "returncode": -1, "stdout": "", "stderr": "", "done": False, "error": None}
        def run():
            try:
                Logger.tool(f"执行: {cmd[:80]}{'...' if len(cmd)>80 else ''}")
                start = time.time()
                proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, bufsize=1, universal_newlines=True, env=os.environ.copy())
                stdout_lines, stderr_lines = [], []
                def read_stream(stream, lines, is_stderr=False):
                    try:
                        for line in iter(stream.readline, ''):
                            if line: lines.append(line)
                    except Exception: pass
                    finally: stream.close()
                threads = [
                    threading.Thread(target=read_stream, args=(proc.stdout, stdout_lines, False)),
                    threading.Thread(target=read_stream, args=(proc.stderr, stderr_lines, True))
                ]
                for t in threads: t.start()
                try:
                    proc.wait(timeout=timeout if timeout else CONFIG["default_timeout"])
                    for t in threads: t.join(timeout=2)
                    result_container["returncode"] = proc.returncode
                    result_container["stdout"] = "".join(stdout_lines)
                    result_container["stderr"] = "".join(stderr_lines)
                    result_container["success"] = proc.returncode == 0
                except subprocess.TimeoutExpired:
                    result_container["error"] = f"命令执行超时 ({timeout}s)"
                    proc.kill(); proc.wait()
                    for t in threads: t.join(timeout=1)
                Logger.debug(f"完成: {time.time()-start:.2f}s, 返回码 {result_container['returncode']}")
            except Exception as e:
                result_container["error"] = str(e)
                Logger.error(f"执行异常: {str(e)}")
            finally:
                result_container["done"] = True
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        while not result_container["done"]: time.sleep(0.3)
        return {"success": result_container["success"], "returncode": result_container["returncode"],
                "stdout": self._truncate(result_container["stdout"]),
                "stderr": self._truncate(result_container["stderr"]), "command": cmd}

    @staticmethod
    def _adjust_nmap_args(args: str) -> str:
        if os.geteuid() == 0:
            return args
        privileged = {"-sS", "-sO", "-sY", "-sZ", "-sU", "-sA", "-sW", "-sM"}
        result = []
        skip_next = False
        for i, part in enumerate(args.split()):
            if skip_next:
                skip_next = False
                continue
            if part in privileged:
                part = "-sT"
            if part == "-O":
                part = "-sV"
            if part == "-A":
                part = "-sV -sC"
            if part == "--privileged" or part == "--unprivileged":
                skip_next = True
                continue
            result.append(part)
        return " ".join(result)

    def execute_dynamic_tool(self, tool_name: str, args: str = "", timeout: int = None) -> Dict:
        tool_info = self.discovery.get_tool_by_name(tool_name)
        if not tool_info:
            return {"success": False, "error": f"工具未找到: {tool_name}"}
        adjusted_args = KaliController._adjust_nmap_args(args) if tool_name == "nmap" else args
        cmd = f"{tool_info['path']} {adjusted_args}".strip()
        return self._execute(cmd, timeout)

    def intelligent_scan(self, target: str, objective: str = "comprehensive") -> Dict:
        Logger.ai(f"开始智能扫描: {target}")
        recommendations, target_type, confidence, workflow = IntelligenceEngine.recommend_tools(target, objective)
        if not recommendations:
            return {"success": False, "error": "无法为该目标推荐工具"}
        results = []
        for rec in recommendations[:3]:
            Logger.tool(f"执行: {rec['name']}")
            r = self.execute_dynamic_tool(rec["name"], f" {target}" if target else "")
            results.append({"tool": rec["name"], "result": r, "reason": rec["reason"]})
        return {"success": True, "target_type": target_type, "confidence": confidence,
                "recommendations": recommendations, "execution_results": results,
                "message": f"智能扫描完成，检测到 {target_type} 类型目标"}

    def run_workflow(self, workflow_type: str, target: str = "") -> Dict:
        steps = WorkflowEngine.get_workflow(workflow_type)
        if not steps:
            return {"success": False, "error": f"未知工作流: {workflow_type}"}
        Logger.workflow(f"执行工作流: {workflow_type}")
        results = []
        for i, step in enumerate(steps, 1):
            Logger.info(f"[{i}/{len(steps)}] {step['tool']} - {step['desc']}")
            args = f"{step['args']} {target}" if target else step['args']
            r = self.execute_dynamic_tool(step["tool"], args)
            results.append({"step": i, "tool": step["tool"], "description": step["desc"], "result": r})
            if not r["success"]: Logger.warning(f"步骤 {i} 失败，继续...")
        completed = sum(1 for r in results if r["result"]["success"])
        return {"success": True, "workflow_type": workflow_type, "total_steps": len(steps),
                "completed_steps": completed, "results": results}

    def analyze_target(self, target: str) -> Dict:
        recommendations, target_type, confidence, workflow = IntelligenceEngine.recommend_tools(target)
        attack_chain = IntelligenceEngine.generate_attack_chain(target_type)
        return {"success": True, "target": target,
                "analysis": {"detected_type": target_type, "confidence": confidence},
                "recommended_tools": recommendations, "suggested_attack_chain": attack_chain,
                "parameter_suggestions": IntelligenceEngine.suggest_parameters(
                    recommendations[0]["name"] if recommendations else "nmap", target)}

    def get_dashboard(self) -> Dict:
        return {"success": True, "discovered_tools": len(self.discovered_tools),
                "categories": len(self.discovery.get_categories()), "history_count": len(self.history),
                "categories_detail": [{"name": cat, "count": len(self.discovery.get_tools_by_category(cat))}
                                      for cat in self.discovery.get_categories()]}

controller = KaliController()
mcp = FastMCP("kali-mcp", host=CONFIG["host"], port=CONFIG["port"])

BASE_TOOL_NAMES = {"execute_command", "list_tools", "intelligent_scan", "analyze_target", "workflow", "get_dashboard"}

@mcp.tool()
def execute_command(command: str, timeout: int = None) -> Dict:
    """执行任意 shell 命令（万能接口）"""
    if not command: return {"success": False, "error": "命令不能为空"}
    result = controller._execute(command, timeout)
    controller._record("execute_command", {"command": command, "timeout": timeout}, result)
    return result

@mcp.tool()
def list_tools(category: str = "") -> Dict:
    """列出系统中所有可用工具（带分类过滤）"""
    if category:
        tools = controller.discovery.get_tools_by_category(category)
    else:
        tools = controller.discovery.discovered_tools
    return {"success": True, "count": len(tools),
            "tools": [{"name": t["name"], "description": t["description"], "category": t["category"]} for t in tools]}

@mcp.tool()
def intelligent_scan(target: str, objective: str = "comprehensive") -> Dict:
    """AI 智能扫描：根据目标自动选择并执行工具链"""
    result = controller.intelligent_scan(target, objective)
    controller._record("intelligent_scan", {"target": target, "objective": objective}, result)
    return result

@mcp.tool()
def analyze_target(target: str) -> Dict:
    """AI 分析目标类型并推荐工具和参数"""
    result = controller.analyze_target(target)
    controller._record("analyze_target", {"target": target}, result)
    return result

@mcp.tool()
def workflow(workflow_type: str = "web_scan", target: str = "") -> Dict:
    """执行预定义安全工作流"""
    valid_types = list(WorkflowEngine.WORKFLOWS.keys())
    if workflow_type not in valid_types:
        return {"success": False, "error": f"未知工作流: {workflow_type}，可选: {valid_types}"}
    result = controller.run_workflow(workflow_type, target)
    controller._record("workflow", {"type": workflow_type, "target": target}, result)
    return result

@mcp.tool()
def get_dashboard() -> Dict:
    """获取实时系统状态仪表板"""
    return controller.get_dashboard()

import re as _re

def _is_valid_tool_name(name: str) -> bool:
    return bool(_re.fullmatch(r'[a-zA-Z0-9_-]+', name))

def _sanitize_tool_name(name: str) -> str:
    sanitized = _re.sub(r'[^a-zA-Z0-9_-]', '_', name)
    sanitized = _re.sub(r'^_+|_+$', '', sanitized)
    sanitized = _re.sub(r'_+', '_', sanitized)
    return sanitized or f"tool_{abs(hash(name)) % 1000000:06d}"

for tool_info in controller.discovered_tools:
    if tool_info["name"] in BASE_TOOL_NAMES:
        continue
    raw_name = tool_info["name"]
    safe_name = raw_name if _is_valid_tool_name(raw_name) else _sanitize_tool_name(raw_name)
    if safe_name in BASE_TOOL_NAMES:
        safe_name = f"_{safe_name}"
    def _make_handler(tn: str, sn: str, desc: str):
        def handler(args: str = "", timeout: int = None) -> Dict:
            result = controller.execute_dynamic_tool(tn, args, timeout)
            controller._record(tn, {"args": args, "timeout": timeout}, result)
            return result
        handler.__name__ = sn
        handler.__qualname__ = sn
        handler.__doc__ = desc or f"执行 {tn}"
        return handler
    handler = _make_handler(raw_name, safe_name, tool_info["description"])
    mcp.add_tool(handler, name=safe_name)

if __name__ == "__main__":
    banner = f"""
{ColorPalette.BOLD}{ColorPalette.FIRE_RED}╔{'='*60}╗
║{ColorPalette.RESET}{ColorPalette.CRIMSON} 🚀 Kali MCP Server - FastMCP 版 {ColorPalette.RESET}{ColorPalette.FIRE_RED}║
╠{'='*60}╣
║ {ColorPalette.CYAN}🔍 工具总数: {len(controller.discovered_tools)} 个{ColorPalette.RESET}{' '*33}║
║ {ColorPalette.MAGENTA}📚 工具分类: {len(controller.discovery.get_categories())} 类{ColorPalette.RESET}{' '*33}║
║ {ColorPalette.GREEN}🌐 服务地址: http://{CONFIG['host']}:{CONFIG['port']}{ColorPalette.RESET}{' '*23}║
║ {ColorPalette.BLOOD_RED}🔥 FastMCP 协议框架 - 稳定可靠{ColorPalette.RESET}{' '*23}║
╚{'='*60}╝{ColorPalette.RESET}
"""
    print(banner)
    mcp.run(transport="streamable-http")
