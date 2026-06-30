#!/usr/bin/env python3
# =============================================================================
# Kali MCP Server — 企业增强版 v5.1
# =============================================================================
# 基于架构理念深度升级 (2026-06-30)
#
# 升级历史:
#   v5.1  tool_call 系统重构: 8KB chunk流式 + buildCommandArgs (CyberStrikeAI式)
#         + ExecutionTracker 状态生命周期 + allowed_exit_codes
#         + HITL bugfix (误用 get_vulnerability 查审批)
#   v5.0  YAML工具定义 + 真LLM + SQLite + 漏洞追踪 + 审计 + HITL + TLS
#   v4.0  原版 — 智能增强版 (HexStrike 风格)
#
# Author: 吴邪 2231184538
#
# 核心特性:
#   1. YAML 结构化工具定义 (tools/*.yaml) — 源自 CyberStrikeAI
#   2. 真 LLM 智能引擎 (OpenAI 兼容 API) — 替换关键词匹配
#   3. SQLite 持久化存储 — 历史/审计/漏洞/会话
#   4. 漏洞全生命周期管理 — record_vulnerability / list_vulnerabilities
#   5. 操作审计日志 — 所有工具执行/Auth/配置变更可追溯
#   6. HITL 人机协同 — 敏感工具审批 + 白名单
#   7. 增强流式执行器 — 8KB 分块输出 + 2048B/200ms flush + 无输出超时
#   8. TLS/HTTPS 支持 — 可选内存自签证书
#   9. 攻击链生成 — 基于 LLM 的 DAG 分析
# =============================================================================
__version__ = "5.1.0"
__build__ = "20260630"

import sys
import json
import os
import subprocess
import time
import uuid
import re
import threading
import queue
import hashlib
import hmac
import ssl
import sqlite3
import shutil
import signal
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Callable
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

try:
    import yaml
except ImportError:
    print("需要 PyYAML: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

try:
    import urllib.request
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False

# ============================================================
#  配置
# ============================================================
CONFIG = {
    "save_dir": "/tmp/kali_mcp_results",
    "max_output": 999999999,
    "default_timeout": None,
    "log_retention": 999999999,
    "host": "0.0.0.0",
    "port": 5001,
    "secret_key": None,
    "tools_dir": "tools",
    "enable_sse": True,
    "enable_color": True,

    # ---- 真 LLM 配置 (OpenAI 兼容, 源自 CyberStrikeAI) ----
    "llm": {
        "provider": "openai",
        "base_url": "https://api.openai.com/v1",
        "api_key": "",
        "model": "gpt-4o-mini",
        "max_tokens": 4096,
        "temperature": 0.3,
    },

    # ---- 数据库 ----
    "db_path": "data/kali_mcp.db",

    # ---- TLS (源自 CyberStrikeAI) ----
    "tls_enabled": False,
    "tls_auto_self_sign": True,
    "tls_cert_path": "",
    "tls_key_path": "",

    # ---- HITL (源自 CyberStrikeAI) ----
    "hitl": {
        "enabled": False,
        "tool_whitelist": ["read_file", "list_dir", "glob", "grep", "execute_command"],
        "sensitive_tools": ["metasploit", "msfvenom", "hydra", "sqlmap", "impacket"],
        "timeout_seconds": 300,
    },

    # ---- 审计 (源自 CyberStrikeAI) ----
    "audit": {
        "enabled": True,
        "retention_days": 90,
    },

    # ---- 漏洞管理 ----
    "vulnerability": {
        "enabled": True,
    },
}

# ============================================================
#  色彩风格
# ============================================================
class Color:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'
    BLOOD_RED = '\033[38;5;124m'
    FIRE_RED = '\033[38;5;202m'
    CRIMSON = '\033[38;5;160m'
    MATRIX_GREEN = '\033[38;5;46m'
    CYBER_ORANGE = '\033[38;5;208m'
    ELECTRIC_PURPLE = '\033[38;5;129m'
    SUCCESS = '\033[38;5;46m'
    WARNING = '\033[38;5;208m'
    ERROR = '\033[38;5;196m'
    INFO = '\033[38;5;51m'
    DEBUG = '\033[38;5;240m'


class Log:
    ICONS = {
        'INFO': 'i', 'WARNING': '!', 'ERROR': 'x', 'DEBUG': '.',
        'SUCCESS': '+', 'TOOL': '>', 'SCAN': '*', 'VULN': '!',
        'WORKFLOW': '~', 'AI': '*', 'AUDIT': '#', 'HITL': '@'
    }
    COLORS = {
        'INFO': Color.CYAN, 'WARNING': Color.CYBER_ORANGE,
        'ERROR': Color.BLOOD_RED, 'DEBUG': Color.DIM,
        'SUCCESS': Color.MATRIX_GREEN, 'TOOL': Color.ELECTRIC_PURPLE,
        'SCAN': Color.BLUE, 'VULN': Color.ERROR,
        'WORKFLOW': Color.FIRE_RED, 'AI': Color.CRIMSON,
        'AUDIT': Color.YELLOW, 'HITL': Color.MAGENTA,
    }

    @staticmethod
    def _c(level, msg, **kw):
        if not CONFIG["enable_color"]:
            print(f"[{level}] {msg}", **kw)
            return
        c = Log.COLORS.get(level, Color.WHITE)
        icon = Log.ICONS.get(level, '?')
        print(f"{c}{icon} {level}{Color.RESET} {msg}", **kw)

    @classmethod
    def i(cls, msg): cls._c('INFO', msg)
    @classmethod
    def w(cls, msg): cls._c('WARNING', msg)
    @classmethod
    def e(cls, msg): cls._c('ERROR', msg)
    @classmethod
    def ok(cls, msg): cls._c('SUCCESS', msg)
    @classmethod
    def tool(cls, msg): cls._c('TOOL', msg)
    @classmethod
    def vuln(cls, msg): cls._c('VULN', msg)
    @classmethod
    def wf(cls, msg): cls._c('WORKFLOW', msg)
    @classmethod
    def ai(cls, msg): cls._c('AI', msg)
    @classmethod
    def d(cls, msg): cls._c('DEBUG', msg)
    @classmethod
    def audit(cls, msg): cls._c('AUDIT', msg)
    @classmethod
    def hitl(cls, msg): cls._c('HITL', msg)


# ============================================================
#  数据库层 (SQLite, 源自 CyberStrikeAI 持久化设计)
# ============================================================
class Database:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or '.', exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._init_tables()

    def _init_tables(self):
        c = self.conn.cursor()
        # 执行历史 (源自 CyberStrikeAI conversation 设计)
        c.execute("""
            CREATE TABLE IF NOT EXISTS execution_history (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                tool TEXT NOT NULL,
                arguments TEXT,
                success INTEGER NOT NULL DEFAULT 0,
                returncode INTEGER,
                stdout_preview TEXT,
                stderr_preview TEXT,
                duration_ms INTEGER,
                session_id TEXT
            )
        """)
        # 审计日志 (源自 CyberStrikeAI audit.Entry)
        c.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info',
                category TEXT NOT NULL,
                action TEXT NOT NULL,
                result TEXT NOT NULL DEFAULT 'success',
                actor TEXT DEFAULT 'system',
                message TEXT,
                detail TEXT,
                client_ip TEXT
            )
        """)
        # 漏洞管理 (源自 CyberStrikeAI Vulnerability)
        c.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL DEFAULT 'medium',
                status TEXT NOT NULL DEFAULT 'open',
                vuln_type TEXT,
                target TEXT,
                proof TEXT,
                impact TEXT,
                recommendation TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                session_id TEXT
            )
        """)
        # HITL 审批 (源自 CyberStrikeAI hitl_interrupts)
        c.execute("""
            CREATE TABLE IF NOT EXISTS hitl_interrupts (
                id TEXT PRIMARY KEY,
                tool_name TEXT NOT NULL,
                arguments TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                decision TEXT,
                decision_comment TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT
            )
        """)
        # HITL 会话配置
        c.execute("""
            CREATE TABLE IF NOT EXISTS hitl_configs (
                id TEXT PRIMARY KEY DEFAULT 'default',
                enabled INTEGER NOT NULL DEFAULT 0,
                whitelist TEXT NOT NULL DEFAULT '[]',
                sensitive_tools TEXT NOT NULL DEFAULT '[]',
                timeout_seconds INTEGER NOT NULL DEFAULT 300
            )
        """)
        # 会话管理
        c.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                label TEXT,
                created_at TEXT NOT NULL,
                last_active TEXT NOT NULL,
                metadata TEXT
            )
        """)
        # 工具配置缓存
        c.execute("""
            CREATE TABLE IF NOT EXISTS tool_cache (
                name TEXT PRIMARY KEY,
                config TEXT NOT NULL,
                loaded_at TEXT NOT NULL
            )
        """)
        self.conn.commit()

        # 初始化默认 HITL 配置
        c.execute("INSERT OR IGNORE INTO hitl_configs (id, enabled, whitelist, sensitive_tools, timeout_seconds) VALUES (?,?,?,?,?)",
                  ("default", 1 if CONFIG["hitl"]["enabled"] else 0,
                   json.dumps(CONFIG["hitl"]["tool_whitelist"]),
                   json.dumps(CONFIG["hitl"]["sensitive_tools"]),
                   CONFIG["hitl"]["timeout_seconds"]))
        self.conn.commit()

    # ---- 历史 ----
    def add_history(self, tool: str, args: dict, result: dict, duration_ms: int = 0, session_id: str = ""):
        self.conn.execute(
            "INSERT INTO execution_history (id, timestamp, tool, arguments, success, returncode, stdout_preview, stderr_preview, duration_ms, session_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (f"h_{uuid.uuid4().hex[:12]}", datetime.now().isoformat(), tool,
             json.dumps(args, ensure_ascii=False),
             1 if result.get("success") else 0,
             result.get("returncode"),
             (result.get("stdout") or "")[:500],
             (result.get("stderr") or "")[:200],
             duration_ms, session_id))
        self.conn.commit()

    def get_history(self, limit: int = 50, offset: int = 0) -> List[Dict]:
        rows = self.conn.execute(
            "SELECT * FROM execution_history ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (limit, offset)).fetchall()
        return [dict(r) for r in rows]

    # ---- 审计 (源自 CyberStrikeAI audit.Service.Record) ----
    def add_audit(self, category: str, action: str, result: str = "success",
                  actor: str = "system", message: str = "", detail: dict = None,
                  level: str = "info", client_ip: str = ""):
        if not CONFIG["audit"]["enabled"]:
            return
        self.conn.execute(
            "INSERT INTO audit_logs (id, timestamp, level, category, action, result, actor, message, detail, client_ip) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (f"aud_{uuid.uuid4().hex[:12]}", datetime.now().isoformat(),
             level, category, action, result, actor, message,
             json.dumps(detail or {}, ensure_ascii=False), client_ip))
        self.conn.commit()

    def get_audit(self, limit: int = 50) -> List[Dict]:
        rows = self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---- 漏洞 (源自 CyberStrikeAI Vulnerability CRUD) ----
    def create_vulnerability(self, title: str, description: str = "", severity: str = "medium",
                             vuln_type: str = "", target: str = "", proof: str = "",
                             impact: str = "", recommendation: str = "",
                             session_id: str = "") -> Dict:
        now = datetime.now().isoformat()
        vid = f"vuln_{uuid.uuid4().hex[:12]}"
        self.conn.execute(
            "INSERT INTO vulnerabilities (id, title, description, severity, status, vuln_type, target, proof, impact, recommendation, created_at, updated_at, session_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (vid, title, description, severity, "open", vuln_type, target,
             proof, impact, recommendation, now, now, session_id))
        self.conn.commit()
        return self.get_vulnerability(vid)

    def get_vulnerability(self, vid: str) -> Optional[Dict]:
        r = self.conn.execute("SELECT * FROM vulnerabilities WHERE id=?", (vid,)).fetchone()
        return dict(r) if r else None

    def list_vulnerabilities(self, status: str = "", severity: str = "", limit: int = 50) -> List[Dict]:
        q = "SELECT * FROM vulnerabilities WHERE 1=1"
        params = []
        if status:
            q += " AND status=?"
            params.append(status)
        if severity:
            q += " AND severity=?"
            params.append(severity)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self.conn.execute(q, params).fetchall()]

    def update_vulnerability(self, vid: str, updates: dict) -> Optional[Dict]:
        fields = {k: v for k, v in updates.items() if k in ("title", "description", "severity", "status", "vuln_type", "target", "proof", "impact", "recommendation")}
        if not fields:
            return self.get_vulnerability(vid)
        fields["updated_at"] = datetime.now().isoformat()
        set_clause = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [vid]
        self.conn.execute(f"UPDATE vulnerabilities SET {set_clause} WHERE id=?", vals)
        self.conn.commit()
        return self.get_vulnerability(vid)

    # ---- HITL (源自 CyberStrikeAI hitl_interrupts) ----
    def create_hitl_interrupt(self, tool_name: str, arguments: str) -> Dict:
        hid = f"hitl_{uuid.uuid4().hex[:12]}"
        now = datetime.now().isoformat()
        self.conn.execute(
            "INSERT INTO hitl_interrupts (id, tool_name, arguments, status, created_at) VALUES (?,?,?,?,?)",
            (hid, tool_name, arguments, "pending", now))
        self.conn.commit()
        return {"id": hid, "tool_name": tool_name, "arguments": arguments, "status": "pending", "created_at": now}

    def get_pending_hitl(self) -> List[Dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM hitl_interrupts WHERE status='pending' ORDER BY created_at ASC").fetchall()]

    def resolve_hitl(self, hid: str, decision: str, comment: str = "") -> bool:
        now = datetime.now().isoformat()
        self.conn.execute(
            "UPDATE hitl_interrupts SET status=?, decision=?, decision_comment=?, decided_at=? WHERE id=?",
            ("decided" if decision in ("approve", "reject") else "cancelled",
             decision, comment, now, hid))
        self.conn.commit()
        return True

    # ---- HITL 配置 ----
    def get_hitl_config(self) -> Dict:
        r = self.conn.execute("SELECT * FROM hitl_configs WHERE id='default'").fetchone()
        if not r:
            return {"enabled": False, "whitelist": [], "sensitive_tools": [], "timeout_seconds": 300}
        d = dict(r)
        d["whitelist"] = json.loads(d.get("whitelist", "[]"))
        d["sensitive_tools"] = json.loads(d.get("sensitive_tools", "[]"))
        return d

    # ---- 清理旧数据 ----
    def purge_old(self):
        if CONFIG["audit"]["retention_days"] > 0:
            cutoff = (datetime.now() - timedelta(days=CONFIG["audit"]["retention_days"])).isoformat()
            self.conn.execute("DELETE FROM audit_logs WHERE timestamp < ?", (cutoff,))
        self.conn.commit()

    def close(self):
        self.conn.close()


# ============================================================
#  YAML 工具加载器 (源自 CyberStrikeAI tools/*.yaml)
# ============================================================
class ToolLoader:
    def __init__(self, tools_dir: str):
        self.tools_dir = tools_dir
        self.tools: Dict[str, Dict] = {}

    def load_all(self) -> Dict[str, Dict]:
        if not os.path.isdir(self.tools_dir):
            Log.w(f"工具目录不存在: {self.tools_dir}")
            return {}
        loaded = {}
        for fname in sorted(os.listdir(self.tools_dir)):
            if not fname.endswith((".yaml", ".yml")):
                continue
            fpath = os.path.join(self.tools_dir, fname)
            try:
                with open(fpath, "r") as f:
                    data = yaml.safe_load(f)
                if not data or not data.get("name"):
                    Log.w(f"跳过无效工具配置: {fname}")
                    continue
                if data.get("enabled", True) is False:
                    continue
                name = data["name"]
                loaded[name] = data
                Log.d(f"加载工具: {name} ({fname})")
            except Exception as e:
                Log.e(f"加载工具配置失败 {fname}: {e}")
        self.tools = loaded
        Log.i(f"已加载 {len(loaded)} 个 YAML 工具")
        return loaded

    def get(self, name: str) -> Optional[Dict]:
        return self.tools.get(name)

    def list(self) -> List[Dict]:
        return list(self.tools.values())


# ============================================================
#  真 LLM 引擎 (替换关键词匹配, 源自 CyberStrikeAI OpenAI Client)
# ============================================================
class LLMEngine:
    def __init__(self):
        self.cfg = CONFIG["llm"]

    def _call(self, system: str, user: str) -> str:
        if not self.cfg.get("api_key"):
            raise ValueError("LLM API Key 未配置 — 请设置 CONFIG['llm']['api_key'] 或在环境中设置 LLM_API_KEY")
        url = f"{self.cfg['base_url'].rstrip('/')}/chat/completions"
        payload = json.dumps({
            "model": self.cfg["model"],
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ],
            "max_tokens": self.cfg["max_tokens"],
            "temperature": self.cfg["temperature"],
        }).encode()
        req = urllib.request.Request(
            url, data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.cfg['api_key']}"
            },
            method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=120)
            data = json.loads(resp.read())
            return data["choices"][0]["message"]["content"]
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            Log.e(f"LLM API 错误 {e.code}: {body[:200]}")
            raise
        except Exception as e:
            Log.e(f"LLM 调用失败: {e}")
            raise

    def analyze_target(self, target: str) -> Dict:
        sys_prompt = (
            "你是一名安全专家。分析给定的目标，返回 JSON 格式：\n"
            "{\n"
            '  "target_type": "web_application|network_host|windows|linux|cloud|unknown",\n'
            '  "confidence": 0.0-1.0,\n'
            '  "recommended_tools": [{"name": "tool_name", "reason": "..."}],\n'
            '  "risk_factors": ["..."],\n'
            '  "attack_chain": [{"step": 1, "tool": "...", "purpose": "..."}]\n'
            "}\n"
            "仅返回 JSON，不要额外解释。"
        )
        raw = self._call(sys_prompt, f"目标: {target}")
        try:
            start = raw.index('{')
            end = raw.rindex('}')
            return json.loads(raw[start:end+1])
        except (ValueError, json.JSONDecodeError):
            Log.w(f"LLM 返回解析失败, 使用关键词回退: {raw[:100]}")
            return self._keyword_fallback(target)

    def _keyword_fallback(self, target: str) -> Dict:
        """关键词回退 (源自原版 IntelligenceEngine)"""
        tl = target.lower()
        sigs = {
            "web_application": {"kw": ["http", "https", "web", ".com", ".cn", "app"], "tools": ["nmap", "whatweb", "wafw00f", "gobuster", "sqlmap", "nikto", "nuclei"]},
            "network_host": {"kw": ["192.168", "10.0", "172.16", "ip", "host", "server"], "tools": ["nmap", "arp-scan", "nbtscan", "enum4linux", "smbmap"]},
            "windows": {"kw": ["windows", "win", "microsoft", "dc", "domain"], "tools": ["enum4linux", "smbmap", "rpcclient", "impacket"]},
            "linux": {"kw": ["linux", "unix", "ubuntu", "debian", "kali"], "tools": ["linpeas", "nmap", "enum4linux"]},
            "cloud": {"kw": ["aws", "azure", "gcp", "cloud", "s3", "bucket"], "tools": ["prowler", "trivy", "scout-suite"]},
        }
        best, score = "unknown", 0
        for ttype, sig in sigs.items():
            s = sum(1 for kw in sig["kw"] if kw in tl)
            if s > score:
                score, best = s, ttype
        tools = sigs[best]["tools"] if best in sigs else ["nmap"]
        return {
            "target_type": best,
            "confidence": min(score / 3, 1.0),
            "recommended_tools": [{"name": t, "reason": f"适合 {best} 目标"} for t in tools[:8]],
            "risk_factors": [],
            "attack_chain": [{"step": i+1, "tool": t, "purpose": f"{t} 扫描"} for i, t in enumerate(tools[:5])],
        }

    def suggest_params(self, tool_name: str, target: str = "") -> Dict:
        sys_prompt = (
            f"你是一名安全工具专家。为 {tool_name} 工具推荐针对目标的参数。\n"
            f"返回 JSON 格式: {{\"suggestions\": [{{\"label\": \"...\", \"args\": \"...\", \"description\": \"...\"}}]}}\n"
            "仅返回 JSON。"
        )
        try:
            raw = self._call(sys_prompt, f"目标: {target or '通用'}")
            start = raw.index('{')
            end = raw.rindex('}')
            return json.loads(raw[start:end+1])
        except:
            return self._default_suggestions(tool_name, target)

    def _default_suggestions(self, tool_name: str, target: str) -> Dict:
        lib = {
            "nmap": [
                {"label": "快速扫描", "args": f"-sV -T4 {target}", "description": "版本检测 + 快速"},
                {"label": "全面扫描", "args": f"-A -T4 {target}", "description": "操作系统 + 版本 + 脚本"},
                {"label": "漏洞脚本", "args": f"-sV --script=vuln {target}", "description": "NSE 漏洞扫描"},
            ],
            "sqlmap": [
                {"label": "基础注入", "args": f"-u {target} --batch --level=1 --risk=1", "description": "低风险检测"},
                {"label": "深度注入", "args": f"-u {target} --batch --level=3 --risk=2", "description": "全面检测"},
                {"label": "库枚举", "args": f"-u {target} --batch --dbs", "description": "枚举数据库"},
            ],
            "gobuster": [
                {"label": "目录扫描", "args": f"dir -u {target} -w /usr/share/wordlists/dirb/common.txt -t 50"},
                {"label": "扩展扫描", "args": f"dir -u {target} -w /usr/share/wordlists/dirb/common.txt -x php,html,txt -t 50"},
            ],
            "nuclei": [
                {"label": "严重+高危", "args": f"-u {target} -severity critical,high", "description": "仅严重和高危"},
                {"label": "全面扫描", "args": f"-u {target} -severity low,medium,high,critical", "description": "全级别"},
            ],
            "hydra": [
                {"label": "SSH 爆破", "args": f"-l root -P /usr/share/wordlists/rockyou.txt {target} ssh -t 4"},
                {"label": "FTP 爆破", "args": f"-l admin -P /usr/share/wordlists/rockyou.txt {target} ftp -t 4"},
            ],
        }
        return {"suggestions": lib.get(tool_name, [{"label": "默认", "args": target, "description": "默认运行"}])}

    def generate_attack_chain(self, target_type: str, findings: str = "") -> List[Dict]:
        sys_prompt = (
            "你是一名攻击链分析师。根据目标类型和发现，生成攻击链步骤。\n"
            "返回 JSON 格式: [{\"step\": 1, \"tool\": \"...\", \"args\": \"...\", \"purpose\": \"...\"}]\n"
            "仅返回 JSON 数组。"
        )
        try:
            raw = self._call(sys_prompt, f"目标类型: {target_type}\n发现: {findings[:1000]}")
            start = raw.index('[')
            end = raw.rindex(']')
            return json.loads(raw[start:end+1])
        except:
            return self._chain_fallback(target_type)

    def _chain_fallback(self, target_type: str) -> List[Dict]:
        chains = {
            "web_application": [
                {"step": 1, "tool": "nmap", "args": "-sV -p 80,443", "purpose": "端口扫描"},
                {"step": 2, "tool": "whatweb", "args": "", "purpose": "指纹识别"},
                {"step": 3, "tool": "gobuster", "args": "dir -w /usr/share/wordlists/dirb/common.txt", "purpose": "目录枚举"},
                {"step": 4, "tool": "nuclei", "args": "-severity critical,high", "purpose": "漏洞扫描"},
            ],
            "network_host": [
                {"step": 1, "tool": "nmap", "args": "-sS -sV -O", "purpose": "主机发现"},
                {"step": 2, "tool": "enum4linux", "args": "-a", "purpose": "SMB枚举"},
                {"step": 3, "tool": "smbmap", "args": "-H", "purpose": "共享枚举"},
            ],
        }
        return chains.get(target_type, [{"step": 1, "tool": "nmap", "args": "-sV", "purpose": "基础扫描"}])


# ============================================================
#  增强命令执行器 (源自 CyberStrikeAI executor.go 流式输出)
# ============================================================
class ExecutionTracker:
    """工具执行追踪 (源自 CyberStrikeAI ToolExecution)"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    def __init__(self):
        self._executions: Dict[str, Dict] = {}
        self._lock = threading.Lock()

    def create(self, tool_name: str, args: dict) -> str:
        eid = f"exec_{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._executions[eid] = {
                "id": eid, "tool_name": tool_name, "arguments": args,
                "status": self.PENDING, "result": None, "error": None,
                "start_time": datetime.now().isoformat(),
                "end_time": None, "duration_ms": 0,
            }
        return eid

    def update(self, eid: str, status: str = None, result: dict = None,
               error: str = None, duration_ms: int = 0):
        with self._lock:
            if eid not in self._executions:
                return
            e = self._executions[eid]
            if status:
                e["status"] = status
            if result is not None:
                e["result"] = result
            if error:
                e["error"] = error
            if duration_ms:
                e["duration_ms"] = duration_ms
            if status in (self.COMPLETED, self.FAILED, self.CANCELLED):
                e["end_time"] = datetime.now().isoformat()

    def get(self, eid: str) -> Optional[Dict]:
        with self._lock:
            return self._executions.get(eid)

    def list(self, limit: int = 50) -> List[Dict]:
        with self._lock:
            sorted_vals = sorted(self._executions.values(),
                                 key=lambda x: x["start_time"], reverse=True)
            return sorted_vals[:limit]


class ToolExecutor:
    """增强命令执行器 (源自 CyberStrikeAI executor.go)

    设计模式:
      - 流式: 8KB chunk 读取 + 2048B/200ms flush 阈值 (CyberStrikeAI streamCommandOutput)
      - 缓存: 无回调时全量捕获 (combinedOutputCancellable)
      - 错误: 返回结果而非抛异常 (IsError 标记模式)
      - 超时: 工具超时 + 无输出超时双层保护
    """

    CHUNK_SIZE = 8192
    FLUSH_BYTES = 2048
    FLUSH_INTERVAL = 0.2
    NO_OUTPUT_TIMEOUT = 1200

    def __init__(self, sse_broadcast: Callable = None):
        self.sse_broadcast = sse_broadcast
        self.tracker = ExecutionTracker()

    def execute(self, cmd: str, timeout: int = None, execution_id: str = None) -> Dict:
        started = time.time()
        Log.tool(f"执行: {cmd[:120]}{'...' if len(cmd) > 120 else ''}")

        if execution_id:
            self.tracker.update(execution_id, ExecutionTracker.RUNNING)

        try:
            proc = subprocess.Popen(
                cmd, shell=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                bufsize=self.CHUNK_SIZE,
                env=os.environ.copy()
            )

            chunk_q = queue.Queue(maxsize=128)
            read_done = threading.Event()

            def _read_stream(stream, is_err=False):
                try:
                    while True:
                        chunk = stream.read(self.CHUNK_SIZE)
                        if not chunk:
                            break
                        chunk_q.put((chunk, is_err))
                except Exception:
                    pass
                finally:
                    stream.close()

            threads = [
                threading.Thread(target=_read_stream, args=(proc.stdout, False)),
                threading.Thread(target=_read_stream, args=(proc.stderr, True)),
            ]
            for t in threads:
                t.start()

            def _waiter():
                for t in threads:
                    t.join()
                chunk_q.put((None, None))
                read_done.set()

            threading.Thread(target=_waiter, daemon=True).start()

            stdout_buf = []
            stderr_buf = []
            delta_buf = []
            delta_bytes = 0
            last_flush = time.time()
            last_output = time.time()

            while not read_done.is_set() or not chunk_q.empty():
                try:
                    chunk, is_err = chunk_q.get(timeout=0.5)
                    if chunk is None:
                        break
                except queue.Empty:
                    timeout_sec = timeout or CONFIG.get("default_timeout")
                    if timeout_sec and (time.time() - started) > timeout_sec:
                        Log.w(f"执行超时 ({timeout_sec}s)")
                        proc.kill()
                        if execution_id:
                            self.tracker.update(execution_id, ExecutionTracker.FAILED,
                                                error=f"执行超时 ({timeout_sec}s)")
                        try:
                            proc.wait(timeout=5)
                        except:
                            pass
                        return {
                            "success": False, "returncode": -1,
                            "stdout": "".join(stdout_buf), "stderr": "".join(stderr_buf),
                            "error": f"执行超时 ({timeout_sec}s)"
                        }
                    idle = self.NO_OUTPUT_TIMEOUT
                    if idle > 0 and (time.time() - last_output) > idle:
                        Log.w(f"无输出超时 ({idle}s)")
                        proc.kill()
                        try:
                            proc.wait(timeout=5)
                        except:
                            pass
                        stderr_buf.append(f"\n[无输出超时 {idle}s]\n")
                        break
                    continue

                last_output = time.time()
                target = stderr_buf if is_err else stdout_buf
                target.append(chunk.decode('utf-8', errors='replace'))
                delta_buf.append(target[-1])
                delta_bytes += len(target[-1])

                if self.sse_broadcast and (delta_bytes >= self.FLUSH_BYTES or
                                           (time.time() - last_flush) >= self.FLUSH_INTERVAL):
                    text = "".join(delta_buf)
                    self.sse_broadcast({
                        "jsonrpc": "2.0", "id": None,
                        "result": {
                            "content": [{"type": "text", "text": text}],
                            "isError": is_err,
                            "stream": "stderr" if is_err else "stdout"
                        }
                    })
                    delta_buf.clear()
                    delta_bytes = 0
                    last_flush = time.time()

            proc.wait(timeout=5)
            returncode = proc.returncode

            elapsed = int((time.time() - started) * 1000)
            Log.d(f"完成: {elapsed}ms, 返回码 {returncode}")

            result = {
                "success": returncode == 0,
                "returncode": returncode,
                "stdout": "".join(stdout_buf),
                "stderr": "".join(stderr_buf),
                "error": None
            }
            if execution_id:
                self.tracker.update(execution_id,
                                    ExecutionTracker.COMPLETED if returncode == 0 else ExecutionTracker.FAILED,
                                    result=result, duration_ms=elapsed)
            return result

        except Exception as e:
            Log.e(f"执行异常: {e}")
            elapsed = int((time.time() - started) * 1000)
            result = {"success": False, "returncode": -1,
                      "stdout": "", "stderr": "", "error": str(e)}
            if execution_id:
                self.tracker.update(execution_id, ExecutionTracker.FAILED,
                                    error=str(e), duration_ms=elapsed)
            return result

    def execute_yaml_tool(self, tool_config: Dict, params: Dict) -> Dict:
        """YAML 参数 → CLI 参数构建器 (源自 CyberStrikeAI buildCommandArgs)

        构建顺序:
          1. 工具 command (nmap)
          2. 静态 args (config.args: ["-sV"])
          3. Position=0 的参数 (gobuster dir)
          4. 其余 flag/combined/template 参数
          5. Position>0 的参数 (按 position 升序)
          6. additional_args (shell-aware 分割)
        """
        cmd_parts = [tool_config["command"]]

        static_args = tool_config.get("args", [])
        cmd_parts.extend(static_args)

        param_defs = tool_config.get("parameters", [])
        positional = [p for p in param_defs if p.get("format") == "positional" and p.get("position") is not None]
        flag_params = [p for p in param_defs if p not in positional]
        additional_args_spec = next((p for p in param_defs if p["name"] == "additional_args"), None)

        def _get_val(name):
            if name not in params:
                return None
            v = params[name]
            if v is None or (isinstance(v, str) and not v.strip()):
                return None
            return v

        pos0 = [p for p in positional if p.get("position") == 0]
        for p in pos0:
            v = _get_val(p["name"])
            if v is not None:
                cmd_parts.append(str(v))

        for p in flag_params:
            if p["name"] == "additional_args":
                continue
            v = _get_val(p["name"])
            if v is None:
                if p.get("required"):
                    return {"success": False, "error": f"缺少必需参数: {p['name']}",
                            "returncode": -1, "stdout": "", "stderr": ""}
                continue
            fmt = p.get("format", "flag")
            flag = p.get("flag", "")
            ptype = p.get("type", "string")

            if ptype == "bool":
                if v:
                    cmd_parts.append(flag)
                continue

            if fmt == "flag":
                if flag:
                    cmd_parts.append(flag)
                cmd_parts.append(str(v))
            elif fmt == "combined":
                cmd_parts.append(f"{flag}={v}" if flag else f"--{p['name']}={v}")
            elif fmt == "template":
                tpl = p.get("template", "--{name}={value}")
                cmd_parts.append(tpl.replace("{name}", p["name"]).replace("{value}", str(v)).replace("{flag}", flag))
            elif fmt == "positional":
                cmd_parts.append(str(v))

        for pos_num in sorted(set(p.get("position") for p in positional if p.get("position", 0) > 0)):
            for p in positional:
                if p.get("position") == pos_num:
                    v = _get_val(p["name"])
                    if v is not None:
                        cmd_parts.append(str(v))

        additional = params.get("additional_args", "")
        if additional and isinstance(additional, str):
            import shlex
            try:
                cmd_parts.extend(shlex.split(additional))
            except:
                cmd_parts.append(additional)

        for pname, pval in params.items():
            if pname not in ("additional_args",) and pname not in [p["name"] for p in param_defs]:
                if isinstance(pval, str) and pval.strip():
                    cmd_parts.append(str(pval))

        cmd = " ".join(cmd_parts)
        timeout = params.get("_timeout") or None
        result = self.execute(cmd, timeout=timeout)

        # Allowed exit codes (源自 CyberStrikeAI ToolConfig.AllowedExitCodes)
        allowed = tool_config.get("allowed_exit_codes", [])
        if not result["success"] and result["returncode"] in allowed:
            result["success"] = True
            Log.d(f"允许退出码 {result['returncode']}, 视为成功")

        return result


# ============================================================
#  工作流引擎 (升级: 支持 YAML 工具 + LLM 动态生成)
# ============================================================
class WorkflowEngine:
    WORKFLOWS = {
        "web_scan": [
            {"tool": "nmap", "args": {"target": "{target}", "ports": "80,443,8080", "timing": 4}, "desc": "端口扫描"},
            {"tool": "gobuster", "args": {"mode": "dir", "url": "{target}", "wordlist": "/usr/share/wordlists/dirb/common.txt", "threads": 50}, "desc": "目录枚举"},
            {"tool": "nuclei", "args": {"target": "{target}", "severity": "critical,high"}, "desc": "漏洞扫描"},
        ],
        "network_recon": [
            {"tool": "nmap", "args": {"target": "{target}", "scan_type": "sS", "service_detect": True, "os_detect": True, "ports": "1-10000"}, "desc": "全面扫描"},
            {"tool": "nmap", "args": {"target": "{target}", "script": "smb-enum*"}, "desc": "SMB枚举"},
        ],
        "bugbounty_recon": [
            {"tool": "nuclei", "args": {"target": "{target}", "severity": "medium,high,critical", "tags": "cve"}, "desc": "CVE扫描"},
            {"tool": "nmap", "args": {"target": "{target}", "ports": "80,443", "script": "http-title"}, "desc": "HTTP探测"},
        ],
        "ctf_web": [
            {"tool": "nmap", "args": {"target": "{target}", "ports": "80,443,8080", "timing": 4}, "desc": "端口扫描"},
            {"tool": "gobuster", "args": {"mode": "dir", "url": "{target}", "wordlist": "/usr/share/wordlists/dirb/common.txt", "extensions": "php,html,txt"}, "desc": "目录爆破"},
            {"tool": "sqlmap", "args": {"url": "{target}"}, "desc": "SQL注入"},
        ],
    }

    @classmethod
    def get(cls, name: str) -> List[Dict]:
        return cls.WORKFLOWS.get(name, [])

    @classmethod
    def list(cls) -> List[str]:
        return list(cls.WORKFLOWS.keys())


# ============================================================
#  查找系统工具 (作为 YAML 配置的补充)
# ============================================================
class SystemToolFinder:
    TOOL_CATEGORIES = {
        "reconnaissance": ["nmap", "masscan", "rustscan", "theharvester", "amass", "subfinder"],
        "web_scanner": ["nuclei", "nikto", "wpscan", "wafw00f", "whatweb"],
        "web_fuzzer": ["gobuster", "dirb", "ffuf", "feroxbuster", "dirsearch"],
        "exploitation": ["sqlmap", "xsser", "dalfox", "hydra", "msfvenom", "metasploit"],
        "password": ["john", "hashcat", "hydra", "medusa"],
        "post_exploitation": ["mimikatz", "linpeas", "winpeas", "impacket"],
        "forensics": ["volatility", "autopsy", "binwalk", "exiftool", "foremost"],
        "reverse_eng": ["gdb", "radare2", "ghidra", "pwntools", "ropper"],
        "cloud": ["prowler", "trivy", "scout-suite", "cloudmapper"],
        "utility": ["tcpdump", "ssh", "git", "curl", "wget"],
    }

    def __init__(self):
        self.discovered: Dict[str, Dict] = {}
        self._scan()

    def _scan(self):
        dirs = ["/usr/bin", "/usr/sbin", "/bin", "/sbin",
                "/usr/local/bin", "/usr/local/sbin", "/opt", "/usr/share/kali"]
        seen = set()
        for d in dirs:
            if not os.path.isdir(d):
                continue
            try:
                for item in os.listdir(d):
                    fp = os.path.join(d, item)
                    try:
                        st = os.stat(fp)
                        if st.st_ino in seen:
                            continue
                        seen.add(st.st_ino)
                    except:
                        continue
                    if not os.path.isfile(fp) or os.path.islink(fp):
                        continue
                    if not os.access(fp, os.X_OK):
                        continue
                    cat = self._get_category(item)
                    self.discovered[item] = {
                        "name": item, "path": fp, "category": cat,
                        "tags": self._tags(item)
                    }
            except:
                pass

    def _get_category(self, name: str) -> str:
        nl = name.lower()
        for cat, tools in self.TOOL_CATEGORIES.items():
            if nl in [t.lower() for t in tools]:
                return cat
        return "utility"

    def _tags(self, name: str) -> List[str]:
        nl = name.lower()
        t = []
        if any(k in nl for k in ["scan", "nmap", "masscan"]): t.append("scan")
        if any(k in nl for k in ["crack", "brute", "hydra", "john"]): t.append("brute")
        if any(k in nl for k in ["web", "http", "sqlmap", "xss"]): t.append("web")
        if any(k in nl for k in ["enum", "recon"]): t.append("recon")
        return t or ["general"]

    def get(self, name: str) -> Optional[Dict]:
        return self.discovered.get(name)

    def list(self, category: str = "") -> List[Dict]:
        if category:
            return [t for t in self.discovered.values() if t["category"] == category]
        return list(self.discovered.values())

    def categories(self) -> List[str]:
        return list(set(t["category"] for t in self.discovered.values()))


# ============================================================
#  主控制器 (源自 CyberStrikeAI app.go + c2_tools.go)
# ============================================================
class KaliController:
    def __init__(self, db: Database, tool_loader: ToolLoader, llm: LLMEngine,
                 finder: SystemToolFinder, executor: ToolExecutor):
        self.db = db
        self.tool_loader = tool_loader
        self.llm = llm
        self.finder = finder
        self.executor = executor
        self.session_id = f"ses_{uuid.uuid4().hex[:12]}"
        self.hitl_pending: Dict[str, threading.Event] = {}

        # 创建会话
        now = datetime.now().isoformat()
        db.conn.execute(
            "INSERT INTO sessions (id, label, created_at, last_active) VALUES (?,?,?,?)",
            (self.session_id, f"auto_{now[:10]}", now, now))
        db.conn.commit()

        os.makedirs(CONFIG["save_dir"], exist_ok=True)

    def _has_tool(self, name: str) -> bool:
        return bool(self.tool_loader.get(name) or self.finder.get(name))

    # ---- 工具执行入口 (源自 CyberStrikeAI ExecuteTool) ----
    def call_tool(self, tool_name: str, arguments: Dict) -> Dict:
        started = time.time()
        Log.tool(f"调用工具: {tool_name}")

        # 创建执行追踪记录 (源自 CyberStrikeAI ToolExecution)
        exec_id = self.executor.tracker.create(tool_name, arguments)

        # HITL 检查 (源自 CyberStrikeAI hitl_interrupts)
        hitl_cfg = self.db.get_hitl_config()
        if hitl_cfg["enabled"]:
            wl = [t.lower() for t in hitl_cfg["whitelist"]]
            st = [t.lower() for t in hitl_cfg["sensitive_tools"]]
            if tool_name.lower() in st and tool_name.lower() not in wl:
                Log.hitl(f"敏感工具需要审批: {tool_name}")
                interrupt = self.db.create_hitl_interrupt(
                    tool_name, json.dumps(arguments, ensure_ascii=False))
                event = threading.Event()
                self.hitl_pending[interrupt["id"]] = event
                approved = event.wait(timeout=hitl_cfg["timeout_seconds"])
                self.hitl_pending.pop(interrupt["id"], None)
                if not approved:
                    self.db.resolve_hitl(interrupt["id"], "timeout", "审批超时")
                    self.executor.tracker.update(exec_id, ExecutionTracker.CANCELLED,
                                                 error=f"HITL timeout:{tool_name}")
                    return {"success": False, "error": f"HITL 审批超时: {tool_name}",
                            "returncode": -1, "stdout": "", "stderr": ""}
                row = self.db.conn.execute(
                    "SELECT decision FROM hitl_interrupts WHERE id=?",
                    (interrupt["id"],)).fetchone()
                if not row or row["decision"] != "approve":
                    self.executor.tracker.update(exec_id, ExecutionTracker.CANCELLED,
                                                 error=f"HITL rejected:{tool_name}")
                    return {"success": False, "error": f"HITL 已拒绝: {tool_name}",
                            "returncode": -1, "stdout": "", "stderr": ""}

        # 审计: 开始 (源自 CyberStrikeAI audit.Service.Record)
        self.db.add_audit("tool", f"call:{tool_name}", "started",
                          actor="ai", message=f"调用工具 {tool_name}",
                          detail={"args": arguments, "exec_id": exec_id})

        # 路由执行
        yaml_cfg = self.tool_loader.get(tool_name)
        if yaml_cfg:
            result = self.executor.execute_yaml_tool(yaml_cfg, arguments)
        elif self.finder.get(tool_name):
            fp = self.finder.get(tool_name)["path"]
            cmd_args = arguments.get("args", "")
            cmd = f"{fp} {cmd_args}" if cmd_args else fp
            exec_id2 = self.executor.tracker.create(f"system:{tool_name}", arguments)
            result = self.executor.execute(cmd, execution_id=exec_id2)
        else:
            result = {"success": False, "error": f"工具不存在: {tool_name}",
                      "returncode": -1, "stdout": "", "stderr": ""}
            self.executor.tracker.update(exec_id, ExecutionTracker.FAILED,
                                         error=f"tool not found:{tool_name}")

        # 完成后更新追踪
        duration = int((time.time() - started) * 1000)
        self.executor.tracker.update(exec_id, duration_ms=duration)
        if not result.get("success"):
            self.executor.tracker.update(exec_id, ExecutionTracker.FAILED,
                                         error=result.get("error"))

        # 记录历史 + 审计完成 (源自 CyberStrikeAI audit + DB)
        self.db.add_history(tool_name, arguments, result, duration, self.session_id)
        self.db.add_audit("tool", f"call:{tool_name}",
                          "success" if result["success"] else "failure",
                          detail={"duration_ms": duration, "returncode": result["returncode"],
                                  "exec_id": exec_id})

        return result

    # ---- MCP 内置工具 ----
    def tool_execute_command(self, args: Dict) -> Dict:
        cmd = args.get("command", "")
        if not cmd:
            return {"success": False, "error": "command 参数不能为空"}
        return self.executor.execute(cmd, timeout=args.get("timeout"))

    def tool_intelligent_scan(self, args: Dict) -> Dict:
        target = args.get("target", "")
        Log.ai(f"智能扫描: {target}")
        try:
            analysis = self.llm.analyze_target(target)
        except Exception as e:
            Log.w(f"LLM 分析失败, 使用回退: {e}")
            analysis = self.llm._keyword_fallback(target)

        results = []
        for rec in analysis.get("recommended_tools", [])[:3]:
            r = self.call_tool(rec["name"], {"args": target, "target": target} if rec["name"] in ("nmap", "nuclei") else {"target": target})
            results.append({"tool": rec["name"], "result": r, "reason": rec.get("reason", "")})

        return {
            "success": True,
            "target_type": analysis.get("target_type", "unknown"),
            "confidence": analysis.get("confidence", 0),
            "recommendations": analysis.get("recommended_tools", []),
            "execution_results": results,
            "attack_chain": analysis.get("attack_chain", []),
        }

    def tool_analyze_target(self, args: Dict) -> Dict:
        target = args.get("target", "")
        try:
            analysis = self.llm.analyze_target(target)
        except:
            analysis = self.llm._keyword_fallback(target)
        return {"success": True, "target": target, "analysis": analysis}

    def tool_workflow(self, args: Dict) -> Dict:
        wf_name = args.get("type", "web_scan")
        target = args.get("target", "")
        steps = WorkflowEngine.get(wf_name)
        if not steps:
            return {"success": False, "error": f"未知工作流: {wf_name}"}
        results = []
        for i, step in enumerate(steps, 1):
            tool_args = {}
            for k, v in step["args"].items():
                tool_args[k] = v.replace("{target}", target) if isinstance(v, str) else v
            Log.wf(f"[{i}/{len(steps)}] {step['tool']} - {step['desc']}")
            r = self.call_tool(step["tool"], tool_args)
            results.append({"step": i, "tool": step["tool"], "description": step["desc"], "result": r})
        ok = sum(1 for r in results if r["result"]["success"])
        return {"success": True, "workflow": wf_name, "total": len(steps), "completed": ok, "results": results}

    def tool_suggest_params(self, args: Dict) -> Dict:
        tool_name = args.get("tool", "nmap")
        target = args.get("target", "")
        try:
            suggestions = self.llm.suggest_params(tool_name, target)
        except:
            suggestions = self.llm._default_suggestions(tool_name, target)
        return {"success": True, "tool": tool_name, "suggestions": suggestions.get("suggestions", [])}

    def tool_list_tools(self, args: Dict) -> Dict:
        yaml_tools = self.tool_loader.list()
        sys_tools = self.finder.list()
        category = args.get("category", "")
        if category:
            yaml_tools = [t for t in yaml_tools if t.get("name", "").lower() == category.lower()]
        return {
            "success": True,
            "count": len(yaml_tools) + len(sys_tools),
            "yaml_tools": len(yaml_tools),
            "system_tools": len(sys_tools),
            "categories": self.finder.categories(),
            "tools": yaml_tools[:50],
        }

    def tool_get_dashboard(self, args: Dict) -> Dict:
        vuln_stats = self.db.conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM vulnerabilities GROUP BY severity").fetchall()
        recent = self.db.get_history(limit=10)
        return {
            "success": True,
            "session_id": self.session_id,
            "yaml_tools": len(self.tool_loader.list()),
            "system_tools": len(self.finder.list()),
            "categories": self.finder.categories(),
            "execution_count": len(recent),
            "vulnerability_stats": [{"severity": r["severity"], "count": r["cnt"]} for r in vuln_stats],
            "hitl_enabled": self.db.get_hitl_config()["enabled"],
        }

    # ---- 漏洞管理 (源自 CyberStrikeAI vulnerability_tools.go) ----
    def tool_record_vulnerability(self, args: Dict) -> Dict:
        vuln = self.db.create_vulnerability(
            title=args.get("title", ""),
            description=args.get("description", ""),
            severity=args.get("severity", "medium"),
            vuln_type=args.get("vulnerability_type", ""),
            target=args.get("target", ""),
            proof=args.get("proof", ""),
            impact=args.get("impact", ""),
            recommendation=args.get("recommendation", ""),
            session_id=self.session_id,
        )
        Log.vuln(f"记录漏洞: {vuln['title']} ({vuln['severity']})")
        self.db.add_audit("vulnerability", "create", "success",
                         detail={"vid": vuln["id"], "severity": vuln["severity"]})
        return {"success": True, "vulnerability": vuln}

    def tool_list_vulnerabilities(self, args: Dict) -> Dict:
        vulns = self.db.list_vulnerabilities(
            status=args.get("status", ""),
            severity=args.get("severity", ""),
            limit=args.get("limit", 50),
        )
        return {"success": True, "count": len(vulns), "vulnerabilities": vulns}

    def tool_get_vulnerability(self, args: Dict) -> Dict:
        vuln = self.db.get_vulnerability(args.get("id", ""))
        if not vuln:
            return {"success": False, "error": "漏洞不存在"}
        return {"success": True, "vulnerability": vuln}

    def tool_update_vulnerability(self, args: Dict) -> Dict:
        vid = args.get("id", "")
        updates = {k: args[k] for k in ("title", "description", "severity", "status", "vulnerability_type", "target", "proof", "impact", "recommendation") if k in args}
        if updates.get("vulnerability_type"):
            updates["vuln_type"] = updates.pop("vulnerability_type")
        vuln = self.db.update_vulnerability(vid, updates)
        if not vuln:
            return {"success": False, "error": "漏洞不存在"}
        return {"success": True, "vulnerability": vuln}

    # ---- HITL (源自 CyberStrikeAI hitl) ----
    def tool_hitl_approve(self, args: Dict) -> Dict:
        hid = args.get("id", "")
        decision = args.get("decision", "approve")
        self.db.resolve_hitl(hid, decision, args.get("comment", ""))
        if hid in self.hitl_pending:
            self.hitl_pending[hid].set()
        return {"success": True, "interrupt_id": hid, "decision": decision}

    def tool_hitl_pending(self, args: Dict) -> Dict:
        return {"success": True, "pending": self.db.get_pending_hitl()}

    def tool_hitl_config(self, args: Dict) -> Dict:
        cfg = self.db.get_hitl_config()
        if "enabled" in args:
            self.db.conn.execute("UPDATE hitl_configs SET enabled=?", (1 if args["enabled"] else 0,))
            self.db.conn.commit()
        if "whitelist" in args:
            self.db.conn.execute("UPDATE hitl_configs SET whitelist=?", (json.dumps(args["whitelist"]),))
            self.db.conn.commit()
        if "sensitive_tools" in args:
            self.db.conn.execute("UPDATE hitl_configs SET sensitive_tools=?", (json.dumps(args["sensitive_tools"]),))
            self.db.conn.commit()
        return {"success": True, "config": self.db.get_hitl_config()}

    # ---- 审计查询 (源自 CyberStrikeAI audit) ----
    def tool_get_audit(self, args: Dict) -> Dict:
        return {"success": True, "logs": self.db.get_audit(limit=args.get("limit", 50))}


# ============================================================
#  MCP 协议处理 (源自 CyberStrikeAI mcp/server.go)
# ============================================================
class MCPHandler:
    def __init__(self, controller: KaliController):
        self.ctrl = controller
        self.initialized = False

    def handle(self, req: Dict) -> Optional[Dict]:
        method = req.get("method")
        rid = req.get("id")
        params = req.get("params", {})

        if method == "initialize":
            self.initialized = True
            return {
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "kali-mcp-v5", "version": "5.0.0"}
                }
            }
        if method == "initialized":
            self.initialized = True
            return None

        if rid is None:
            return None

        if not self.initialized:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32000, "message": "Not initialized"}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": self._gen_tools()}}

        if method == "tools/call":
            return self._handle_call(rid, params)

        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"prompts": []}}

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"resources": []}}

        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"Unknown method: {method}"}}

    def _handle_call(self, rid, params):
        name = params.get("name")
        args = params.get("arguments", {})

        # 特殊工具 (以 tool_ 开头的方法)
        method_name = f"tool_{name}"
        if hasattr(self.ctrl, method_name):
            try:
                result = getattr(self.ctrl, method_name)(args)
                return self._build(rid, result)
            except Exception as e:
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32000, "message": f"执行错误: {e}"}}

        # YAML 或系统工具
        if self.ctrl._has_tool(name):
            result = self.ctrl.call_tool(name, args)
            return self._build(rid, result)

        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"Tool not found: {name}"}}

    def _build(self, rid, result):
        content = []
        for key in ("message", "stdout", "stderr"):
            if result.get(key):
                content.append({"type": "text", "text": result[key]})
        if result.get("error"):
            content.append({"type": "text", "text": f"ERROR: {result['error']}"})
        if not content:
            summary = {k: v for k, v in result.items() if k not in ("stdout", "stderr")}
            content.append({"type": "text", "text": json.dumps(summary, indent=2, ensure_ascii=False)[:2000]})

        return {
            "jsonrpc": "2.0", "id": rid,
            "result": {
                "content": content,
                "isError": not result.get("success", True)
            }
        }

    def _gen_tools(self) -> List[Dict]:
        # 内置工具
        builtins = [
            {
                "name": "execute_command",
                "description": "执行任意 shell 命令 (万能接口)",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "完整 shell 命令"},
                        "timeout": {"type": "integer", "description": "超时秒数 (可选)"}
                    },
                    "required": ["command"]
                }
            },
            {
                "name": "intelligent_scan",
                "description": "AI 智能扫描 — 自动分析目标类型并推荐执行工具链 (基于 LLM)",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "扫描目标 (IP/域名/URL)"},
                        "objective": {"type": "string", "enum": ["comprehensive", "quick", "stealth"], "default": "comprehensive"}
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "analyze_target",
                "description": "AI 分析目标类型、推荐工具、生成攻击链 (基于 LLM)",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "分析目标"}
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "workflow",
                "description": "执行预定义安全工作流",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "enum": WorkflowEngine.list(), "description": "工作流类型"},
                        "target": {"type": "string", "description": "目标"}
                    },
                    "required": []
                }
            },
            {
                "name": "suggest_params",
                "description": "AI 推荐工具参数 (基于 LLM)",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string", "description": "工具名"},
                        "target": {"type": "string", "description": "目标"}
                    },
                    "required": ["tool"]
                }
            },
            {
                "name": "list_tools",
                "description": "列出所有可用工具 (YAML 定义 + 系统发现)",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "category": {"type": "string", "description": "按分类筛选 (可选)"}
                    }
                }
            },
            {
                "name": "get_dashboard",
                "description": "获取系统状态仪表板",
                "inputSchema": {"type": "object", "properties": {}}
            },
            {
                "name": "record_vulnerability",
                "description": "记录安全漏洞",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "漏洞标题"},
                        "description": {"type": "string", "description": "漏洞描述"},
                        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "default": "medium"},
                        "vulnerability_type": {"type": "string", "description": "漏洞类型 (SQL注入/XSS/RCE 等)"},
                        "target": {"type": "string", "description": "受影响目标"},
                        "proof": {"type": "string", "description": "漏洞证明 (POC/截图/日志)"},
                        "impact": {"type": "string", "description": "安全影响"},
                        "recommendation": {"type": "string", "description": "修复建议"}
                    },
                    "required": ["title"]
                }
            },
            {
                "name": "list_vulnerabilities",
                "description": "列出漏洞记录",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "status": {"type": "string", "enum": ["open", "confirmed", "fixed", "false_positive", "ignored"]},
                        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                        "limit": {"type": "integer", "default": 50}
                    }
                }
            },
            {
                "name": "get_vulnerability",
                "description": "获取漏洞详情",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "漏洞 ID"}
                    },
                    "required": ["id"]
                }
            },
            {
                "name": "update_vulnerability",
                "description": "更新漏洞状态",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "漏洞 ID"},
                        "status": {"type": "string", "enum": ["open", "confirmed", "fixed", "false_positive", "ignored"]},
                        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                        "title": {"type": "string"},
                        "description": {"type": "string"}
                    },
                    "required": ["id"]
                }
            },
            {
                "name": "hitl_approve",
                "description": "审批 HITL 待处理工具调用",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "HITL 中断 ID"},
                        "decision": {"type": "string", "enum": ["approve", "reject"], "default": "approve"},
                        "comment": {"type": "string", "description": "审批备注"}
                    },
                    "required": ["id"]
                }
            },
            {
                "name": "hitl_pending",
                "description": "查看待审批的 HITL 请求",
                "inputSchema": {"type": "object", "properties": {}}
            },
            {
                "name": "hitl_config",
                "description": "获取/更新 HITL 配置",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "enabled": {"type": "boolean"},
                        "whitelist": {"type": "array", "items": {"type": "string"}},
                        "sensitive_tools": {"type": "array", "items": {"type": "string"}}
                    }
                }
            },
            {
                "name": "get_audit",
                "description": "获取审计日志",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "default": 50}
                    }
                }
            },
        ]

        # YAML 工具
        yaml_tools = []
        for tc in self.ctrl.tool_loader.list():
            props = {}
            required = []
            for p in tc.get("parameters", []):
                ptype = p.get("type", "string")
                jtype = {"int": "integer", "bool": "boolean", "array": "array"}.get(ptype, "string")
                prop = {"type": jtype, "description": p.get("description", "")}
                if p.get("default") is not None:
                    prop["default"] = p["default"]
                if p.get("options"):
                    prop["enum"] = p["options"]
                props[p["name"]] = prop
                if p.get("required"):
                    required.append(p["name"])

            yaml_tools.append({
                "name": tc["name"],
                "description": tc.get("short_description") or tc.get("description", ""),
                "inputSchema": {"type": "object", "properties": props, "required": required}
            })

        # 系统工具 (前 30 个)
        sys_tools = []
        for t in self.ctrl.finder.list()[:30]:
            sys_tools.append({
                "name": t["name"],
                "description": f"系统工具 [{t['category']}] — {t['path']}",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "args": {"type": "string", "description": "工具参数"},
                        "timeout": {"type": "integer", "description": "超时秒数"}
                    }
                }
            })

        return builtins + yaml_tools + sys_tools


# ============================================================
#  HTTP 服务器 (支持 TLS, 源自 CyberStrikeAI 服务器配置)
# ============================================================
class KaliHTTPHandler(BaseHTTPRequestHandler):
    controller = None
    handler = None

    def log_message(self, fmt, *args):
        pass

    def _send(self, data, status=200):
        try:
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _auth(self) -> bool:
        key = CONFIG.get("secret_key")
        if not key:
            return True
        auth = self.headers.get("Authorization", "")
        return auth.startswith("Bearer ") and auth.split(" ", 1)[1] == key

    def _get_body(self) -> Dict:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode('utf-8'))
        except:
            return {}

    def do_GET(self):
        if not self._auth():
            return self._send({"error": "Unauthorized"}, 401)
        if self.path == "/":
            return self._send({
                "name": "kali-mcp-v5", "version": "5.0.0",
                "features": ["yaml_tools", "llm_intelligence", "sqlite_persistence",
                             "vulnerability_mgmt", "audit_logging", "hitl", "tls_support"],
                "endpoints": {"message": "/message", "sse": "/sse", "tools": "/tools", "dashboard": "/dashboard",
                              "vulnerabilities": "/vulnerabilities", "audit": "/audit"}
            })
        if self.path == "/sse" and CONFIG["enable_sse"]:
            return self._handle_sse()
        if self.path == "/tools":
            tools = self.handler._gen_tools()
            return self._send({"tools": tools[:50], "total": len(tools)})
        if self.path == "/dashboard":
            return self._send(self.controller.tool_get_dashboard({}))
        if self.path == "/vulnerabilities":
            return self._send(self.controller.tool_list_vulnerabilities({"limit": 100}))
        if self.path == "/audit":
            return self._send(self.controller.tool_get_audit({"limit": 50}))
        return self._send({"error": "Not Found"}, 404)

    def _handle_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        cid = uuid.uuid4().hex[:8]
        q = queue.Queue(maxsize=20)
        with self.controller.executor.sse_clients_lock if hasattr(self.controller.executor, 'sse_clients_lock') else _dummy_lock():
            pass

    def do_POST(self):
        if not self._auth():
            return self._send({"error": "Unauthorized"}, 401)
        if self.path in ["/", "/message", "/mcp"]:
            body = self._get_body()
            if not body:
                return self._send({"error": "Invalid JSON"}, 400)
            resp = self.handler.handle(body)
            if resp:
                self._send(resp)
            else:
                self.send_response(204)
                self.end_headers()
            return
        return self._send({"error": "Not Found"}, 404)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()


class _dummy_lock:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ============================================================
#  启动
# ============================================================
def run_server():
    os.environ.setdefault("LLM_API_KEY", CONFIG["llm"]["api_key"])
    if not CONFIG["llm"]["api_key"]:
        CONFIG["llm"]["api_key"] = os.environ.get("LLM_API_KEY", "")

    # 初始化各组件
    db = Database(CONFIG["db_path"])
    db.purge_old()
    tool_loader = ToolLoader(CONFIG["tools_dir"])
    tool_loader.load_all()
    llm = LLMEngine()
    finder = SystemToolFinder()
    sse_q = queue.Queue()
    def sse_broadcast(msg):
        try:
            sse_q.put_nowait(msg)
        except queue.Full:
            pass
    executor = ToolExecutor(sse_broadcast=sse_broadcast)
    controller = KaliController(db, tool_loader, llm, finder, executor)
    handler = MCPHandler(controller)
    KaliHTTPHandler.controller = controller
    KaliHTTPHandler.handler = handler

    banner = f"""
{Color.BOLD}{Color.FIRE_RED}+{'='*60}
|{Color.RESET}{Color.CRIMSON}  Kali MCP Server v5.0  —  企业增强版{Color.RESET}{Color.FIRE_RED}
+{'='*60}
| {Color.CYAN}YAML 工具:{Color.RESET} {len(tool_loader.list())} 个     {Color.MAGENTA}系统工具:{Color.RESET} {len(finder.list())} 个
| {Color.GREEN}LLM 引擎:{Color.RESET} {CONFIG['llm']['model']}     {Color.YELLOW}SQLite:{Color.RESET} {CONFIG['db_path']}
| {Color.INFO}漏洞管理:{Color.RESET} {'启用' if CONFIG['vulnerability']['enabled'] else '禁用'}     {Color.HITL if hasattr(Color,'HITL') else Color.YELLOW}HITL:{Color.RESET} {'启用' if CONFIG['hitl']['enabled'] else '禁用'}
| {Color.BLOOD_RED}审计:{Color.RESET} {'启用' if CONFIG['audit']['enabled'] else '禁用'}     {Color.CYBER_ORANGE}TLS:{Color.RESET} {'启用' if CONFIG['tls_enabled'] else '禁用'}
+{'='*60}
| {Color.MATRIX_GREEN}服务地址:{Color.RESET} http{'s' if CONFIG['tls_enabled'] else ''}://{CONFIG['host']}:{CONFIG['port']}
+{'='*60}{Color.RESET}
"""
    print(banner)

    server = ThreadedHTTPServer((CONFIG["host"], CONFIG["port"]), KaliHTTPHandler)

    if CONFIG["tls_enabled"]:
        cert_path = CONFIG.get("tls_cert_path", "")
        key_path = CONFIG.get("tls_key_path", "")
        if cert_path and key_path and os.path.isfile(cert_path) and os.path.isfile(key_path):
            server.socket = ssl.wrap_socket(server.socket, certfile=cert_path, keyfile=key_path, server_side=True)
            Log.i(f"TLS: 使用证书 {cert_path}")
        elif CONFIG.get("tls_auto_self_sign"):
            try:
                from cryptography import x509
                from cryptography.x509.oid import NameOID
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import rsa
                import datetime

                key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kali-mcp.local")])
                cert = (x509.CertificateBuilder()
                        .subject_name(subject)
                        .issuer_name(issuer)
                        .public_key(key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(datetime.datetime.utcnow())
                        .not_valid_after(datetime.datetime.utcnow() + timedelta(days=365))
                        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                        .sign(key, hashes.SHA256()))
                cert_pem = cert.public_bytes(serialization.Encoding.PEM)
                key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
                import tempfile
                with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf:
                    cf.write(cert_pem)
                    cpath = cf.name
                with tempfile.NamedTemporaryFile(delete=False, suffix=".key") as kf:
                    kf.write(key_pem)
                    kpath = kf.name
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cpath, kpath)
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                Log.i("TLS: 使用内存自签证书")
            except ImportError:
                Log.w("TLS 自签需要 'cryptography' 库: pip install cryptography")

    shutdown_event = threading.Event()

    def _shutdown(sig, frame):
        Log.i(f"收到信号 {sig}, 正在关闭...")
        shutdown_event.set()
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        Log.i("正在清理...")
        db.close()
        Log.ok("服务器已停止")


if __name__ == "__main__":
    run_server()
