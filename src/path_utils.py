# -*- coding: utf-8 -*-
"""自动定位本机微信 4.x (xwechat_files) 与 QQNT (nt_qq/nt_db) 数据目录。"""
import glob
import os
from typing import List, Optional


def _looks_like_db_storage(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    for sub in ("contact", "session", "message"):
        if os.path.isdir(os.path.join(path, sub)):
            return True
    return False


def _read_xwechat_config_roots() -> List[str]:
    """从 %APPDATA%\\Tencent\\xwechat\\config\\*.ini 读取微信自定义的根目录。"""
    roots: List[str] = []
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return roots
    cfg_dir = os.path.join(appdata, "Tencent", "xwechat", "config")
    if not os.path.isdir(cfg_dir):
        return roots
    for ini_path in glob.glob(os.path.join(cfg_dir, "*.ini")):
        try:
            with open(ini_path, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read().strip().strip("\x00")
            if not raw or raw.lower().startswith("mydocument"):
                continue
            p = os.path.abspath(raw)
            if os.path.isdir(p):
                roots.append(os.path.join(p, "xwechat_files"))
                roots.append(p)
        except OSError:
            continue
    return roots


def find_default_db_storage(hint: Optional[str] = None) -> Optional[str]:
    """根据提示路径或常见目录/微信配置文件自动寻找微信 4.x 的 db_storage 目录。"""
    if hint:
        p = os.path.abspath(hint)
        if _looks_like_db_storage(p):
            return p
        cand = os.path.join(p, "db_storage")
        if _looks_like_db_storage(cand):
            return cand
        for base in (p, os.path.join(p, "xwechat_files")):
            if os.path.isdir(base):
                try:
                    for entry in os.listdir(base):
                        sub = os.path.join(base, entry, "db_storage")
                        if _looks_like_db_storage(sub):
                            return sub
                except OSError:
                    pass

    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    roots: List[str] = []
    roots.extend(_read_xwechat_config_roots())
    roots.extend([
        os.path.join(home, "xwechat_files"),
        os.path.join(home, "Documents", "xwechat_files"),
    ])
    for drive in ("D:", "E:", "F:", "C:"):
        roots.append(os.path.join(drive + os.sep, "xwechat_files"))
        roots.append(os.path.join(drive + os.sep, "wechatfiles", "xwechat_files"))

    seen = set()
    candidates = []
    for root in roots:
        norm = os.path.normcase(os.path.abspath(root))
        if norm in seen or not os.path.isdir(root):
            continue
        seen.add(norm)
        try:
            for entry in os.listdir(root):
                sub = os.path.join(root, entry, "db_storage")
                if _looks_like_db_storage(sub):
                    try:
                        mt = os.path.getmtime(sub)
                    except OSError:
                        mt = 0
                    candidates.append((mt, sub))
        except OSError:
            continue

    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def _looks_like_qq_nt_db(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    return os.path.isfile(os.path.join(path, "nt_msg.db"))


def find_default_qq_nt_db(hint: Optional[str] = None) -> Optional[str]:
    """根据提示路径或常见目录自动寻找 QQNT 的 nt_qq\\nt_db 目录。"""
    if hint:
        p = os.path.abspath(hint)
        if _looks_like_qq_nt_db(p):
            return p
        for rel in ("nt_db", os.path.join("nt_qq", "nt_db")):
            cand = os.path.join(p, rel)
            if _looks_like_qq_nt_db(cand):
                return cand
        if os.path.isdir(p):
            try:
                for entry in os.listdir(p):
                    sub = os.path.join(p, entry, "nt_qq", "nt_db")
                    if _looks_like_qq_nt_db(sub):
                        return sub
            except OSError:
                pass

    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    roots = [
        os.path.join(home, "Documents", "Tencent Files"),
        os.path.join(home, "OneDrive", "Documents", "Tencent Files"),
        os.path.join(home, "Tencent Files"),
    ]
    for drive in ("D:", "E:", "F:", "C:"):
        roots.append(os.path.join(drive + os.sep, "Tencent Files"))
        roots.append(os.path.join(drive + os.sep, "QQ", "Tencent Files"))

    seen = set()
    candidates = []
    for root in roots:
        norm = os.path.normcase(os.path.abspath(root))
        if norm in seen or not os.path.isdir(root):
            continue
        seen.add(norm)
        try:
            for entry in os.listdir(root):
                if not entry.isdigit():
                    continue
                sub = os.path.join(root, entry, "nt_qq", "nt_db")
                if _looks_like_qq_nt_db(sub):
                    msg_db = os.path.join(sub, "nt_msg.db")
                    try:
                        mt = os.path.getmtime(msg_db)
                    except OSError:
                        mt = 0
                    candidates.append((mt, sub))
        except OSError:
            continue

    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]
