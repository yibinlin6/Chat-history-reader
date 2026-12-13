import atexit
import csv
import glob
import io
import json
import os
import re
import shutil
import sys
import tempfile as _tempfile
import threading
import time
from flask import Flask, Response, jsonify, request, send_from_directory

from db_service import DBService
from decrypt_final_v4 import decrypt_file as _wx_decrypt_file, quick_check as _wx_quick_check, snapshot as _wx_snap
from decrypt_qq import decrypt_qq_file as _qq_decrypt_file, get_qq_cache_dir, quick_check as _qq_quick_check, snapshot as _qq_snap
from path_utils import find_default_db_storage, find_default_qq_nt_db
from qq_db_service import QQDBService

app = Flask(__name__)

# ---------------------------------------------------------------------------
# 多数据源服务注册（wx = 微信 4.x, qq = QQNT 9.9.x）与后台实时增量刷新
# ---------------------------------------------------------------------------
_SERVICES = {}  # "wx" -> DBService, "qq" -> QQDBService
_DEFAULT_SOURCE = "wx"
_WX_KEYS = {}  # salt -> enc_key_hex
_QQ_KEYS = {}  # db_filename -> info dict
_QQ_NT_DB = ""
_QQ_CACHE_DIR = ""

_REFRESH_LOCK = threading.Lock()
_REFRESH_STATE = {"enabled": False, "last_run": "", "last_updated": [], "interval": 5}

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.join(ROOT_DIR, "web")


def _find_source_for_decrypted(dec_path):
    base = dec_path[: -len(".decrypted.db")] + ".db"
    return base if os.path.exists(base) else None


def _refresh_wx():
    updated = []
    wx_storage = os.environ.get("WX_DB_STORAGE", "")
    if not _WX_KEYS or not wx_storage:
        return updated
    for dec in glob.glob(os.path.join(wx_storage, "**", "*.decrypted.db"), recursive=True):
        src = _find_source_for_decrypted(dec)
        if not src:
            continue
        try:
            src_mt = max(
                os.path.getmtime(src),
                os.path.getmtime(src + "-wal") if os.path.exists(src + "-wal") else 0,
                os.path.getmtime(src + "-shm") if os.path.exists(src + "-shm") else 0,
            )
            dec_mt = os.path.getmtime(dec)
        except OSError:
            continue
        if src_mt <= dec_mt + 0.5:
            continue
        try:
            with open(src, "rb") as f:
                salt = f.read(16).hex()
        except OSError:
            continue
        key_hex = _WX_KEYS.get(salt)
        if not key_hex:
            continue
        ek = bytes.fromhex(key_hex)
        tmpdir = _tempfile.mkdtemp(prefix="wx4_refresh_")
        try:
            snap = _wx_snap(src, tmpdir)
            tmp_dst = dec + ".refreshing"
            _wx_decrypt_file(snap, tmp_dst, ek)
            if _wx_quick_check(tmp_dst):
                os.replace(tmp_dst, dec)
                updated.append("wx:" + os.path.relpath(dec, wx_storage))
            elif os.path.exists(tmp_dst):
                os.remove(tmp_dst)
        except Exception as e:
            print(f"[Refresh][WX] {os.path.basename(dec)} 失败: {e}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    if updated and "wx" in _SERVICES:
        try:
            _SERVICES["wx"].reload()
        except Exception:
            pass
    return updated


def _refresh_qq():
    updated = []
    if not _QQ_KEYS or not _QQ_NT_DB or not _QQ_CACHE_DIR:
        return updated
    for name, info in _QQ_KEYS.items():
        if name.startswith("_") or not isinstance(info, dict):
            continue
        src = os.path.join(_QQ_NT_DB, name)
        dec = os.path.join(
            _QQ_CACHE_DIR,
            name[:-3] + ".decrypted.db" if name.endswith(".db") else name + ".decrypted.db",
        )
        if not os.path.exists(src) or not os.path.exists(dec):
            continue
        try:
            src_mt = max(
                os.path.getmtime(src),
                os.path.getmtime(src + "-wal") if os.path.exists(src + "-wal") else 0,
                os.path.getmtime(src + "-shm") if os.path.exists(src + "-shm") else 0,
            )
            dec_mt = os.path.getmtime(dec)
        except OSError:
            continue
        if src_mt <= dec_mt + 0.5:
            continue
        ek = bytes.fromhex(info["enc_key"])
        hdr_off = int(info.get("hdr_offset", 1024))
        kdf_a = info.get("kdf_algo", "sha512")
        hmac_a = info.get("hmac_algo", "sha1")
        res_sz = int(info.get("reserve_sz", 48))
        tmpdir = _tempfile.mkdtemp(prefix="qq_refresh_")
        try:
            snap = _qq_snap(src, tmpdir)
            tmp_dst = dec + ".refreshing"
            _qq_decrypt_file(snap, tmp_dst, ek, hdr_off, kdf_a, hmac_a, res_sz)
            if _qq_quick_check(tmp_dst):
                os.replace(tmp_dst, dec)
                updated.append("qq:" + name)
            elif os.path.exists(tmp_dst):
                os.remove(tmp_dst)
        except Exception as e:
            print(f"[Refresh][QQ] {name} 失败: {e}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    if updated and "qq" in _SERVICES:
        try:
            _SERVICES["qq"].reload()
        except Exception:
            pass
    return updated


def _refresh_once(auto=True):
    updated = []
    updated.extend(_refresh_wx())
    updated.extend(_refresh_qq())
    if updated:
        _REFRESH_STATE["last_updated"] = updated
        _REFRESH_STATE["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[Refresh] 已更新 {len(updated)} 个库: {updated}")
    return updated


def _auto_refresh_loop():
    while _REFRESH_STATE["enabled"]:
        try:
            with _REFRESH_LOCK:
                _refresh_once(auto=True)
        except Exception as e:
            print(f"[Refresh] error: {e}")
        time.sleep(_REFRESH_STATE["interval"])


def get_db(source: str = ""):
    src = (source or request.args.get("source") or _DEFAULT_SOURCE).lower().strip()
    if src in _SERVICES:
        return _SERVICES[src], src
    if _DEFAULT_SOURCE in _SERVICES:
        return _SERVICES[_DEFAULT_SOURCE], _DEFAULT_SOURCE
    return None, src


@app.route("/")
def _web_index():
    return send_from_directory(WEB_DIR, "index.html")


@app.route("/web/<path:filename>")
def _web_static(filename):
    return send_from_directory(WEB_DIR, filename)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "sources": list(_SERVICES.keys()), "default": _DEFAULT_SOURCE})


@app.route("/api/v1/sources", methods=["GET"])
def handle_sources():
    items = [
        {"id": "wx", "name": "微信", "ready": "wx" in _SERVICES},
        {"id": "qq", "name": "QQ", "ready": "qq" in _SERVICES},
    ]
    return jsonify({"default": _DEFAULT_SOURCE, "sources": items})


@app.route("/api/v1/refresh", methods=["POST", "GET"])
def handle_refresh():
    with _REFRESH_LOCK:
        updated = _refresh_once(auto=False)
    return jsonify(
        {
            "updated": updated,
            "count": len(updated),
            "last_run": _REFRESH_STATE["last_run"],
        }
    )


def _parse_int(val, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _parse_time_range(time_param: str):
    """解析 time 参数：支持 '2026-01-01'（当天）或 '2026-01-01,2026-12-31'（起止区间）。"""
    if not time_param:
        return None, None
    s = time_param.strip()
    if "," in s:
        parts = s.split(",", 1)
        st = parts[0].strip() or None
        et = parts[1].strip() or None
        return st, et
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        return s, s
    return s, None


def _csv_response(rows, header, filename=None):
    output = io.StringIO()
    # 添加 UTF-8 BOM，避免 Windows Excel 直接打开中文乱码
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(header)
    for r in rows:
        writer.writerow(r)
    headers = {}
    if filename:
        headers["Content-Disposition"] = f"attachment; filename={filename}"
    return Response(output.getvalue(), mimetype="text/csv; charset=utf-8", headers=headers)


@app.route("/api/v1/chatlog", methods=["GET"])
def handle_chatlog():
    db, src = get_db()
    if db is None:
        return jsonify({"error": f"database not initialized for source={src}"}), 503

    talker = request.args.get("talker", "")
    sender = request.args.get("sender", "")
    keyword = request.args.get("keyword", "")
    time_param = request.args.get("time", "")
    start_time, end_time = _parse_time_range(time_param)
    limit = _parse_int(request.args.get("limit", 50), 50)
    offset = _parse_int(request.args.get("offset", 0), 0)
    fmt = request.args.get("format", "json").lower()

    if not talker:
        return jsonify({"error": "缺少 talker 参数：请提供会话ID（可从 /api/v1/session 获取）"}), 400

    if limit < 0:
        limit = 50
    if offset < 0:
        offset = 0

    messages, total = db.get_messages(
        talker=talker,
        start_time=start_time,
        end_time=end_time,
        sender=sender,
        keyword=keyword,
        limit=limit,
        offset=offset,
    )

    if fmt == "csv":
        safe_talker = re.sub(r"[^0-9A-Za-z_.-]", "_", talker)[:80] or "export"
        rows = [[m.time, m.sender_name, m.sender, m.talker_name, m.talker, m.content] for m in messages]
        return _csv_response(
            rows,
            ["Time", "SenderName", "Sender", "TalkerName", "Talker", "Content"],
            filename=f"chatlog_{src}_{safe_talker}.csv",
        )

    if fmt == "text":
        lines = [m.to_plain_text(show_chatroom="," in talker) for m in messages]
        return Response("\n".join(lines), mimetype="text/plain; charset=utf-8")

    return jsonify(
        {
            "source": src,
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [m.to_dict() for m in messages],
        }
    )


@app.route("/api/v1/contact", methods=["GET"])
def handle_contacts():
    db, src = get_db()
    if db is None:
        return jsonify({"error": f"database not initialized for source={src}"}), 503

    keyword = request.args.get("keyword", "")
    limit = _parse_int(request.args.get("limit", 50), 50)
    offset = _parse_int(request.args.get("offset", 0), 0)
    fmt = request.args.get("format", "json").lower()

    result = db.get_contacts(keyword=keyword, limit=limit, offset=offset)

    if fmt == "csv":
        rows = [[c.username, c.alias, c.remark, c.nick_name] for c in result.items]
        return _csv_response(rows, ["UserName", "Alias", "Remark", "NickName"])

    if fmt == "text":
        lines = [f"{c.username},{c.alias},{c.remark},{c.nick_name}" for c in result.items]
        return Response("UserName,Alias,Remark,NickName\n" + "\n".join(lines), mimetype="text/plain; charset=utf-8")

    d = result.to_dict()
    d["source"] = src
    return jsonify(d)


@app.route("/api/v1/chatroom", methods=["GET"])
def handle_chatrooms():
    db, src = get_db()
    if db is None:
        return jsonify({"error": f"database not initialized for source={src}"}), 503

    keyword = request.args.get("keyword", "")
    limit = _parse_int(request.args.get("limit", 50), 50)
    offset = _parse_int(request.args.get("offset", 0), 0)
    fmt = request.args.get("format", "json").lower()

    result = db.get_chatrooms(keyword=keyword, limit=limit, offset=offset)

    if fmt == "csv":
        rows = [[cr.name, cr.remark, cr.nick_name, cr.owner, len(cr.users)] for cr in result.items]
        return _csv_response(rows, ["Name", "Remark", "NickName", "Owner", "UserCount"])

    d = result.to_dict()
    d["source"] = src
    return jsonify(d)


@app.route("/api/v1/session", methods=["GET"])
def handle_sessions():
    db, src = get_db()
    if db is None:
        return jsonify({"error": f"database not initialized for source={src}"}), 503

    keyword = request.args.get("keyword", "")
    limit = _parse_int(request.args.get("limit", 50), 50)
    offset = _parse_int(request.args.get("offset", 0), 0)
    fmt = request.args.get("format", "json").lower()

    result = db.get_sessions(keyword=keyword, limit=limit, offset=offset)

    if fmt == "csv":
        rows = [[s.username, s.nick_name, s.content, s.time] for s in result.items]
        return _csv_response(rows, ["UserName", "NickName", "Content", "Time"])

    d = result.to_dict()
    d["source"] = src
    return jsonify(d)


@app.route("/api/v1/search", methods=["GET"])
def handle_search():
    db, src = get_db()
    if db is None:
        return jsonify({"error": f"database not initialized for source={src}"}), 503

    keyword = request.args.get("keyword", "")
    limit = _parse_int(request.args.get("limit", 50), 50)
    offset = _parse_int(request.args.get("offset", 0), 0)

    if not keyword:
        return jsonify({"error": "keyword parameter is required"}), 400

    messages, total = db.search_messages(keyword=keyword, limit=limit, offset=offset)
    return jsonify({"source": src, "total": total, "items": messages})


def _init_wechat(data_dir_arg):
    base_dir = ROOT_DIR
    kp = os.path.join(base_dir, "wx4_keys.json")
    loaded = {}
    if os.path.exists(kp):
        try:
            with open(kp, encoding="utf-8") as kf:
                loaded = json.load(kf)
        except Exception as e:
            print(f"[API][WX] load wx4_keys.json error: {e}")

    hint = data_dir_arg or loaded.get("_db_storage")
    db_storage = find_default_db_storage(hint)
    if not db_storage or not os.path.exists(db_storage):
        return False

    # 检查是否存在已解密的 .decrypted.db
    has_dec = bool(glob.glob(os.path.join(db_storage, "**", "*.decrypted.db"), recursive=True))
    if not has_dec:
        return False

    os.environ["WX_DB_STORAGE"] = os.path.abspath(db_storage)
    for _rel, info in loaded.items():
        if isinstance(info, dict) and info.get("salt"):
            _WX_KEYS[info["salt"]] = info["enc_key"]

    svc = DBService(db_storage)
    svc.init()
    _SERVICES["wx"] = svc
    print(f"[API][WX] 已就绪: {db_storage}")
    return True


def _init_qq(qq_dir_arg):
    global _QQ_KEYS, _QQ_NT_DB, _QQ_CACHE_DIR
    base_dir = ROOT_DIR
    kp = os.path.join(base_dir, "qq_keys.json")
    loaded = {}
    if os.path.exists(kp):
        try:
            with open(kp, encoding="utf-8") as kf:
                loaded = json.load(kf)
        except Exception as e:
            print(f"[API][QQ] load qq_keys.json error: {e}")

    hint = qq_dir_arg or loaded.get("_nt_db")
    nt_db = find_default_qq_nt_db(hint)
    uin = loaded.get("_uin", "")
    cache_dir = get_qq_cache_dir(uin)
    if not os.path.exists(os.path.join(cache_dir, "nt_msg.decrypted.db")):
        # 兜底：扫描 .cache/qq/*/nt_msg.decrypted.db
        found = glob.glob(os.path.join(base_dir, ".cache", "qq", "*", "nt_msg.decrypted.db"))
        if not found:
            return False
        cache_dir = os.path.dirname(found[0])
        if not uin:
            bn = os.path.basename(cache_dir)
            if bn.isdigit():
                uin = bn

    _QQ_KEYS = loaded
    _QQ_NT_DB = nt_db or ""
    _QQ_CACHE_DIR = cache_dir

    svc = QQDBService(cache_dir, self_uin=uin)
    svc.init()
    _SERVICES["qq"] = svc
    print(f"[API][QQ] 已就绪: {cache_dir} (QQ={uin or '未知'})")
    return True


def _close_all():
    for svc in list(_SERVICES.values()):
        try:
            svc.close()
        except Exception:
            pass


def main():
    global _DEFAULT_SOURCE

    import argparse

    parser = argparse.ArgumentParser(description="WeChat & QQNT Local Chat Record Read-Only API Server")
    parser.add_argument(
        "data_dir",
        nargs="?",
        default=None,
        help="Path to WeChat xwechat_files or db_storage directory (auto-detect if omitted)",
    )
    parser.add_argument("--qq-dir", default=None, help="Path to QQNT nt_db directory (auto-detect if omitted)")
    parser.add_argument(
        "--source",
        choices=("all", "wx", "qq"),
        default="all",
        help="Data sources to enable: all (default), wx, or qq",
    )
    parser.add_argument("--no-decrypt", action="store_true", help="(保留兼容参数)")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5050, help="Port to bind (default: 5050)")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--no-watch", action="store_true", help="关闭自动刷新最新消息")
    parser.add_argument("--interval", type=int, default=5, help="自动刷新间隔(秒),默认5")
    args = parser.parse_args()

    if args.source in ("all", "wx"):
        _init_wechat(args.data_dir)
    if args.source in ("all", "qq"):
        _init_qq(args.qq_dir)

    if not _SERVICES:
        print("Error: 未检测到可用的微信或 QQ 解密数据库。请先运行提钥与解密脚本，或使用 start.ps1 一键启动。")
        sys.exit(1)

    if args.source in _SERVICES:
        _DEFAULT_SOURCE = args.source
    elif "wx" in _SERVICES:
        _DEFAULT_SOURCE = "wx"
    else:
        _DEFAULT_SOURCE = next(iter(_SERVICES.keys()))

    atexit.register(_close_all)

    if not args.no_watch:
        _REFRESH_STATE["enabled"] = True
        _REFRESH_STATE["interval"] = args.interval
        threading.Thread(target=_auto_refresh_loop, daemon=True).start()
        print(f"[API] 自动刷新已开启（每 {args.interval}s 检查一次；POST /api/v1/refresh 可手动刷新）")

    print(f"\n[API] 已启用数据源: {list(_SERVICES.keys())} (默认: {_DEFAULT_SOURCE})")
    print(f"[API] Starting server on http://{args.host}:{args.port}")
    print("\nAPI Endpoints:")
    print("  GET /health                                        - Health check")
    print("  GET /api/v1/sources                                - Available sources (wx / qq)")
    print("  GET /api/v1/session?source=wx|qq&keyword=<name>    - Query sessions")
    print("  GET /api/v1/contact?source=wx|qq&keyword=<name>    - Query contacts")
    print("  GET /api/v1/chatroom?source=wx|qq&keyword=<name>   - Query chat rooms")
    print("  GET /api/v1/chatlog?source=wx|qq&talker=<id>       - Query / export messages")
    print("  GET /api/v1/search?source=wx|qq&keyword=<text>     - Full-text search")

    try:
        app.run(host=args.host, port=args.port, debug=args.debug)
    finally:
        _close_all()


if __name__ == "__main__":
    main()
