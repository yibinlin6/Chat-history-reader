# -*- coding: utf-8 -*-
"""QQNT 9.9.x 本地解密数据库只读查询服务（接口与 db_service.DBService 保持一致）。"""
import json
import os
import re
import shutil
import sqlite3
import tempfile
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from models import (
    ChatRoom,
    ChatRoomList,
    ChatRoomUser,
    Contact,
    ContactList,
    MSG_TYPE_SYSTEM,
    MSG_TYPE_TEXT,
    Message,
    Session,
    SessionList,
)


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        result |= (b & 0x7F) << shift
        pos += 1
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            break
    return result, pos


def parse_pb_repeated(data: bytes) -> List[Tuple[int, int, object]]:
    """解析 protobuf 字节流，保留重复字段顺序，返回 [(field_num, wire_type, value), ...]。"""
    if not data or not isinstance(data, (bytes, bytearray)):
        return []
    out: List[Tuple[int, int, object]] = []
    pos = 0
    n = len(data)
    while pos < n:
        tag, pos = _read_varint(data, pos)
        if tag == 0:
            break
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = _read_varint(data, pos)
            out.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > n:
                break
            out.append((field_num, wire_type, data[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            ln, pos = _read_varint(data, pos)
            if ln < 0 or pos + ln > n:
                break
            out.append((field_num, wire_type, data[pos : pos + ln]))
            pos += ln
        elif wire_type == 5:
            if pos + 4 > n:
                break
            out.append((field_num, wire_type, data[pos : pos + 4]))
            pos += 4
        else:
            break
    return out


def _pb_dict(fields: List[Tuple[int, int, object]]) -> Dict[int, object]:
    d: Dict[int, object] = {}
    for fn, _wt, val in fields:
        if fn not in d:
            d[fn] = val
    return d


def _bytes_to_str(val) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, (bytes, bytearray)):
        try:
            return val.decode("utf-8")
        except UnicodeDecodeError:
            return val.decode("utf-8", errors="ignore")
    return str(val)


def _extract_readable_strings(data: bytes, depth: int = 0) -> List[str]:
    """从灰条/系统提示等复杂嵌套 protobuf 中提取可读中文/文本片段。"""
    if not data or depth > 3:
        return []
    out: List[str] = []
    fields = parse_pb_repeated(data)
    if not fields:
        return []
    for _fn, wt, val in fields:
        if wt != 2 or not isinstance(val, (bytes, bytearray)) or not val:
            continue
        # 先判断是否是纯可读 UTF-8 文本
        try:
            s = val.decode("utf-8")
            printable = sum(1 for ch in s if ch.isprintable() or ch in "\n\t")
            if len(s) >= 1 and printable == len(s) and not s.startswith("u_") and not re.fullmatch(r"[0-9a-fA-F]{16,}", s):
                # 排除看起来像内部协议/路径的短噪声
                if not re.fullmatch(r"[\x00-\x1f]+", s):
                    out.append(s)
                    continue
        except UnicodeDecodeError:
            pass
        # 否则尝试递归展开嵌套 protobuf
        nested = _extract_readable_strings(val, depth + 1)
        out.extend(nested)
    return out


def _parse_ark_json(raw: str) -> Tuple[str, Dict[str, str]]:
    """解析 QQ Ark JSON 卡片消息。"""
    extra: Dict[str, str] = {}
    try:
        obj = json.loads(raw)
    except Exception:
        return "[share|卡片消息]", extra
    if not isinstance(obj, dict):
        return "[share|卡片消息]", extra
    prompt = str(obj.get("prompt") or "").strip()
    meta = obj.get("meta")
    title = ""
    desc = ""
    url = ""
    if isinstance(meta, dict):
        for _k, v in meta.items():
            if isinstance(v, dict):
                title = title or str(v.get("title") or v.get("tag") or "").strip()
                desc = desc or str(v.get("desc") or "").strip()
                url = url or str(v.get("jumpUrl") or v.get("qqdocurl") or v.get("url") or "").strip()
    label = title or prompt or desc or "卡片消息"
    if title and desc and desc != title:
        label = f"{title} - {desc[:60]}"
    if url:
        extra["url"] = url
    if title:
        extra["title"] = title
    return f"[share|{label[:160]}]", extra


def parse_qq_elements(blob: bytes) -> Tuple[str, int, Dict[str, object]]:
    """解析 QQNT 消息 [40800] protobuf，返回 (展示正文, 兼容消息类型, contents附加字段)。"""
    if not blob:
        return "", MSG_TYPE_TEXT, {}
    top = parse_pb_repeated(blob)
    if not top:
        return "", MSG_TYPE_TEXT, {}

    elem_blobs: List[bytes] = [val for fn, wt, val in top if fn == 40800 and wt == 2 and isinstance(val, (bytes, bytearray))]
    if not elem_blobs:
        # 兼容单元素直接编码
        elem_blobs = [blob]

    parts: List[str] = []
    contents: Dict[str, object] = {}
    is_system_only = True
    has_any = False

    for eb in elem_blobs:
        fields = parse_pb_repeated(eb)
        if not fields:
            continue
        fd = _pb_dict(fields)
        etype = fd.get(45002, 0)
        has_any = True

        if etype == 1:  # TextElement
            is_system_only = False
            txt = _bytes_to_str(fd.get(45101, b""))
            if txt:
                parts.append(txt)
        elif etype == 2:  # PicElement
            is_system_only = False
            fname = _bytes_to_str(fd.get(45402, b""))
            md5 = _bytes_to_str(fd.get(45424, b""))
            if fname:
                contents["file"] = fname
            if md5:
                contents["md5"] = md5
            parts.append("[image]")
        elif etype == 3:  # FileElement
            is_system_only = False
            fname = _bytes_to_str(fd.get(45402, b"")) or _bytes_to_str(fd.get(45401, b""))
            if fname:
                contents["title"] = fname
            parts.append(f"[file|{fname}]" if fname else "[file]")
        elif etype == 4:  # PttElement (voice)
            is_system_only = False
            parts.append("[voice]")
        elif etype == 5:  # VideoElement
            is_system_only = False
            parts.append("[video]")
        elif etype == 6:  # FaceElement (QQ emoji)
            is_system_only = False
            ftxt = _bytes_to_str(fd.get(47602, b"")).strip()
            fid = fd.get(47601, "")
            if ftxt:
                ftxt = ftxt.lstrip("/")
                parts.append(f"[{ftxt}]")
            else:
                parts.append(f"[表情{fid}]")
        elif etype == 7:  # ReplyElement
            is_system_only = False
            reply_uin = fd.get(47403)
            reply_txt = _bytes_to_str(fd.get(47423, b"")).strip()
            if reply_txt and not re.fullmatch(r"[0-9a-fA-F]{16,}", reply_txt):
                contents["refer"] = reply_txt
            elif reply_uin:
                contents["reply_uin"] = str(reply_uin)
        elif etype == 8:  # GrayTipElement (系统/灰条提示)
            tip_texts = []
            for k in (47502, 47705, 47713, 47714):
                v = fd.get(k)
                if isinstance(v, (bytes, bytearray)):
                    s = _bytes_to_str(v).strip()
                    if s and not s.startswith("u_") and not re.fullmatch(r"[0-9a-fA-F]{16,}", s):
                        tip_texts.append(s)
            if not tip_texts:
                # 尝试提取嵌套可读文本
                cand = _extract_readable_strings(eb)
                tip_texts = [t.strip() for t in cand if len(t.strip()) >= 2 and not t.strip().startswith("http")][:4]
            tip = " ".join(dict.fromkeys(tip_texts)).strip()
            # 清理常见 XML 标签
            if "<" in tip and ">" in tip:
                tip = re.sub(r"<[^>]+>", "", tip).strip()
            parts.append(tip or "[系统提示]")
        elif etype == 9:  # WalletElement
            is_system_only = False
            parts.append("[red_envelope]")
        elif etype == 10:  # ArkElement
            is_system_only = False
            raw_json = _bytes_to_str(fd.get(47901, b""))
            label, extra = _parse_ark_json(raw_json)
            contents.update(extra)
            parts.append(label)
        elif etype == 11:  # MarketFaceElement (表情包)
            is_system_only = False
            mname = _bytes_to_str(fd.get(45602, b"")).strip()
            parts.append(f"[animation|{mname}]" if mname else "[animation]")
        elif etype == 14:  # MarkdownElement
            is_system_only = False
            md = _bytes_to_str(fd.get(45101, b"")) or " ".join(_extract_readable_strings(eb)[:3])
            parts.append(md or "[markdown]")
        elif etype == 16:  # MultiForwardMsgElement
            is_system_only = False
            parts.append("[merge_forward]")
        else:
            is_system_only = False
            txts = _extract_readable_strings(eb)
            if txts:
                parts.append(" ".join(txts[:2])[:120])
            else:
                parts.append(f"[elem_{etype}]")

    text = "".join(parts).strip()
    if not text and "reply_uin" in contents:
        text = "[quote]"
    msg_type = MSG_TYPE_SYSTEM if (has_any and is_system_only) else MSG_TYPE_TEXT
    return text, msg_type, contents


def parse_qq_abstract(blob: bytes) -> str:
    """解析 recent_contact_v3_table.[40051] 的最近消息摘要。"""
    if not blob:
        return ""
    top = parse_pb_repeated(blob)
    segs: List[str] = []
    for fn, wt, val in top:
        if wt != 2 or not isinstance(val, (bytes, bytearray)):
            continue
        if fn == 40051:
            inner = parse_pb_repeated(val)
            for _ifn, iwt, ival in inner:
                if iwt == 2 and isinstance(ival, (bytes, bytearray)):
                    s = _bytes_to_str(ival).strip()
                    if s and all(c.isprintable() or c in "\n\t" for c in s):
                        if not s.startswith("u_") and not re.fullmatch(r"[0-9a-fA-F]{16,}", s):
                            segs.append(s)
        else:
            s = _bytes_to_str(val).strip()
            if s and all(c.isprintable() or c in "\n\t" for c in s):
                segs.append(s)
    return "".join(segs).strip()[:120]


class QQDBService:
    """QQNT 本地解密库只读服务，对外方法签名与 DBService 完全对齐。"""

    def __init__(self, cache_dir: str, self_uin: str = ""):
        self.data_dir = os.path.abspath(cache_dir)
        self._temp_dir = tempfile.mkdtemp(prefix="qq_api_")
        self._msg_db: Optional[str] = None
        self._group_db: Optional[str] = None
        self._profile_db: Optional[str] = None
        self._snap_files: Dict[str, Tuple[tuple, str]] = {}
        self._snap_seq = 0
        self._self_uin = str(self_uin or "")
        self._self_uid = ""
        self._profile_by_uid: Dict[str, Contact] = {}
        self._profile_by_uin: Dict[str, Contact] = {}
        self._buddy_uids: List[str] = []
        self._chatroom_cache: Dict[str, ChatRoom] = {}  # key = "<groupCode>@qqgroup"
        self._initialized = False

    def init(self):
        self._discover_dbs()
        self._load_profiles()
        self._load_chatrooms()
        self._initialized = True
        print(
            f"[QQDBService] self_uin={self._self_uin or '(未知)'}, "
            f"buddies={len(self._buddy_uids)}, profiles={len(self._profile_by_uid)}, "
            f"groups={len(self._chatroom_cache)}"
        )

    def _discover_dbs(self):
        if not os.path.isdir(self.data_dir):
            return
        for fn in os.listdir(self.data_dir):
            p = os.path.join(self.data_dir, fn)
            if not os.path.isfile(p):
                continue
            if fn == "nt_msg.decrypted.db":
                self._msg_db = p
            elif fn == "group_info.decrypted.db":
                self._group_db = p
            elif fn == "profile_info.decrypted.db":
                self._profile_db = p
        print(f"[QQDBService] msg_db: {self._msg_db}")
        print(f"[QQDBService] group_db: {self._group_db}")
        print(f"[QQDBService] profile_db: {self._profile_db}")

    def _file_ver(self, path: str):
        try:
            return (os.path.getmtime(path), os.path.getsize(path))
        except OSError:
            return (0, 0)

    def _open_db(self, path: str) -> sqlite3.Connection:
        ver = self._file_ver(path)
        entry = self._snap_files.get(path)
        if entry is None or entry[0] != ver:
            self._snap_seq += 1
            new_temp = os.path.join(self._temp_dir, f"{os.path.basename(path)}.{self._snap_seq}.db")
            shutil.copy2(path, new_temp)
            old_temp = entry[1] if entry else None
            self._snap_files[path] = (ver, new_temp)
            if old_temp and os.path.exists(old_temp):
                try:
                    os.remove(old_temp)
                except OSError:
                    pass
        temp_path = self._snap_files[path][1]
        conn = sqlite3.connect(temp_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def reload(self):
        self._discover_dbs()
        self._profile_by_uid = {}
        self._profile_by_uin = {}
        self._buddy_uids = []
        self._chatroom_cache = {}
        try:
            self._load_profiles()
            self._load_chatrooms()
        except Exception as e:
            print(f"[QQDBService] reload error: {e}")

    def _load_profiles(self):
        if not self._profile_db or not os.path.exists(self._profile_db):
            return
        conn = None
        try:
            conn = self._open_db(self._profile_db)
            cur = conn.cursor()
            buddy_set = set()
            try:
                for row in cur.execute("SELECT [1000], [1001], [1002] FROM buddy_list"):
                    uid = str(row[0] or "")
                    qid = str(row[1] or "")
                    uin = str(row[2] or "") if row[2] else ""
                    if uid:
                        buddy_set.add(uid)
                        self._buddy_uids.append(uid)
                        c = Contact(username=uid, alias=uin or qid, remark="", nick_name="", is_friend=True)
                        self._profile_by_uid[uid] = c
                        if uin:
                            self._profile_by_uin[uin] = c
            except sqlite3.Error:
                pass

            try:
                for row in cur.execute("SELECT [1000], [1001], [1002], [20002], [20009] FROM profile_info_v6"):
                    uid = str(row[0] or "")
                    qid = str(row[1] or "")
                    uin = str(row[2] or "") if row[2] else ""
                    nick = str(row[3] or "")
                    remark = str(row[4] or "")
                    if not uid and not uin:
                        continue
                    c = Contact(
                        username=uid or uin,
                        alias=uin or qid,
                        remark=remark,
                        nick_name=nick,
                        is_friend=uid in buddy_set,
                    )
                    if uid:
                        self._profile_by_uid[uid] = c
                    if uin:
                        self._profile_by_uin[uin] = c
                    if self._self_uin and uin == self._self_uin and uid:
                        self._self_uid = uid
            except sqlite3.Error as e:
                print(f"[QQDBService] profile_info_v6 error: {e}")
        finally:
            if conn is not None:
                conn.close()

    def _load_chatrooms(self):
        if not self._group_db or not os.path.exists(self._group_db):
            return
        conn = None
        try:
            conn = self._open_db(self._group_db)
            cur = conn.cursor()
            owners: Dict[str, str] = {}
            try:
                for row in cur.execute("SELECT [60001], [60002] FROM group_detail_info_ver1"):
                    if row[0] is not None:
                        owners[str(row[0])] = str(row[1] or "")
            except sqlite3.Error:
                pass

            groups: Dict[str, ChatRoom] = {}
            try:
                for row in cur.execute("SELECT [60001], [60007] FROM group_list"):
                    if row[0] is None:
                        continue
                    gcode = str(row[0])
                    gname = str(row[1] or "")
                    key = f"{gcode}@qqgroup"
                    groups[gcode] = ChatRoom(
                        name=key,
                        owner=owners.get(gcode, ""),
                        nick_name=gname,
                        remark="",
                        users=[],
                        user2display_name={},
                    )
            except sqlite3.Error as e:
                print(f"[QQDBService] group_list error: {e}")

            try:
                for row in cur.execute("SELECT [60001], [1000], [1002], [20002], [64003] FROM group_member3"):
                    if row[0] is None:
                        continue
                    gcode = str(row[0])
                    uid = str(row[1] or "")
                    uin = str(row[2] or "") if row[2] else ""
                    nick = str(row[3] or "")
                    card = str(row[4] or "")
                    disp = card or nick or uin or uid
                    cr = groups.get(gcode)
                    if cr is None:
                        cr = ChatRoom(name=f"{gcode}@qqgroup", owner=owners.get(gcode, ""), nick_name=gcode)
                        groups[gcode] = cr
                    cr.users.append(ChatRoomUser(username=uin or uid, display_name=disp))
                    if uid and disp:
                        cr.user2display_name[uid] = disp
                    if uin and disp:
                        cr.user2display_name[uin] = disp
            except sqlite3.Error as e:
                print(f"[QQDBService] group_member3 error: {e}")

            for gcode, cr in groups.items():
                self._chatroom_cache[cr.name] = cr
        finally:
            if conn is not None:
                conn.close()

    def _resolve_contact_name(self, uid: str = "", uin: str = "", fallback: str = "") -> str:
        c = self._profile_by_uid.get(uid) if uid else None
        if c is None and uin:
            c = self._profile_by_uin.get(uin)
        if c:
            name = c.display_name()
            if name and name != uid:
                return name
        return fallback or uin or uid

    def get_contacts(self, keyword: str = "", limit: int = 50, offset: int = 0) -> ContactList:
        # 无关键词时优先展示好友列表；输入关键词时扩展到全部资料缓存（便于搜群友/非好友）
        if keyword:
            pool = list(self._profile_by_uid.values())
            kw = keyword.lower()
            contacts = [
                c
                for c in pool
                if kw in c.username.lower()
                or kw in (c.alias or "").lower()
                or kw in (c.remark or "").lower()
                or kw in (c.nick_name or "").lower()
            ]
            # 好友排前面
            contacts.sort(key=lambda c: (not c.is_friend, c.display_name().lower()))
        else:
            contacts = [self._profile_by_uid[u] for u in self._buddy_uids if u in self._profile_by_uid]
            if not contacts:
                contacts = list(self._profile_by_uid.values())
            contacts.sort(key=lambda c: c.display_name().lower())

        total = len(contacts)
        if limit > 0:
            contacts = contacts[offset : offset + limit]
        return ContactList(items=contacts, total=total)

    def get_chatrooms(self, keyword: str = "", limit: int = 50, offset: int = 0) -> ChatRoomList:
        chatrooms = list(self._chatroom_cache.values())
        if keyword:
            kw = keyword.lower()
            chatrooms = [
                cr
                for cr in chatrooms
                if kw in cr.name.lower()
                or kw in (cr.remark or "").lower()
                or kw in (cr.nick_name or "").lower()
            ]
        chatrooms.sort(key=lambda cr: cr.display_name().lower())
        total = len(chatrooms)
        if limit > 0:
            chatrooms = chatrooms[offset : offset + limit]
        return ChatRoomList(items=chatrooms, total=total)

    def get_sessions(self, keyword: str = "", limit: int = 50, offset: int = 0) -> SessionList:
        if not self._msg_db or not os.path.exists(self._msg_db):
            return SessionList()
        conn = None
        try:
            conn = self._open_db(self._msg_db)
            cur = conn.cursor()
            seen = set()
            sessions: List[Session] = []
            kw = keyword.lower().strip() if keyword else ""

            try:
                rows = cur.execute(
                    "SELECT [40010], [40021], [40030], [40050], [40094], [40093], [40090], [40051] "
                    "FROM recent_contact_v3_table ORDER BY [40050] DESC"
                ).fetchall()
            except sqlite3.Error:
                rows = []

            for row in rows:
                chat_type = row[0] or 0
                peer_uid = str(row[1] or "").strip()
                peer_uin = str(row[2] or "").strip() if row[2] else ""
                ts = row[3] or 0
                peer_name = str(row[4] or "").strip()
                send_nick = str(row[5] or "").strip()
                send_remark = str(row[6] or "").strip()
                abstract_blob = row[7]

                if chat_type == 2:  # 群聊
                    gcode = peer_uid or peer_uin
                    if not gcode:
                        continue
                    talker = f"{gcode}@qqgroup"
                    cr = self._chatroom_cache.get(talker)
                    title = (cr.display_name() if cr and cr.display_name() != talker else "") or peer_name or f"群 {gcode}"
                elif chat_type in (1, 100, 103):  # 私聊 / 临时 / 系统通知
                    talker = peer_uid or (f"uin:{peer_uin}" if peer_uin else "")
                    if not talker:
                        continue
                    title = self._resolve_contact_name(peer_uid, peer_uin, fallback=peer_name or send_remark or send_nick)
                else:
                    continue

                if talker in seen:
                    continue
                seen.add(talker)

                summary = parse_qq_abstract(abstract_blob) if isinstance(abstract_blob, (bytes, bytearray)) else ""
                time_str = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

                if kw:
                    if (
                        kw not in talker.lower()
                        and kw not in peer_uin.lower()
                        and kw not in title.lower()
                        and kw not in summary.lower()
                    ):
                        continue

                sessions.append(Session(username=talker, nick_name=title, content=summary, time=time_str))

            # 补充存在于消息表但未出现在 recent_contact_v3_table 中的历史会话
            for tbl, is_group in (("group_msg_table", True), ("c2c_msg_table", False)):
                try:
                    agg = cur.execute(
                        f"SELECT [40021], MAX([40030]), MAX([40050]) FROM {tbl} "
                        "WHERE [40021] IS NOT NULL AND [40021] != '' GROUP BY [40021] ORDER BY MAX([40050]) DESC"
                    ).fetchall()
                except sqlite3.Error:
                    continue
                for r in agg:
                    puid = str(r[0] or "").strip()
                    puin = str(r[1] or "").strip() if r[1] else ""
                    ts = r[2] or 0
                    if not puid:
                        continue
                    talker = f"{puid}@qqgroup" if is_group else puid
                    if talker in seen:
                        continue
                    seen.add(talker)
                    if is_group:
                        cr = self._chatroom_cache.get(talker)
                        title = (cr.display_name() if cr and cr.display_name() != talker else "") or f"群 {puid}"
                    else:
                        title = self._resolve_contact_name(puid, puin)
                    time_str = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
                    if kw and kw not in talker.lower() and kw not in puin.lower() and kw not in title.lower():
                        continue
                    sessions.append(Session(username=talker, nick_name=title, content="", time=time_str))

            sessions.sort(key=lambda s: s.time, reverse=True)
            total = len(sessions)
            if limit > 0:
                sessions = sessions[offset : offset + limit]
            elif offset > 0:
                sessions = sessions[offset:]
            return SessionList(items=sessions, total=total)
        except Exception as e:
            print(f"[QQDBService] get_sessions error: {e}")
            return SessionList()
        finally:
            if conn is not None:
                conn.close()

    def _parse_time(self, time_str: str, end: bool = False) -> int:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(time_str, fmt)
                if end and fmt == "%Y-%m-%d":
                    dt = dt.replace(hour=23, minute=59, second=59)
                return int(dt.timestamp())
            except ValueError:
                continue
        try:
            return int(time_str)
        except ValueError:
            return 0 if not end else 9999999999

    def get_messages(
        self,
        talker: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        sender: str = "",
        keyword: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Message], int]:
        if not talker or not self._msg_db or not os.path.exists(self._msg_db):
            return [], 0

        talkers = [t.strip() for t in talker.split(",") if t.strip()]
        senders = [s.strip() for s in sender.split(",") if s.strip()] if sender else []
        start_ts = self._parse_time(start_time) if start_time else 0
        end_ts = self._parse_time(end_time, end=True) if end_time else 9999999999

        conn = self._open_db(self._msg_db)
        all_messages: List[Message] = []
        try:
            cur = conn.cursor()
            for tk in talkers:
                is_group = tk.endswith("@qqgroup")
                if is_group:
                    gcode = tk[:-8]
                    cr = self._chatroom_cache.get(tk)
                    talker_name = cr.display_name() if cr else f"群 {gcode}"
                    params: tuple = (gcode, int(gcode) if gcode.isdigit() else -1, start_ts, end_ts)
                    sql = (
                        "SELECT [40001], [40003], [40011], [40013], [40020], [40033], [40050], [40090], [40093], [40800] "
                        "FROM group_msg_table "
                        "WHERE ([40021] = ? OR [40027] = ?) AND [40050] >= ? AND [40050] <= ? "
                        "ORDER BY [40050] ASC, [40003] ASC, [40001] ASC"
                    )
                    rows = cur.execute(sql, params).fetchall()
                else:
                    cr = None
                    if tk.startswith("uin:"):
                        peer_uin = tk[4:]
                        peer_uid = ""
                        c = self._profile_by_uin.get(peer_uin)
                        if c and c.username.startswith("u_"):
                            peer_uid = c.username
                    else:
                        peer_uid = tk
                        c = self._profile_by_uid.get(peer_uid)
                        peer_uin = c.alias if (c and c.alias.isdigit()) else (tk if tk.isdigit() else "")
                    talker_name = self._resolve_contact_name(peer_uid, peer_uin)

                    rows = []
                    for tbl in ("c2c_msg_table", "c2c_temp_msg_table", "ai_assistant_msg_table"):
                        try:
                            if peer_uid and peer_uin.isdigit():
                                q = (
                                    f"SELECT [40001], [40003], [40011], [40013], [40020], [40033], [40050], [40090], [40093], [40800] "
                                    f"FROM {tbl} WHERE ([40021] = ? OR [40030] = ?) AND [40050] >= ? AND [40050] <= ? "
                                    "ORDER BY [40050] ASC, [40003] ASC, [40001] ASC"
                                )
                                rows.extend(cur.execute(q, (peer_uid, int(peer_uin), start_ts, end_ts)).fetchall())
                            elif peer_uid:
                                q = (
                                    f"SELECT [40001], [40003], [40011], [40013], [40020], [40033], [40050], [40090], [40093], [40800] "
                                    f"FROM {tbl} WHERE [40021] = ? AND [40050] >= ? AND [40050] <= ? "
                                    "ORDER BY [40050] ASC, [40003] ASC, [40001] ASC"
                                )
                                rows.extend(cur.execute(q, (peer_uid, start_ts, end_ts)).fetchall())
                            elif peer_uin.isdigit():
                                q = (
                                    f"SELECT [40001], [40003], [40011], [40013], [40020], [40033], [40050], [40090], [40093], [40800] "
                                    f"FROM {tbl} WHERE [40030] = ? AND [40050] >= ? AND [40050] <= ? "
                                    "ORDER BY [40050] ASC, [40003] ASC, [40001] ASC"
                                )
                                rows.extend(cur.execute(q, (int(peer_uin), start_ts, end_ts)).fetchall())
                        except sqlite3.Error:
                            continue

                for row in rows:
                    msg_id = row[0] or 0
                    msg_seq = row[1] or 0
                    msg_type_raw = row[2] or 0
                    send_type = row[3] if row[3] is not None else 0
                    sender_uid = str(row[4] or "")
                    sender_uin = str(row[5] or "") if row[5] else ""
                    ts = row[6] or 0
                    send_remark = str(row[7] or "").strip()
                    send_nick = str(row[8] or "").strip()
                    blob = row[9]
                    if not blob and msg_type_raw == 1:
                        # QQNT 空占位/已撤回空记录，跳过
                        continue

                    content, mtype, contents = parse_qq_elements(blob)
                    if msg_type_raw == 5:
                        mtype = MSG_TYPE_SYSTEM

                    is_self = (
                        send_type in (1, 2)
                        or (bool(self._self_uin) and sender_uin == self._self_uin)
                        or (bool(self._self_uid) and sender_uid == self._self_uid)
                    )

                    sender_id = sender_uin or sender_uid
                    if mtype == MSG_TYPE_SYSTEM:
                        sender_id = "system"
                        sender_name = ""
                        is_self = False
                    elif is_self:
                        sender_name = "me"
                    else:
                        sender_name = ""
                        if cr:
                            sender_name = cr.user2display_name.get(sender_uid) or cr.user2display_name.get(sender_uin) or ""
                        if not sender_name:
                            sender_name = send_remark or send_nick or self._resolve_contact_name(sender_uid, sender_uin)

                    if senders and sender_id not in senders and sender_uid not in senders and sender_name not in senders:
                        continue
                    if keyword and keyword.lower() not in content.lower():
                        continue

                    all_messages.append(
                        Message(
                            seq=ts * 1000000 + (msg_seq % 1000000) if ts else msg_id,
                            time=datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
                            talker=tk,
                            talker_name=talker_name,
                            is_chatroom=is_group,
                            sender=sender_id,
                            sender_name=sender_name,
                            is_self=is_self,
                            type=mtype,
                            content=content,
                            contents=contents,
                        )
                    )
        finally:
            conn.close()

        all_messages.sort(key=lambda m: (m.time, m.seq))
        total = len(all_messages)
        if limit > 0:
            all_messages = all_messages[offset : offset + limit]
        return all_messages, total

    def search_messages(self, keyword: str, limit: int = 50, offset: int = 0) -> Tuple[List[dict], int]:
        if not keyword or not self._msg_db or not os.path.exists(self._msg_db):
            return [], 0
        kw_lower = keyword.lower()
        kw_bytes = keyword.encode("utf-8")
        results: List[dict] = []
        conn = self._open_db(self._msg_db)
        try:
            cur = conn.cursor()
            for tbl, is_group in (("c2c_msg_table", False), ("group_msg_table", True)):
                try:
                    # 先用二进制 INSTR 粗筛 UTF-8 字节（ASCII 大小写不敏感时再扫描），极大提速
                    is_ascii = all(ord(c) < 128 for c in keyword)
                    if not is_ascii:
                        sql = (
                            f"SELECT [40001], [40003], [40011], [40020], [40021], [40033], [40050], [40090], [40093], [40800] "
                            f"FROM {tbl} WHERE [40800] IS NOT NULL AND instr([40800], ?) > 0 "
                            "ORDER BY [40050] DESC LIMIT ?"
                        )
                        rows = cur.execute(sql, (kw_bytes, max(limit * 4, 400))).fetchall()
                    else:
                        sql = (
                            f"SELECT [40001], [40003], [40011], [40020], [40021], [40033], [40050], [40090], [40093], [40800] "
                            f"FROM {tbl} WHERE [40800] IS NOT NULL ORDER BY [40050] DESC"
                        )
                        rows = cur.execute(sql).fetchall()
                except sqlite3.Error:
                    continue

                for row in rows:
                    blob = row[9]
                    if not isinstance(blob, (bytes, bytearray)):
                        continue
                    content, mtype, _ = parse_qq_elements(blob)
                    if kw_lower not in content.lower():
                        continue
                    sender_uid = str(row[3] or "")
                    peer_uid = str(row[4] or "")
                    sender_uin = str(row[5] or "") if row[5] else ""
                    ts = row[6] or 0
                    send_remark = str(row[7] or "").strip()
                    send_nick = str(row[8] or "").strip()
                    talker = f"{peer_uid}@qqgroup" if is_group else peer_uid
                    if is_group:
                        cr = self._chatroom_cache.get(talker)
                        talker_name = cr.display_name() if cr else f"群 {peer_uid}"
                        sname = (cr.user2display_name.get(sender_uid) or cr.user2display_name.get(sender_uin)) if cr else ""
                    else:
                        talker_name = self._resolve_contact_name(peer_uid)
                        sname = ""
                    sname = sname or send_remark or send_nick or self._resolve_contact_name(sender_uid, sender_uin)
                    results.append(
                        {
                            "seq": row[0],
                            "server_id": row[1],
                            "type": mtype,
                            "sender_id": sender_uin or sender_uid,
                            "sender_name": f"{sname} @ {talker_name}" if is_group else sname,
                            "talker": talker,
                            "talker_name": talker_name,
                            "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
                            "content": content[:500],
                        }
                    )
                    if is_ascii and len(results) >= max(limit * 4, 400):
                        break
        finally:
            conn.close()

        results.sort(key=lambda m: m.get("time", ""), reverse=True)
        total = len(results)
        return results[offset : offset + limit], total

    def close(self):
        try:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
        except Exception:
            pass
