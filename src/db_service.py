import sqlite3
import hashlib
import os
import re
import shutil
import tempfile
import zstandard
from datetime import datetime
from typing import Optional, List, Tuple

from models import (
    Message, Contact, ContactList, ChatRoom, ChatRoomList,
    ChatRoomUser, Session, SessionList, talker_to_table_name,
)


def decompress_zstd(data: bytes) -> bytes:
    if not data or len(data) < 4:
        return data
    if data[:4] == b'\x28\xb5\x2f\xfd':
        dctx = zstandard.ZstdDecompressor()
        return dctx.decompress(data, max_output_size=100 * 1024 * 1024)
    return data


def safe_decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if isinstance(data, bytes):
        decompressed = decompress_zstd(data)
        try:
            return decompressed.decode("utf-8")
        except UnicodeDecodeError:
            try:
                return decompressed.decode("gbk")
            except UnicodeDecodeError:
                return decompressed.hex()
    return str(data)


def read_varint(buf, pos):
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        result |= (b & 0x7F) << shift
        pos += 1
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def parse_protobuf(data: bytes) -> dict:
    fields = {}
    pos = 0
    while pos < len(data):
        try:
            tag, pos = read_varint(data, pos)
        except Exception:
            break
        field_number = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            value, pos = read_varint(data, pos)
            fields[field_number] = value
        elif wire_type == 1:
            value = data[pos:pos + 8]
            pos += 8
            fields[field_number] = value
        elif wire_type == 2:
            length, pos = read_varint(data, pos)
            value = data[pos:pos + length]
            pos += length
            fields[field_number] = value
        elif wire_type == 5:
            value = data[pos:pos + 4]
            pos += 4
            fields[field_number] = value
        else:
            break
    return fields


def parse_room_data(ext_buffer: bytes) -> List[ChatRoomUser]:
    users = []
    try:
        fields = parse_protobuf(ext_buffer)
        for field_num, value in fields.items():
            if isinstance(value, bytes):
                inner = parse_protobuf(value)
                username = ""
                display_name = ""
                avatar = ""
                for k, v in inner.items():
                    if isinstance(v, bytes):
                        try:
                            v = v.decode("utf-8")
                        except UnicodeDecodeError:
                            v = v.hex()
                    if k == 1:
                        username = str(v)
                    elif k == 2:
                        display_name = str(v)
                    elif k == 3:
                        avatar = str(v)
                if username:
                    users.append(ChatRoomUser(username=username, display_name=display_name, avatar=avatar))
    except Exception:
        pass
    return users


class DBService:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self._temp_dir = tempfile.mkdtemp(prefix="weixin_api_")
        self._db_cache = {}
        self._contact_db = None
        self._session_db = None
        self._media_db = None
        self._message_dbs = []
        self._name2id_cache = {}
        self._contact_cache = {}
        self._chatroom_cache = {}
        self._snap_files = {}   # path -> (ver, temp_path)
        self._snap_seq = 0
        self._self_wxid = ""    # 本账号 wxid，用于判断消息是否本人所发
        self._initialized = False

    def init(self):
        self._discover_dbs()
        self._load_name2id()
        self._load_contacts()
        self._load_chatrooms()
        self._self_wxid = self._detect_self_wxid()
        print(f"[DBService] self_wxid: {self._self_wxid or '(未知)'}")
        self._initialized = True

    def _detect_self_wxid(self) -> str:
        """推断本账号 wxid。目录形如 .../xwechat_files/<wxid>_<suffix>/db_storage，
        取父目录名去掉末尾 _<suffix>。"""
        parent = os.path.basename(os.path.dirname(os.path.abspath(self.data_dir)))
        m = re.match(r"^(wxid_[0-9A-Za-z]+)_[0-9A-Za-z]+$", parent)
        if m:
            return m.group(1)
        if parent.startswith("wxid_") and "_" in parent[5:]:
            return parent.rsplit("_", 1)[0]
        return ""

    def _discover_dbs(self):
        self._message_dbs = []
        for root, dirs, files in os.walk(self.data_dir):
            for f in files:
                path = os.path.join(root, f)
                if f == "contact.decrypted.db" or f == "contact.db":
                    if f.endswith(".decrypted.db"):
                        self._contact_db = path
                elif f == "session.decrypted.db" or f == "session.db":
                    if f.endswith(".decrypted.db"):
                        self._session_db = path
                elif (
                    f.startswith("message_")
                    and f.endswith(".decrypted.db")
                    and not f.startswith("message_fts")
                    and not f.startswith("message_resource")
                ):
                    self._message_dbs.append(path)
                elif f == "hardlink.decrypted.db":
                    self._media_db = path

        self._message_dbs.sort()
        print(f"[DBService] contact_db: {self._contact_db}")
        print(f"[DBService] session_db: {self._session_db}")
        print(f"[DBService] message_dbs: {len(self._message_dbs)} files")
        print(f"[DBService] media_db: {self._media_db}")

    def _file_ver(self, path: str):
        """源文件版本：(主库, -wal, -shm) 的 (mtime, size) 组合。源一有更新就变。"""
        v = []
        for pth in (path, path + "-wal", path + "-shm"):
            try:
                v.append((os.path.getmtime(pth), os.path.getsize(pth)))
            except OSError:
                v.append((0, 0))
        return tuple(v)

    def _open_db(self, path: str) -> sqlite3.Connection:
        """按源文件版本取快照：源（含 -wal）没变就复用，变了就换一份新的临时快照，
        从而实时反映微信最新落盘的数据。使用版本化文件名，避免 Windows 下覆盖已打开文件。"""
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
        """重新加载名称/联系人/群缓存（数据库刷新后调用）。"""
        self._name2id_cache = {}
        self._contact_cache = {}
        self._chatroom_cache = {}
        try:
            self._load_name2id()
            self._load_contacts()
            self._load_chatrooms()
        except Exception as e:
            print(f"[DBService] reload error: {e}")

    def _load_name2id(self):
        for db_path in self._message_dbs:
            conn = None
            try:
                conn = self._open_db(db_path)
                cursor = conn.cursor()
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='Name2Id'")
                if cursor.fetchone():
                    mapping = {}
                    cursor.execute("SELECT rowid, user_name FROM Name2Id")
                    for row in cursor.fetchall():
                        mapping[row[0]] = row[1]
                    self._name2id_cache[db_path] = mapping
            except Exception as e:
                print(f"[DBService] Error loading Name2Id from {db_path}: {e}")
            finally:
                if conn is not None:
                    conn.close()

    def _resolve_sender_id(self, db_path: str, real_sender_id) -> str:
        mapping = self._name2id_cache.get(db_path)
        if mapping and real_sender_id in mapping:
            return mapping[real_sender_id]
        return ""

    def _load_contacts(self):
        if not self._contact_db:
            return
        conn = None
        try:
            conn = self._open_db(self._contact_db)
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "SELECT username, alias, remark, nick_name, local_type, delete_flag, verify_flag FROM contact"
                )
                has_flags = True
            except sqlite3.OperationalError:
                cursor.execute("SELECT username, alias, remark, nick_name, local_type FROM contact")
                has_flags = False

            system_accounts = {
                "filehelper", "weixin", "fmessage", "medianote", "floatbottle",
                "qmessage", "qqmail", "tmessage", "weibo", "lbsapp", "shakeapp",
                "newsapp", "masssendapp", "feedsapp", "voipapp", "officialaccounts",
                "notification_messages", "brandsessionholder", "brandservice",
            }
            for row in cursor.fetchall():
                uname = row[0] or ""
                ltype = row[4] if row[4] is not None else 0
                del_flag = (row[5] or 0) if has_flags else 0
                ver_flag = (row[6] or 0) if has_flags else 0
                is_real_friend = (
                    ltype in (1, 5)
                    and del_flag == 0
                    and ver_flag == 0
                    and not uname.endswith("@chatroom")
                    and not uname.startswith("gh_")
                    and uname not in system_accounts
                )
                c = Contact(
                    username=uname,
                    alias=row[1] or "",
                    remark=row[2] or "",
                    nick_name=row[3] or "",
                    is_friend=is_real_friend,
                )
                self._contact_cache[c.username] = c
        except Exception as e:
            print(f"[DBService] Error loading contacts: {e}")
        finally:
            if conn is not None:
                conn.close()

    def _load_chatrooms(self):
        if not self._contact_db:
            return
        conn = None
        try:
            conn = self._open_db(self._contact_db)
            cursor = conn.cursor()
            cursor.execute("SELECT username, owner, ext_buffer FROM chat_room")
            for row in cursor.fetchall():
                users = []
                user2display = {}
                if row[2] and isinstance(row[2], bytes):
                    users = parse_room_data(row[2])
                    user2display = {u.username: u.display_name for u in users if u.display_name}

                cr = ChatRoom(
                    name=row[0] or "",
                    owner=row[1] or "",
                    users=users,
                    user2display_name=user2display,
                )
                if row[0] in self._contact_cache:
                    cr.remark = self._contact_cache[row[0]].remark
                    cr.nick_name = self._contact_cache[row[0]].nick_name
                self._chatroom_cache[row[0]] = cr
        except Exception as e:
            print(f"[DBService] Error loading chatrooms: {e}")
        finally:
            if conn is not None:
                conn.close()

    def _session_title(self, username: str, last_sender_display: str = "") -> str:
        """会话标题：优先真实群名 / 联系人名，避免把会话按"最后发言人"命名。"""
        if username.endswith("@chatroom"):
            cr = self._chatroom_cache.get(username)
            if cr:
                name = cr.remark or cr.nick_name
                if name:
                    return name
                # 无自定义群名：用前几位成员名拼一个（近似微信显示），而非最后发言人
                members = [n for n in cr.user2display_name.values() if n]
                if members:
                    label = "、".join(members[:4])
                    if len(members) > 4:
                        label += f" 等{len(members)}人"
                    return "群聊: " + label
            return "群聊"
        c = self._contact_cache.get(username)
        if c:
            name = c.display_name()
            if name and name != username:
                return name
        return last_sender_display or username

    def get_contact_display(self, username: str) -> str:
        if username in self._contact_cache:
            return self._contact_cache[username].display_name()
        return username

    def get_messages(self, talker: str, start_time: Optional[str] = None,
                     end_time: Optional[str] = None, sender: str = "",
                     keyword: str = "", limit: int = 50, offset: int = 0) -> Tuple[List[Message], int]:
        if not talker:
            return [], 0

        talkers = [t.strip() for t in talker.split(",") if t.strip()]
        senders = [s.strip() for s in sender.split(",") if s.strip()] if sender else []

        start_ts = self._parse_time(start_time) if start_time else 0
        end_ts = self._parse_time(end_time, end=True) if end_time else 9999999999

        all_messages = []
        for db_path in self._message_dbs:
            try:
                msgs = self._query_messages_from_db(db_path, talkers, start_ts, end_ts, senders, keyword)
                all_messages.extend(msgs)
            except Exception as e:
                print(f"[DBService] Error querying {db_path}: {e}")

        all_messages.sort(key=lambda m: m.seq)

        total = len(all_messages)
        if limit > 0:
            end_idx = min(offset + limit, total)
            all_messages = all_messages[offset:end_idx]

        return all_messages, total

    def _query_messages_from_db(self, db_path: str, talkers: List[str],
                                 start_ts: int, end_ts: int,
                                 senders: List[str], keyword: str) -> List[Message]:
        conn = self._open_db(db_path)
        try:
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            messages = []
            for talker in talkers:
                table_name = talker_to_table_name(talker)
                if table_name not in tables:
                    continue

                is_chatroom = talker.endswith("@chatroom")

                query = f"""
                    SELECT m.sort_seq, m.server_id, m.local_type, m.real_sender_id,
                           m.create_time, m.message_content, m.packed_info_data, m.status
                    FROM {table_name} m
                    WHERE m.create_time >= ? AND m.create_time <= ?
                    ORDER BY m.sort_seq ASC
                """
                try:
                    cursor.execute(query, (start_ts, end_ts))
                except sqlite3.OperationalError:
                    query = f"""
                        SELECT m.local_id, m.server_id, m.local_type, m.real_sender_id,
                               m.create_time, m.message_content, m.packed_info_data, m.status
                        FROM {table_name} m
                        WHERE m.create_time >= ? AND m.create_time <= ?
                        ORDER BY m.local_id ASC
                    """
                    cursor.execute(query, (start_ts, end_ts))

                for row in cursor.fetchall():
                    sort_seq = row[0]
                    server_id = row[1]
                    local_type = row[2]
                    real_sender_id = row[3]
                    create_time = row[4]
                    message_content = row[5]
                    packed_info_data = row[6]
                    status = row[7]

                    sender_name = self._resolve_sender_id(db_path, real_sender_id)
                    if not sender_name:
                        sender_name = str(real_sender_id)

                    raw_content = safe_decode(message_content)

                    # 群消息：真实发送者 wxid 以 "wxid:\n正文" 前缀嵌在内容里（需校验前缀合法性，避免误切正文/XML）
                    room_sender = ""
                    if is_chatroom and raw_content:
                        split = raw_content.split(":\n", 1)
                        if len(split) == 2:
                            cand = split[0]
                            if (
                                0 < len(cand) <= 64
                                and "\n" not in cand
                                and "\r" not in cand
                                and "<" not in cand
                                and ">" not in cand
                                and " " not in cand
                            ):
                                room_sender = cand
                                raw_content = split[1]

                    sender_wxid = room_sender if (is_chatroom and room_sender) else sender_name

                    # 用 status==2 的群消息权威校正本账号 wxid（目录推断不到时兜底）
                    if status == 2 and is_chatroom and room_sender and not self._self_wxid:
                        self._self_wxid = room_sender

                    is_self = (
                        status == 2
                        or (bool(self._self_wxid) and sender_wxid == self._self_wxid)
                        or (not is_chatroom and talker != sender_name)
                    )

                    msg = Message(
                        seq=sort_seq,
                        time=datetime.fromtimestamp(create_time).strftime("%Y-%m-%d %H:%M:%S") if create_time else "",
                        talker=talker,
                        is_chatroom=is_chatroom,
                        sender=sender_wxid,
                        is_self=is_self,
                        type=local_type,
                    )

                    if is_chatroom and msg.talker in self._chatroom_cache:
                        msg.talker_name = self._chatroom_cache[msg.talker].display_name()

                    if not msg.is_self:
                        if msg.talker in self._chatroom_cache:
                            cr = self._chatroom_cache[msg.talker]
                            if msg.sender in cr.user2display_name:
                                msg.sender_name = cr.user2display_name[msg.sender]
                        if not msg.sender_name and msg.sender in self._contact_cache:
                            msg.sender_name = self._contact_cache[msg.sender].display_name()
                        if not msg.sender_name:
                            msg.sender_name = sender_wxid
                    else:
                        msg.sender_name = "me"

                    msg.parse_media_info(raw_content)

                    if packed_info_data and isinstance(packed_info_data, bytes):
                        try:
                            pb = parse_protobuf(packed_info_data)
                            for fn, fv in pb.items():
                                if isinstance(fv, bytes):
                                    inner = parse_protobuf(fv)
                                    for ik, iv in inner.items():
                                        if isinstance(iv, bytes):
                                            try:
                                                iv = iv.decode("utf-8")
                                            except UnicodeDecodeError:
                                                iv = iv.hex()
                                        if ik == 2 and msg.type == 3:
                                            msg.contents["path"] = f"msg/attach/{hashlib.md5(talker.encode()).hexdigest()}/{msg.time[:7]}/Img/{iv}"
                                        elif ik == 2 and msg.type == 43:
                                            msg.contents["path"] = f"msg/video/{msg.time[:7]}/{iv}"
                        except Exception:
                            pass

                    if senders and msg.sender not in senders and msg.sender_name not in senders:
                        continue

                    if keyword:
                        if keyword.lower() not in msg.content.lower() and keyword.lower() not in raw_content.lower():
                            continue

                    messages.append(msg)

            return messages
        finally:
            conn.close()

    def get_contacts(self, keyword: str = "", limit: int = 50, offset: int = 0) -> ContactList:
        # 仅返回真正好友（个人好友 + 企微好友），过滤群聊陌生人、公众号与群本身
        contacts = [c for c in self._contact_cache.values() if c.is_friend]

        if keyword:
            kw = keyword.lower()
            contacts = [c for c in contacts if
                        kw in c.username.lower() or
                        kw in (c.alias or "").lower() or
                        kw in (c.remark or "").lower() or
                        kw in (c.nick_name or "").lower()]

        contacts.sort(key=lambda c: c.display_name().lower())
        total = len(contacts)
        if limit > 0:
            contacts = contacts[offset:offset + limit]

        return ContactList(items=contacts, total=total)

    def get_chatrooms(self, keyword: str = "", limit: int = 50, offset: int = 0) -> ChatRoomList:
        chatrooms = list(self._chatroom_cache.values())

        if keyword:
            kw = keyword.lower()
            chatrooms = [cr for cr in chatrooms if
                         kw in cr.name.lower() or
                         kw in (cr.remark or "").lower() or
                         kw in (cr.nick_name or "").lower()]

        total = len(chatrooms)
        if limit > 0:
            chatrooms = chatrooms[offset:offset + limit]

        return ChatRoomList(items=chatrooms, total=total)

    def get_sessions(self, keyword: str = "", limit: int = 50, offset: int = 0) -> SessionList:
        if not self._session_db:
            return SessionList()

        conn = None
        try:
            conn = self._open_db(self._session_db)
            cursor = conn.cursor()

            query = (
                "SELECT username, summary, last_timestamp, last_msg_sender, last_sender_display_name "
                "FROM SessionTable ORDER BY sort_timestamp DESC"
            )
            cursor.execute(query)

            kw = keyword.lower().strip() if keyword else ""
            sessions = []
            for row in cursor.fetchall():
                username = row[0] or ""
                summary = row[1] or ""
                last_ts = row[2] or 0
                last_sender_display = row[4] or ""
                time_str = datetime.fromtimestamp(last_ts).strftime("%Y-%m-%d %H:%M:%S") if last_ts else ""

                nick_name = self._session_title(username, last_sender_display)

                if kw:
                    if (
                        kw not in username.lower()
                        and kw not in nick_name.lower()
                        and kw not in last_sender_display.lower()
                        and kw not in summary.lower()
                    ):
                        continue

                sessions.append(Session(
                    username=username,
                    nick_name=nick_name,
                    content=summary,
                    time=time_str,
                ))

            total = len(sessions)
            if limit > 0:
                sessions = sessions[offset:offset + limit]
            elif offset > 0:
                sessions = sessions[offset:]

            return SessionList(items=sessions, total=total)
        except Exception as e:
            print(f"[DBService] Error loading sessions: {e}")
            return SessionList()
        finally:
            if conn is not None:
                conn.close()

    def _parse_time(self, time_str: str, end: bool = False) -> int:
        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%d",
        ]
        for fmt in formats:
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

    def search_messages(self, keyword: str, limit: int = 50, offset: int = 0) -> Tuple[List[dict], int]:
        if not keyword:
            return [], 0

        all_messages = []
        for db_path in self._message_dbs:
            conn = None
            try:
                conn = self._open_db(db_path)
                cursor = conn.cursor()
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cursor.fetchall()]
                msg_tables = [t for t in tables if t.startswith("Msg_")]

                kw_lower = keyword.lower()
                for table in msg_tables:
                    try:
                        # 兼顾未压缩文本（LIKE）与微信 4.x zstd 压缩的 BLOB 消息
                        cursor.execute(f"""
                            SELECT sort_seq, server_id, local_type, real_sender_id,
                                   create_time, message_content, status
                            FROM {table}
                            WHERE message_content LIKE ? OR typeof(message_content) = 'blob'
                            ORDER BY create_time DESC
                        """, (f"%{keyword}%",))
                        matched_in_table = 0
                        for row in cursor.fetchall():
                            raw_content = safe_decode(row[5])
                            if kw_lower not in raw_content.lower():
                                continue
                            sender_name = self._resolve_sender_id(db_path, row[3]) or str(row[3])
                            msg = {
                                "seq": row[0],
                                "server_id": row[1],
                                "type": row[2],
                                "sender_id": row[3],
                                "sender_name": sender_name,
                                "time": datetime.fromtimestamp(row[4]).strftime("%Y-%m-%d %H:%M:%S") if row[4] else "",
                                "content": raw_content[:500],
                            }
                            all_messages.append(msg)
                            matched_in_table += 1
                            if matched_in_table >= limit:
                                break
                    except Exception:
                        pass
            except Exception:
                pass
            finally:
                if conn is not None:
                    conn.close()

        all_messages.sort(key=lambda m: m.get("time", ""), reverse=True)
        total = len(all_messages)
        all_messages = all_messages[offset:offset + limit]

        return all_messages, total

    def close(self):
        try:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
        except Exception:
            pass
