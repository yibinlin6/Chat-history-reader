# -*- coding: utf-8 -*-
"""QQNT 9.9.x SQLCipher 只读内存密钥提取器。

纯只读方式（OpenProcess + VirtualQueryEx + ReadProcessMemory），不注入、不修改 QQ 进程与原文件。
原理：在运行中的 QQ.exe 进程内存中定位各数据库第 1 页的 16 字节 kdf_salt，
反查指向该 salt 的 SQLCipher codec_ctx 结构体，再读取其 read_ctx 中的 32 字节 AES-256 密钥，
并用数据库第 1 页的 HMAC 校验确认。
"""
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import subprocess
import sys
import time

QQ_HDR_SZ = 1024
PAGE_SZ = 4096
SALT_SZ = 16
IV_SZ = 16
KEY_SZ = 32
MAX_USER_ADDRESS = 0x0000_8000_0000_0000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

# QQNT 核心聊天与联系人数据库（按优先级排序）
CORE_QQ_DBS = ("nt_msg.db", "group_info.db", "profile_info.db")

k32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32


class _MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("_p1", wt.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_p2", wt.DWORD),
    ]


def enable_debug_privilege() -> bool:
    TOKEN_ADJUST_PRIVILEGES = 0x20
    TOKEN_QUERY = 0x8
    SE_PRIVILEGE_ENABLED = 0x2

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]

    class LAA(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wt.DWORD)]

    class TP(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wt.DWORD), ("Privileges", LAA * 1)]

    h = wt.HANDLE()
    if not advapi32.OpenProcessToken(
        k32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(h)
    ):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            return False
        tp = TP()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        advapi32.AdjustTokenPrivileges(h, False, ctypes.byref(tp), 0, None, None)
        return ctypes.get_last_error() == 0
    finally:
        k32.CloseHandle(h)


def find_qq_processes():
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq QQ.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    out = []
    for line in r.stdout.strip().splitlines():
        parts = line.strip('"').split('","')
        if len(parts) >= 5:
            try:
                pid = int(parts[1])
                mem = int(parts[4].replace(",", "").replace(" K", "").strip() or 0)
            except ValueError:
                continue
            out.append({"pid": pid, "name": parts[0], "mem_kb": mem})
    out.sort(key=lambda x: x["mem_kb"], reverse=True)
    return out


def _open(pid: int):
    return k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)


def _read(h, addr: int, size: int):
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, size, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def _regions(h):
    regs = []
    addr = 0
    mbi = _MBI()
    while addr < 0x7FFF_FFFF_FFFF:
        if k32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == MEM_COMMIT and mbi.Protect in READABLE and 0 < mbi.RegionSize < 300 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def _scan_needles(h, regions, needles: dict, chunk_size: int = 2 * 1024 * 1024):
    """在可读内存区域内批量搜索若干字节序列，返回 {key: [addr, ...]}。"""
    hits = {k: [] for k in needles}
    if not needles:
        return hits
    max_len = max(len(v) for v in needles.values())
    overlap = max_len - 1
    for base, size in regions:
        off = 0
        tail = b""
        tail_base = base
        while off < size:
            cur = min(chunk_size, size - off)
            chunk = _read(h, base + off, cur) or b""
            data_base = tail_base if tail else base + off
            data = tail + chunk
            if data:
                for k, nd in needles.items():
                    pos = data.find(nd)
                    while pos >= 0:
                        hits[k].append(data_base + pos)
                        pos = data.find(nd, pos + 1)
                if overlap:
                    tail = data[-overlap:]
                    tail_base = data_base + max(0, len(data) - len(tail))
                else:
                    tail = b""
                    tail_base = base + off + cur
            else:
                tail = b""
                tail_base = base + off + cur
            off += cur
    return hits


def verify_qq_enc_key(ek: bytes, page1: bytes):
    """验证 32 字节 AES 密钥是否匹配 QQNT 数据库第 1 页 HMAC。
    命中返回 (kdf_algo, hmac_algo, reserve_sz)，否则返回 None。
    """
    if len(ek) != KEY_SZ or len(page1) < PAGE_SZ or len(set(ek)) < 10:
        return None
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    # QQNT 9.9.x 默认组合优先：PBKDF2-HMAC-SHA512 + HMAC-SHA1 + reserve=48
    combos = (
        ("sha512", "sha1", 20, 48),
        ("sha1", "sha1", 20, 48),
        ("sha256", "sha256", 32, 48),
        ("sha512", "sha512", 64, 80),
        ("sha512", "sha256", 32, 48),
    )
    for kdf_algo, hmac_algo, hlen, res_sz in combos:
        mk = hashlib.pbkdf2_hmac(kdf_algo, ek, mac_salt, 2, dklen=KEY_SZ)
        iv_end = PAGE_SZ - res_sz + IV_SZ
        hm = hmac_mod.new(mk, page1[SALT_SZ:iv_end], hmac_algo)
        hm.update(struct.pack("<I", 1))
        dig = hm.digest()
        if dig == page1[iv_end : iv_end + hlen] or dig == page1[PAGE_SZ - hlen : PAGE_SZ]:
            return (kdf_algo, hmac_algo, res_sz)
    return None


def _detect_uin_from_path(nt_db_dir: str) -> str:
    """从 .../Tencent Files/<uin>/nt_qq/nt_db 推断本机 QQ 号。"""
    p = os.path.abspath(nt_db_dir)
    for _ in range(4):
        name = os.path.basename(p)
        if name.isdigit() and 5 <= len(name) <= 13:
            return name
        p = os.path.dirname(p)
    return ""


class QQKeyExtractor:
    def __init__(self, nt_db_dir: str, db_names=CORE_QQ_DBS):
        self.nt_db_dir = os.path.abspath(nt_db_dir)
        self.uin = _detect_uin_from_path(self.nt_db_dir)
        self.db_files = {}
        self.keys = {}
        for name in db_names:
            p = os.path.join(self.nt_db_dir, name)
            if not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) < QQ_HDR_SZ + PAGE_SZ:
                    continue
                with open(p, "rb") as f:
                    hdr = f.read(QQ_HDR_SZ)
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if len(page1) < PAGE_SZ:
                continue
            hdr_offset = QQ_HDR_SZ if hdr.startswith(b"SQLite header 3\x00") else 0
            if hdr_offset == 0:
                page1 = hdr + page1[: PAGE_SZ - QQ_HDR_SZ]
            self.db_files[name] = {
                "path": p,
                "hdr_offset": hdr_offset,
                "salt": page1[:SALT_SZ],
                "page1": page1,
            }
        print(f"[QQ*] 目标 nt_db: {self.nt_db_dir} (QQ={self.uin or '未知'})")
        print(f"[QQ*] 待提钥核心库: {list(self.db_files.keys())}")

    def _scan_process(self, pid: int) -> int:
        h = _open(pid)
        if not h:
            return 0
        hit = 0
        try:
            pending = {k: v["salt"] for k, v in self.db_files.items() if k not in self.keys}
            if not pending:
                return 0
            regions = _regions(h)
            salt_hits = _scan_needles(h, regions, pending)
            ptr_needles = {}
            for name, addrs in salt_hits.items():
                for idx, a in enumerate(addrs[:16]):
                    ptr_needles[f"{name}#{idx}"] = struct.pack("<Q", a)
            if not ptr_needles:
                return 0
            ptr_hits = _scan_needles(h, regions, ptr_needles)

            for tag, addrs in ptr_hits.items():
                name = tag.split("#", 1)[0]
                if name in self.keys:
                    continue
                info = self.db_files[name]
                page1 = info["page1"]
                for a in addrs:
                    ctx = _read(h, a - 64, 320)
                    if not ctx:
                        continue
                    found = False
                    # 优先检查常见偏移（codec_ctx 中 read_ctx 指针常在 +32/+40），再回退遍历
                    offsets = [96, 104] + [o for o in range(0, len(ctx) - 8, 8) if o not in (96, 104)]
                    for o in offsets:
                        if o + 8 > len(ctx):
                            continue
                        ptr = struct.unpack_from("<Q", ctx, o)[0]
                        if not (0x10000 <= ptr < MAX_USER_ADDRESS):
                            continue
                        sub = _read(h, ptr, 128)
                        if not sub or len(sub) < 16:
                            continue
                        sub_offs = [8] + [so for so in range(0, len(sub) - 8, 8) if so != 8]
                        for so in sub_offs:
                            kptr = struct.unpack_from("<Q", sub, so)[0]
                            if not (0x10000 <= kptr < MAX_USER_ADDRESS):
                                continue
                            kb = _read(h, kptr, KEY_SZ)
                            if not kb or len(kb) != KEY_SZ:
                                continue
                            params = verify_qq_enc_key(kb, page1)
                            if params:
                                kdf_a, hmac_a, res_sz = params
                                self.keys[name] = {
                                    "enc_key": kb.hex(),
                                    "salt": info["salt"].hex(),
                                    "hdr_offset": info["hdr_offset"],
                                    "kdf_algo": kdf_a,
                                    "hmac_algo": hmac_a,
                                    "reserve_sz": res_sz,
                                }
                                hit += 1
                                found = True
                                break
                        if found:
                            break
                    if found:
                        break
        finally:
            k32.CloseHandle(h)
        return hit

    def extract(self, save_to=None) -> dict:
        enable_debug_privilege()
        procs = find_qq_processes()
        if not procs:
            raise RuntimeError("未检测到运行中的 QQ.exe 进程，请先登录 QQNT。")
        print("[QQ*] QQ.exe 进程:", [(p["pid"], p["mem_kb"] // 1024) for p in procs[:6]])
        t0 = time.time()
        # 内存占用最大的几个主进程优先扫描
        for p in procs[:5]:
            if len(self.keys) == len(self.db_files):
                break
            print(f"[QQ*] 扫描 PID={p['pid']} ({p['mem_kb'] // 1024} MB)...")
            n = self._scan_process(p["pid"])
            if n:
                print(f"      命中 {n} 个库")
        print(f"[QQ*] 用时 {time.time() - t0:.1f}s, 已解出 {len(self.keys)}/{len(self.db_files)}")

        out = {
            "_nt_db": self.nt_db_dir,
            "_uin": self.uin,
            "_resolved": len(self.keys),
            "_total": len(self.db_files),
        }
        for name in sorted(self.keys):
            out[name] = self.keys[name]
        if save_to:
            if len(self.keys) == 0 and os.path.exists(save_to):
                print("[QQ!] 本次未提取到新密钥，已保留原有密钥文件（未覆盖）:", save_to)
            else:
                if os.path.exists(save_to):
                    try:
                        with open(save_to, encoding="utf-8") as _old:
                            prev = json.load(_old)
                        for k, v in prev.items():
                            if not k.startswith("_") and k not in out and isinstance(v, dict) and v.get("enc_key"):
                                out[k] = v
                    except Exception:
                        pass
                with open(save_to, "w", encoding="utf-8") as f:
                    json.dump(out, f, indent=2, ensure_ascii=False)
                print("[QQ*] saved ->", save_to)
        return out


def main():
    from path_utils import find_default_qq_nt_db

    nt_db = find_default_qq_nt_db(sys.argv[1] if len(sys.argv) > 1 else None)
    if not nt_db:
        print('[!] 未找到 QQNT 的 nt_db 目录，请手动传入路径：python -X utf8 src\\extract_keys_qq.py "<nt_db路径>"')
        sys.exit(1)
    key_out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "qq_keys.json")
    ex = QQKeyExtractor(nt_db)
    res = ex.extract(save_to=key_out)
    preview = {
        k: (v if k.startswith("_") else v["enc_key"][:16] + f"... ({v['hmac_algo']}/res={v['reserve_sz']})")
        for k, v in res.items()
    }
    print(json.dumps(preview, indent=2, ensure_ascii=False))
    if res.get("_resolved", 0) == 0:
        print("[!] 未能提取到 QQNT 密钥：请确认 QQ 已在前台登录并打开过聊天窗口，必要时以管理员权限重试。")
        sys.exit(2)


if __name__ == "__main__":
    main()
