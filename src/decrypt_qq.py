# -*- coding: utf-8 -*-
"""QQNT 9.9.x 数据库只读快照解密 + WAL 合并工具。

不修改 QQ 原文件，将解密后的只读副本写入本工具目录下的 .cache/qq/<uin>/。
"""
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import time
from Crypto.Cipher import AES

PAGE_SZ = 4096
SALT_SZ = 16
IV_SZ = 16
SQLITE_HDR = b"SQLite format 3\x00"
WAL_MAGIC = {0x377F0682, 0x377F0683}
WAL_HDR_SZ = 32
WAL_FRAME_HDR_SZ = 24


def get_qq_cache_dir(uin: str = "") -> str:
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sub = uin if uin else "default"
    return os.path.join(base, ".cache", "qq", sub)


def verify_qq_page1(ek: bytes, page1: bytes, kdf_algo: str = "sha512", hmac_algo: str = "sha1", reserve_sz: int = 48) -> bool:
    if len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mk = hashlib.pbkdf2_hmac(kdf_algo, ek, mac_salt, 2, dklen=32)
    iv_end = PAGE_SZ - reserve_sz + IV_SZ
    hm = hmac.new(mk, page1[SALT_SZ:iv_end], hmac_algo)
    hm.update(struct.pack("<I", 1))
    dig = hm.digest()
    hlen = len(dig)
    return dig == page1[iv_end : iv_end + hlen] or dig == page1[PAGE_SZ - hlen : PAGE_SZ]


def decrypt_qq_page(ek: bytes, page: bytes, pgno: int, reserve_sz: int = 48) -> bytes:
    if len(page) < PAGE_SZ:
        page = page + b"\x00" * (PAGE_SZ - len(page))
    iv = page[PAGE_SZ - reserve_sz : PAGE_SZ - reserve_sz + IV_SZ]
    if pgno == 1:
        body = page[SALT_SZ : PAGE_SZ - reserve_sz]
        return SQLITE_HDR + AES.new(ek, AES.MODE_CBC, iv).decrypt(body) + b"\x00" * reserve_sz
    body = page[: PAGE_SZ - reserve_sz]
    return AES.new(ek, AES.MODE_CBC, iv).decrypt(body) + b"\x00" * reserve_sz


def merge_qq_wal(db_path: str, wal_path: str, ek: bytes, reserve_sz: int = 48) -> int:
    with open(wal_path, "rb") as wf:
        wal = wf.read()
    if len(wal) < WAL_HDR_SZ:
        return 0
    magic, _ver, page_size = struct.unpack_from(">III", wal, 0)
    if magic not in WAL_MAGIC:
        return 0
    if page_size == 0:
        page_size = PAGE_SZ
    if page_size != PAGE_SZ:
        return 0
    salt1, salt2 = struct.unpack_from(">II", wal, 16)
    frames = []
    off = WAL_HDR_SZ
    while off + WAL_FRAME_HDR_SZ + PAGE_SZ <= len(wal):
        pgno, _commit = struct.unpack_from(">II", wal, off)
        fs1, fs2 = struct.unpack_from(">II", wal, off + 8)
        page = wal[off + WAL_FRAME_HDR_SZ : off + WAL_FRAME_HDR_SZ + PAGE_SZ]
        off += WAL_FRAME_HDR_SZ + PAGE_SZ
        if pgno == 0:
            break
        if (fs1, fs2) != (salt1, salt2):
            continue
        frames.append((pgno, page))
    if not frames:
        return 0
    applied = 0
    with open(db_path, "r+b") as f:
        for pgno, page in frames:
            f.seek((pgno - 1) * PAGE_SZ)
            f.write(decrypt_qq_page(ek, page, pgno, reserve_sz))
            applied += 1
    return applied


def decrypt_qq_file(
    src: str,
    dst: str,
    ek: bytes,
    hdr_offset: int = 1024,
    kdf_algo: str = "sha512",
    hmac_algo: str = "sha1",
    reserve_sz: int = 48,
    apply_wal: bool = True,
) -> dict:
    size = os.path.getsize(src)
    if size < hdr_offset + PAGE_SZ:
        raise RuntimeError("file too small")
    with open(src, "rb") as f:
        f.seek(hdr_offset)
        page1 = f.read(PAGE_SZ)
    if not verify_qq_page1(ek, page1, kdf_algo, hmac_algo, reserve_sz):
        raise RuntimeError("page1 HMAC verify failed")
    total = (size - hdr_offset + PAGE_SZ - 1) // PAGE_SZ
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fi.seek(hdr_offset)
        for pgno in range(1, total + 1):
            pg = fi.read(PAGE_SZ)
            if not pg:
                break
            fo.write(decrypt_qq_page(ek, pg, pgno, reserve_sz))
    info = {"pages": total, "wal_frames": 0}
    if apply_wal:
        wal = src + "-wal"
        if os.path.exists(wal) and os.path.getsize(wal) > WAL_HDR_SZ:
            try:
                info["wal_frames"] = merge_qq_wal(dst, wal, ek, reserve_sz)
            except Exception as e:
                info["wal_error"] = str(e)
    return info


def quick_check(db_path: str) -> bool:
    try:
        con = sqlite3.connect("file:%s?mode=ro" % db_path.replace("\\", "/"), uri=True)
    except sqlite3.Error:
        return False
    try:
        try:
            rows = con.execute("PRAGMA quick_check(1)").fetchall()
            return bool(rows) and rows[0][0] == "ok"
        except sqlite3.Error:
            try:
                con.execute("SELECT count(*) FROM sqlite_master").fetchone()
                return True
            except sqlite3.Error:
                return False
    finally:
        con.close()


def snapshot(src: str, tmpdir: str) -> str:
    dst = os.path.join(tmpdir, os.path.basename(src))
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        s = src + suf
        if os.path.exists(s):
            try:
                shutil.copy2(s, dst + suf)
            except OSError:
                pass
    return dst


def main():
    from path_utils import find_default_qq_nt_db

    key_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "qq_keys.json")
    if not os.path.exists(key_file):
        print(f"[!] 未找到 QQ 密钥文件: {key_file}，请先运行 src\\extract_keys_qq.py")
        sys.exit(1)
    with open(key_file, encoding="utf-8") as f:
        keys = json.load(f)
    hint = sys.argv[1] if len(sys.argv) > 1 else keys.get("_nt_db")
    nt_db = find_default_qq_nt_db(hint)
    if not nt_db:
        print('[!] 未找到 QQNT 的 nt_db 目录，请手动传入路径：python -X utf8 src\\decrypt_qq.py "<nt_db路径>"')
        sys.exit(1)
    uin = keys.get("_uin", "")
    out_dir = get_qq_cache_dir(uin)
    os.makedirs(out_dir, exist_ok=True)
    print(f"[QQ*] 源 nt_db: {nt_db}")
    print(f"[QQ*] 输出目录: {out_dir}")

    tmpdir = tempfile.mkdtemp(prefix="qqsnap_")
    ok = fail = 0
    total_frames = 0
    try:
        for name, info in sorted(keys.items()):
            if name.startswith("_"):
                continue
            src = os.path.join(nt_db, name)
            dst = os.path.join(out_dir, name[:-3] + ".decrypted.db" if name.endswith(".db") else name + ".decrypted.db")
            if not os.path.exists(src):
                print("MISSING", name)
                fail += 1
                continue
            ek = bytes.fromhex(info["enc_key"])
            hdr_off = int(info.get("hdr_offset", 1024))
            kdf_a = info.get("kdf_algo", "sha512")
            hmac_a = info.get("hmac_algo", "sha1")
            res_sz = int(info.get("reserve_sz", 48))
            last = None
            for _attempt in range(1, 4):
                try:
                    snap = snapshot(src, tmpdir)
                    tmp_dst = dst + ".tmp"
                    inf = decrypt_qq_file(snap, tmp_dst, ek, hdr_off, kdf_a, hmac_a, res_sz)
                    if quick_check(tmp_dst):
                        os.replace(tmp_dst, dst)
                        ok += 1
                        total_frames += inf["wal_frames"]
                        last = None
                        print(f"[OK] {name}  pages={inf['pages']} wal_frames={inf['wal_frames']}")
                        break
                    if os.path.exists(tmp_dst):
                        os.remove(tmp_dst)
                    last = "quick_check fail"
                except Exception as e:
                    last = str(e)
                    break
                time.sleep(0.3)
            if last:
                fail += 1
                print(f"[FAIL] {name}: {last}")
            else:
                for suf in ("", "-wal", "-shm"):
                    p = os.path.join(tmpdir, os.path.basename(src)) + suf
                    if os.path.exists(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    print(f"\n[QQ] 完成: {ok} 成功, {fail} 失败, WAL帧合计 {total_frames}")
    if ok == 0:
        print("[QQ!] 未成功解密任何 QQ 数据库（qq_keys.json 可能为空或过期，请先登录 QQ 并重新提取密钥）。")
        sys.exit(1)


if __name__ == "__main__":
    main()
