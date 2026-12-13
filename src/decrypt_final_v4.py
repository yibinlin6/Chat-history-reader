# -*- coding: utf-8 -*-
"""WeChat 4.x final decrypt: snapshot + decrypt main db + merge encrypted WAL -> *.decrypted.db
Port of WeChatMsg-4x wx4/decrypt.py, standalone."""
import os, shutil, sqlite3, struct, tempfile, time, json, sys
from Crypto.Cipher import AES
import hashlib, hmac

PAGE_SZ=4096; SALT_SZ=16; IV_SZ=16; HMAC_SZ=64; RESERVE_SZ=80
SQLITE_HDR=bytes("SQLite format 3",encoding="ASCII")+bytes(1)
WAL_MAGIC={0x377f0682,0x377f0683}; WAL_HDR_SZ=32; WAL_FRAME_HDR_SZ=24

def hmac_for_page1(ek,full_page1):
    salt=full_page1[:SALT_SZ]; ms=bytes(b^0x3A for b in salt)
    mk=hashlib.pbkdf2_hmac("sha512",ek,ms,2,32)
    h=hmac.new(mk,full_page1[SALT_SZ:PAGE_SZ-RESERVE_SZ+IV_SZ],digestmod="sha512"); h.update(bytes.fromhex("01000000"))
    return h.digest()
def verify_enc_key(ek,full_page1): return hmac_for_page1(ek,full_page1)==full_page1[PAGE_SZ-HMAC_SZ:PAGE_SZ]

def decrypt_page(ek,page,pgno):
    if len(page)<PAGE_SZ: page=page+b"\x00"*(PAGE_SZ-len(page))
    iv=page[PAGE_SZ-RESERVE_SZ:PAGE_SZ-RESERVE_SZ+IV_SZ]
    if pgno==1:
        body=page[SALT_SZ:PAGE_SZ-RESERVE_SZ]
        return SQLITE_HDR+AES.new(ek,AES.MODE_CBC,iv).decrypt(body)+b"\x00"*RESERVE_SZ
    body=page[:PAGE_SZ-RESERVE_SZ]
    return AES.new(ek,AES.MODE_CBC,iv).decrypt(body)+b"\x00"*RESERVE_SZ

def decrypt_file(src,dst,ek,apply_wal=True):
    size=os.path.getsize(src); total=(size+PAGE_SZ-1)//PAGE_SZ
    with open(src,"rb") as f: page1=f.read(PAGE_SZ)
    if len(page1)<PAGE_SZ: raise RuntimeError("too small")
    if not verify_enc_key(ek,page1): raise RuntimeError("verify fail")
    os.makedirs(os.path.dirname(os.path.abspath(dst)),exist_ok=True)
    with open(src,"rb") as fi, open(dst,"wb") as fo:
        for pgno in range(1,total+1):
            p=fi.read(PAGE_SZ)
            if not p: break
            fo.write(decrypt_page(ek,p,pgno))
    info={"pages":total,"wal_frames":0}
    if apply_wal:
        wal=src+"-wal"
        if os.path.exists(wal) and os.path.getsize(wal)>WAL_HDR_SZ:
            try: info["wal_frames"]=merge_wal(dst,wal,ek)
            except Exception as e: info["wal_error"]=str(e)
    return info

def merge_wal(db_path,wal_path,ek):
    with open(wal_path, "rb") as _wf:
        wal = _wf.read()
    if len(wal)<WAL_HDR_SZ: return 0
    magic,ver,page_size=struct.unpack_from(">III",wal,0)
    if magic not in WAL_MAGIC: return 0
    if page_size==0: page_size=PAGE_SZ
    if page_size!=PAGE_SZ: return 0
    salt1,salt2=struct.unpack_from(">II",wal,16)
    frames=[]; off=WAL_HDR_SZ
    while off+WAL_FRAME_HDR_SZ+PAGE_SZ<=len(wal):
        pgno,commit=struct.unpack_from(">II",wal,off)
        fs1,fs2=struct.unpack_from(">II",wal,off+8)
        page=wal[off+WAL_FRAME_HDR_SZ:off+WAL_FRAME_HDR_SZ+PAGE_SZ]
        off+=WAL_FRAME_HDR_SZ+PAGE_SZ
        if pgno==0: break
        if (fs1,fs2)!=(salt1,salt2): continue
        frames.append((pgno,page))
    if not frames: return 0
    applied=0
    with open(db_path,"r+b") as f:
        for pgno,page in frames:
            f.seek((pgno-1)*PAGE_SZ); f.write(decrypt_page(ek,page,pgno)); applied+=1
    return applied

def quick_check(db_path):
    try:
        con=sqlite3.connect("file:%s?mode=ro"%db_path.replace("\\","/"),uri=True)
    except sqlite3.Error: return False
    try:
        try:
            rows=con.execute("PRAGMA quick_check(1)").fetchall(); return bool(rows) and rows[0][0]=="ok"
        except sqlite3.Error:
            try: con.execute("select count(*) from sqlite_master").fetchone(); return True
            except sqlite3.Error: return False
    finally: con.close()

def snapshot(src,tmpdir):
    dst=os.path.join(tmpdir,os.path.basename(src)); shutil.copy2(src,dst)
    for suf in ("-wal","-shm"):
        s=src+suf
        if os.path.exists(s):
            try: shutil.copy2(s,dst+suf)
            except OSError: pass
    return dst

def main():
    from path_utils import find_default_db_storage
    root_dir=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    key_file=os.path.join(root_dir, "wx4_keys.json")
    if not os.path.exists(key_file):
        print(f"[!] 未找到密钥文件: {key_file}，请先运行 src\\extract_keys_v4.py")
        sys.exit(1)
    with open(key_file, encoding="utf-8") as f:
        keys=json.load(f)
    hint=sys.argv[1] if len(sys.argv)>1 else keys.get("_db_storage")
    storage=find_default_db_storage(hint)
    if not storage:
        print("[!] 未找到微信 4.x 的 db_storage 目录，请手动传入路径：python -X utf8 src\\decrypt_final_v4.py \"<db_storage路径>\"")
        sys.exit(1)
    print("[*] 目标 db_storage:", storage)
    tmpdir=tempfile.mkdtemp(prefix="wx4snap_")
    ok=fail=0; total_frames=0
    try:
        for rel,info in sorted(keys.items()):
            if rel.startswith("_"): continue
            src=os.path.join(storage,rel)
            dst=src[:-3]+".decrypted.db" if src.endswith(".db") else src+".decrypted.db"
            if not os.path.exists(src): print("MISSING",rel); fail+=1; continue
            ek=bytes.fromhex(info["enc_key"]); last=None
            for attempt in range(1,4):
                try:
                    snap=snapshot(src,tmpdir)
                    inf=decrypt_file(snap,dst,ek)
                    if quick_check(dst):
                        ok+=1; total_frames+=inf["wal_frames"]; last=None
                        print(f"[OK] {rel}  pages={inf['pages']} wal_frames={inf['wal_frames']}")
                        break
                    last="quick_check fail"
                except Exception as e:
                    last=str(e); break
                time.sleep(0.3)
            if last: fail+=1; print(f"[FAIL] {rel}: {last}")
            else:
                # clean temp snapshot
                for suf in ("","-wal","-shm"):
                    p=os.path.join(tmpdir,os.path.basename(src))+suf
                    if os.path.exists(p):
                        try: os.remove(p)
                        except OSError: pass
    finally:
        shutil.rmtree(tmpdir,ignore_errors=True)
    print(f"\n完成: {ok} 成功, {fail} 失败, WAL帧合计 {total_frames}")
    if ok == 0:
        print("[!] 未成功解密任何微信数据库（wx4_keys.json 可能为空或过期，请先登录微信并重新提取密钥）。")
        sys.exit(1)

if __name__=="__main__": main()
