# -*- coding: utf-8 -*-
"""Standalone WeChat 4.1+/4.2 SQLCipher key extractor (based on WeChatMsg-4x wx4/key.py)."""
import ctypes, ctypes.wintypes as wt, hashlib, hmac as hmac_mod, json, os, re, struct, subprocess, sys, time

PAGE_SZ=4096; KEY_SZ=32; SALT_SZ=16; IV_SZ=16; HMAC_SZ=64; RESERVE_SZ=80
CONFIG_CIPHER_NAME=b"com.Tencent.WCDB.Config.Cipher"
CONFIG_XOR_MASK=bytes.fromhex("d2c7442458020000004889442450488b450048844c2448488944254048584c24")
MAX_USER_ADDRESS=0x0000_8000_0000_0000
CONFIG_BLOB_MAX=1024
CONFIG_LITERAL_RE=re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
PROCESS_QUERY_INFORMATION=0x0400; PROCESS_VM_READ=0x0010
MEM_COMMIT=0x1000; READABLE={0x02,0x04,0x08,0x10,0x20,0x40,0x80}
k32=ctypes.windll.kernel32; advapi32=ctypes.windll.advapi32

class _MBI(ctypes.Structure):
    _fields_=[("BaseAddress",ctypes.c_uint64),("AllocationBase",ctypes.c_uint64),
              ("AllocationProtect",wt.DWORD),("_p1",wt.DWORD),("RegionSize",ctypes.c_uint64),
              ("State",wt.DWORD),("Protect",wt.DWORD),("Type",wt.DWORD),("_p2",wt.DWORD)]

def enable_debug_privilege():
    TOKEN_ADJUST_PRIVILEGES=0x20; TOKEN_QUERY=0x8; SE_PRIVILEGE_ENABLED=0x2
    class LUID(ctypes.Structure):
        _fields_=[("LowPart",wt.DWORD),("HighPart",wt.LONG)]
    class LAA(ctypes.Structure):
        _fields_=[("Luid",LUID),("Attributes",wt.DWORD)]
    class TP(ctypes.Structure):
        _fields_=[("PrivilegeCount",wt.DWORD),("Privileges",LAA*1)]
    h=wt.HANDLE()
    if not advapi32.OpenProcessToken(k32.GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,ctypes.byref(h)): return False
    try:
        luid=LUID()
        if not advapi32.LookupPrivilegeValueW(None,"SeDebugPrivilege",ctypes.byref(luid)): return False
        tp=TP(); tp.PrivilegeCount=1; tp.Privileges[0].Luid=luid; tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED
        advapi32.AdjustTokenPrivileges(h,False,ctypes.byref(tp),0,None,None)
        return ctypes.get_last_error()==0
    finally: k32.CloseHandle(h)

def find_weixin_processes():
    r=subprocess.run(["tasklist","/FI","IMAGENAME eq Weixin.exe","/FO","CSV","/NH"],capture_output=True,text=True,
                     creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    out=[]
    for line in r.stdout.strip().splitlines():
        parts=line.strip('"').split('","')
        if len(parts)>=5:
            try:
                pid=int(parts[1]); mem=int(parts[4].replace(",","").replace(" K","").strip() or 0)
            except ValueError: continue
            out.append({"pid":pid,"name":parts[0],"mem_kb":mem})
    out.sort(key=lambda x:x["mem_kb"],reverse=True); return out

def _open(pid): return k32.OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,False,pid)
def _read(h,addr,size):
    buf=ctypes.create_string_buffer(size); n=ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h,ctypes.c_uint64(addr),buf,size,ctypes.byref(n)): return buf.raw[:n.value]
    return None
def _regions(h):
    regs=[]; addr=0; mbi=_MBI()
    while addr<0x7FFF_FFFF_FFFF:
        if k32.VirtualQueryEx(h,ctypes.c_uint64(addr),ctypes.byref(mbi),ctypes.sizeof(mbi))==0: break
        if mbi.State==MEM_COMMIT and mbi.Protect in READABLE and 0<mbi.RegionSize<500*1024*1024:
            regs.append((mbi.BaseAddress,mbi.RegionSize))
        nxt=mbi.BaseAddress+mbi.RegionSize
        if nxt<=addr: break
        addr=nxt
    return regs
def _iter_chunks(regions,read_region,chunk_size=2*1024*1024,overlap=0):
    for base,size in regions:
        off=0; tail=b""; tail_base=base
        while off<size:
            cur=min(chunk_size,size-off); chunk=read_region(base+off,cur) or b""
            data_base=tail_base if tail else base+off; data=tail+chunk
            if data:
                yield data_base,data
                if overlap:
                    tail=data[-overlap:]; tail_base=data_base+max(0,len(data)-len(tail))
                else:
                    tail=b""; tail_base=base+off+cur
            else:
                tail=b""; tail_base=base+off+cur
            off+=cur
def _u64(data,off):
    if off<0 or off+8>len(data): return 0
    return struct.unpack_from("<Q",data,off)[0]
def _xor_repeat(data,mask): return bytes(v^mask[i%len(mask)] for i,v in enumerate(data))
def _looks_like_key(k): return len(k)==KEY_SZ and len(set(k))>=15 and k not in {b"\x00"*KEY_SZ,b"\xff"*KEY_SZ}
def _candidates_from_literal_run(run):
    out=[]; starts=[0]
    if len(run)>96:
        starts.extend(range(0,len(run)-63,32)); starts.append(len(run)-64)
    for st in dict.fromkeys(starts):
        if st<0 or st+64>len(run): continue
        key_hex=run[st:st+64]
        try:
            if not _looks_like_key(bytes.fromhex(key_hex)): continue
        except ValueError: continue
        salt=run[st+64:st+96] if st+96<=len(run) else None
        out.append((key_hex,salt))
    return out
def _candidates_from_config_blob(blob):
    if not blob or len(blob)>CONFIG_BLOB_MAX: return []
    decoded=_xor_repeat(blob,CONFIG_XOR_MASK); out=[]
    for m in CONFIG_LITERAL_RE.finditer(decoded):
        out.extend(_candidates_from_literal_run(m.group(1).decode("ascii").lower()))
    return out

def derive_enc_key(ph,salt): return hashlib.pbkdf2_hmac("sha512",ph,salt,256000,dklen=KEY_SZ)
def hmac_for_page1(ek,page1):
    salt=page1[:SALT_SZ]; mac_salt=bytes(b^0x3A for b in salt)
    mk=hashlib.pbkdf2_hmac("sha512",ek,mac_salt,2,dklen=KEY_SZ)
    hm=hmac_mod.new(mk,page1[SALT_SZ:PAGE_SZ-RESERVE_SZ+IV_SZ],hashlib.sha512); hm.update(struct.pack("<I",1))
    return hm.digest()
def verify_enc_key(ek,page1):
    if len(page1)<PAGE_SZ: return False
    return hmac_for_page1(ek,page1)==page1[PAGE_SZ-HMAC_SZ:PAGE_SZ]

class Extractor:
    def __init__(self,db_storage):
        self.db_storage=db_storage; self.db_files=[]; self.salt_index={}; self.keys={}; self.stats={}; self._pass=0
        for root,_d,files in os.walk(db_storage):
            for name in files:
                if not name.endswith(".db"): continue
                p=os.path.join(root,name)
                try:
                    if os.path.getsize(p)<PAGE_SZ: continue
                    with open(p,"rb") as f: page1=f.read(PAGE_SZ)
                except OSError: continue
                if len(page1)<PAGE_SZ: continue
                salt=page1[:SALT_SZ].hex()
                item={"rel":os.path.relpath(p,db_storage),"path":p,"salt":salt,"page1":page1}
                self.db_files.append(item); self.salt_index.setdefault(salt,[]).append(item)
        print("[*] 共发现 %d 个加密数据库，%d 个不同 salt"%(len(self.db_files),len(self.salt_index)))
    def _try_key(self,key_hex,salt_hint,allow_pp=False):
        if salt_hint and salt_hint in self.salt_index and salt_hint not in self.keys: targets=[salt_hint]
        else: targets=[s for s in self.salt_index if s not in self.keys]
        try: key=bytes.fromhex(key_hex)
        except ValueError: return 0
        if not _looks_like_key(key): return 0
        hit=0
        for salt in targets:
            if salt in self.keys: continue
            page1=self.salt_index[salt][0]["page1"]
            if verify_enc_key(key,page1): self.keys[salt]=key_hex; hit+=1; continue
            if allow_pp and self._pass<64:
                self._pass+=1; dk=derive_enc_key(key,bytes.fromhex(salt))
                if verify_enc_key(dk,page1): self.keys[salt]=dk.hex(); hit+=1
        return hit
    def scan_process(self,pid):
        h=_open(pid)
        if not h: return {"error":"OpenProcess fail %d"%ctypes.get_last_error()}
        st={"pid":pid,"needle":0,"refs":0,"nodes":0,"config_objs":0,"blobs":0,"candidates":0,"hit":0}
        try:
            regions=_regions(h); rd=lambda a,s:_read(h,a,s)
            needles=set()
            for base,data in _iter_chunks(regions,rd,overlap=len(CONFIG_CIPHER_NAME)-1):
                p=data.find(CONFIG_CIPHER_NAME)
                while p>=0: needles.add(base+p); p=data.find(CONFIG_CIPHER_NAME,p+1)
            st["needle"]=len(needles)
            if not needles: return st
            pairs=[struct.pack("<Q",a)+struct.pack("<Q",len(CONFIG_CIPHER_NAME)) for a in needles]
            seen=set()
            for base,data in _iter_chunks(regions,rd,overlap=0x80):
                if len(self.keys)==len(self.salt_index): break
                for pat in pairs:
                    pos=data.find(pat)
                    while pos>=0:
                        st["refs"]+=1
                        node=rd(base+pos-0x10,0x50)
                        if node and len(node)>=0x40:
                            if _u64(node,0x10) in needles and _u64(node,0x18)==len(CONFIG_CIPHER_NAME):
                                cfg=_u64(node,0x28)
                                if 0x10000<=cfg<MAX_USER_ADDRESS:
                                    st["nodes"]+=1; seen.add(cfg)
                                    obj=rd(cfg+0x88,0x28)
                                    if obj and len(obj)>=0x18:
                                        dptr,dlen=_u64(obj,0x8),_u64(obj,0x10)
                                        if 0<dlen<=CONFIG_BLOB_MAX and 0x10000<=dptr<MAX_USER_ADDRESS:
                                            blob=rd(dptr,int(dlen))
                                            if blob and len(blob)==dlen:
                                                st["blobs"]+=1
                                                for kh,sh in _candidates_from_config_blob(blob):
                                                    st["candidates"]+=1; st["hit"]+=self._try_key(kh,sh)
                        pos=data.find(pat,pos+1)
            st["config_objs"]=len(seen)
        finally: k32.CloseHandle(h)
        return st
    def scan_legacy(self,pid):
        h=_open(pid)
        if not h: return 0
        hit=0
        try:
            regions=_regions(h); rd=lambda a,s:_read(h,a,s)
            for base,data in _iter_chunks(regions,rd,overlap=0x100):
                for m in CONFIG_LITERAL_RE.finditer(data):
                    run=m.group(1).decode().lower()
                    if len(run)<96: continue
                    hit+=self._try_key(run[:64],run[64:96])
        finally: k32.CloseHandle(h)
        return hit
    def scan_passphrase(self,pid):
        h=_open(pid)
        if not h: return 0
        hit=0
        try:
            regions=_regions(h); rd=lambda a,s:_read(h,a,s)
            needles=set()
            for base,data in _iter_chunks(regions,rd,overlap=len(CONFIG_CIPHER_NAME)-1):
                p=data.find(CONFIG_CIPHER_NAME)
                while p>=0: needles.add(base+p); p=data.find(CONFIG_CIPHER_NAME,p+1)
            if not needles: return 0
            pairs=[struct.pack("<Q",a)+struct.pack("<Q",len(CONFIG_CIPHER_NAME)) for a in needles]
            for base,data in _iter_chunks(regions,rd,overlap=0x80):
                if self.keys or self._pass>=64: break
                for pat in pairs:
                    pos=data.find(pat)
                    while pos>=0:
                        if self.keys or self._pass>=64: break
                        node=rd(base+pos-0x10,0x50)
                        if node and len(node)>=0x40:
                            if _u64(node,0x10) in needles and _u64(node,0x18)==len(CONFIG_CIPHER_NAME):
                                cfg=_u64(node,0x28)
                                if 0x10000<=cfg<MAX_USER_ADDRESS:
                                    obj=rd(cfg+0x88,0x28)
                                    if obj and len(obj)>=0x18:
                                        dptr,dlen=_u64(obj,0x8),_u64(obj,0x10)
                                        if 0<dlen<=CONFIG_BLOB_MAX and 0x10000<=dptr<MAX_USER_ADDRESS:
                                            blob=rd(dptr,int(dlen))
                                            if blob and len(blob)==dlen:
                                                for kh,sh in _candidates_from_config_blob(blob):
                                                    hit+=self._try_key(kh,sh,True)
                        pos=data.find(pat,pos+1)
        finally: k32.CloseHandle(h)
        return hit
    def extract(self,save_to=None):
        enable_debug_privilege(); procs=find_weixin_processes()
        if not procs: raise RuntimeError("no Weixin.exe")
        print("[*] Weixin.exe 进程:", [(p["pid"],p["mem_kb"]//1024) for p in procs])
        t0=time.time()
        for p in procs:
            if len(self.keys)==len(self.salt_index): break
            print("[*] 扫描 PID=%d (%d MB)..."%(p["pid"],p["mem_kb"]//1024))
            st=self.scan_process(p["pid"]); self.stats.setdefault("scan",[]).append(st)
            if st.get("error"): print("   ",st["error"])
            else: print("    needle=%d refs=%d nodes=%d blobs=%d cands=%d hit=%d"%(st["needle"],st["refs"],st["nodes"],st["blobs"],st["candidates"],st["hit"]))
        if len(self.keys)!=len(self.salt_index) and not self.keys:
            print("[*] passphrase 路径...")
            for p in procs:
                if self.keys: break
                n=self.scan_passphrase(p["pid"])
                if n: print("    PID=%d 命中 %d"%(p["pid"],n))
        print("[*] 用时 %.1fs, 已解出 %d/%d"%(time.time()-t0,len(self.keys),len(self.salt_index)))
        out={"_db_storage":self.db_storage,"_resolved":len(self.keys),"_total":len(self.salt_index)}
        for it in self.db_files:
            s=it["salt"]
            if s in self.keys: out[it["rel"]]={"enc_key":self.keys[s],"salt":s}
        if save_to:
            if len(self.keys) == 0 and os.path.exists(save_to):
                print("[!] 本次未提取到新密钥，已保留原有密钥文件（未覆盖）:", save_to)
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
                with open(save_to, "w", encoding="utf-8") as _f:
                    json.dump(out, _f, indent=2, ensure_ascii=False)
                print("[*] saved ->", save_to)
        return out

if __name__=="__main__":
    from path_utils import find_default_db_storage
    storage=find_default_db_storage(sys.argv[1] if len(sys.argv)>1 else None)
    if not storage:
        print("[!] 未找到微信 4.x 的 db_storage 目录，请手动传入路径：python -X utf8 src\\extract_keys_v4.py \"<db_storage路径>\"")
        sys.exit(1)
    print("[*] 目标 db_storage:", storage)
    key_out=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wx4_keys.json")
    ex=Extractor(storage); res=ex.extract(save_to=key_out)
    print(json.dumps({k:(v if k.startswith("_") else v["enc_key"][:16]+"...") for k,v in res.items()},indent=2,ensure_ascii=False))
    if res.get("_resolved", 0) == 0:
        print("[!] 未能提取到任何密钥：请确认微信 4.x 已在前台登录，必要时以管理员权限重试。")
        sys.exit(2)
