import struct, re, os
P="./work/app/hicore"
import sys
P=sys.argv[1] if len(sys.argv)>1 else P
b=open(P,"rb").read()
print("size:",len(b))
assert b[:4]==b"\x7fELF"
cls={1:"32",2:"64"}[b[4]]; dat={1:"LE",2:"BE"}[b[5]]
etype,emach=struct.unpack("<HH",b[16:20])
ET={2:"EXEC",3:"DYN(PIE/so)"}; EM={40:"ARM",183:"AARCH64"}
print(f"ELF{cls} {dat} type={ET.get(etype,etype)} machine={EM.get(emach,emach)}")
# interpreter
m=re.search(rb"/lib/ld[^\x00]{0,40}",b); print("interp:",m.group().decode() if m else "static?")
# notable strings
def grep(pat,n=6):
    seen=[]
    for m in re.finditer(pat,b):
        s=m.group().decode('latin1','replace')
        if s not in seen: seen.append(s)
        if len(seen)>=n: break
    return seen
print("\nversion-ish:",grep(rb"[Vv]ersion[ :]{0,2}[0-9][^\x00\n]{0,40}",5))
print("hik/DS strings:",grep(rb"DS-[0-9][^\x00\n]{0,30}",6))
print("build/date:",grep(rb"(Jun|May|Apr) [0-9 ][0-9] 201[0-9][^\x00\n]{0,20}",4))
print("web/http:",grep(rb"[A-Za-z0-9_./-]*(httpd|webs|GoAhead|boa|lighttpd|cgi)[A-Za-z0-9_./-]*",8))
print("rtsp/onvif:",grep(rb"(rtsp://|ONVIF|onvif)[^\x00\n]{0,25}",5))
print("telnet/backdoor-ish:",grep(rb"(telnet|/bin/sh|psw|passwd|admin|12345)[^\x00\n]{0,20}",8))
