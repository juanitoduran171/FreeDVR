import re
H="./work/app/hicore"
b=open(H,"rb").read()
strs=[(m.start(),m.group().decode('latin1')) for m in re.finditer(rb"[\x20-\x7e]{5,}",b)]
print("total strings:",len(strs))
S=[s for _,s in strs]

def bucket(title, pat, n=25, maxlen=70):
    rx=re.compile(pat, re.I)
    seen=[]
    for s in S:
        if rx.search(s) and len(s)<=maxlen and s not in seen:
            seen.append(s)
        if len(seen)>=n: break
    print(f"\n===== {title} ({len(seen)} shown) =====")
    for s in seen: print("  ",s)

bucket("Web endpoints / URLs", r"ISAPI|/PSIA|/SDK|/onvif|\.cgi|\.asp|\.htm|http://|https://|/doc/|/Streaming|/System/")
bucket("CGI/HTTP methods & headers", r"GET |POST |PUT |Content-Type|Authorization|WWW-Authenticate|Digest|multipart")
bucket("System commands / exec", r"^/bin/|insmod|rmmod|ifconfig|route |mount |umount|reboot|telnetd|/sbin/|killall|echo .*>|cat /proc")
bucket("Config / data paths", r"^/home/|/mnt/|/dav/|\.xml$|\.db$|\.cfg$|\.conf$|\.ini$|/proc/|/tmp/")
bucket("Credentials / auth", r"admin|passwd|password|default.*pass|12345|\buser\b|login|secret|privKey")
bucket("Network services", r"rtsp|onvif|ddns|\bntp\b|upnp|SADP|dhcp|pppoe|\bftp\b|\bsmtp\b|hik-connect|ezviz|oray")
bucket("Crypto", r"\baes\b|\bdes\b|\bmd5\b|sha1|sha256|\brsa\b|\bssl\b|cipher|\bkey\b|base64|hmac")
bucket("Device / firmware", r"DS-7|firmware|hiversion|serialNo|devType|hardwareVer|MAGIC|digicap")
bucket("Format strings w/ cmd", r"%s.*(reboot|ifconfig|route|telnet|insmod|/bin/|killall)|system\(")
