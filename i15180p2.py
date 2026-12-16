import socket, ssl, json, time, subprocess
from concurrent.futures import ThreadPoolExecutor

IPS = ["20.97.252.251", "20.125.42.21", "20.205.187.223"]
PORTS = [22,25,80,111,135,139,445,443,2222,3389,5985,5986,8000,8080,8088,8443,8888,9000,9090,9400,9100,10250,2375,2376,8265,7048,18086,42333,5000,5432,6379,9200,27017]
TLS_PORTS = {443, 8443, 8080, 9443, 8888, 9400, 9100, 10250, 7048, 18086, 8000, 9000}
OUT = "i15180b.jsonl"

def w(o):
    with open(OUT, "a") as f:
        f.write(json.dumps(o) + "\n")

def tls_probe(ip, port, sni=None, tls_min=None, tls_max=None, timeout=6):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try: ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception: pass
    if tls_min is not None or tls_max is not None:
        try:
            if tls_min: ctx.minimum_version = tls_min
            if tls_max: ctx.maximum_version = tls_max
        except Exception: pass
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        wss = ctx.wrap_socket(s, server_hostname=sni or ip)
        ci = None
        try:
            c = wss.getpeercert()
            ci = {"subject": str(c.get("subject")), "issuer": str(c.get("issuer")), "san": str(c.get("subjectAltName"))[:300], "notAfter": c.get("notAfter")}
        except Exception: pass
        try: wss.close()
        except Exception: pass
        return {"ok": True, "cert": ci}
    except Exception as e:
        return {"ok": False, "err": type(e).__name__ + ":" + str(e)[:160]}

def http_plain(ip, port, path="/", timeout=6):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        req = "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, ip)
        s.sendall(req.encode())
        data = b""
        t0 = time.time()
        while len(data) < 4096 and time.time() - t0 < 4:
            try:
                d = s.recv(2048)
            except socket.timeout:
                break
            if not d: break
            data += d
        try: s.close()
        except Exception: pass
        head, _, body = data.partition(b"\r\n\r\n")
        return {"len": len(data), "status": head.split(b"\r\n")[0].decode("latin1") if head else "", "head": head.decode("latin1", "replace")[:500], "body": body[:300].decode("latin1", "replace")}
    except Exception as e:
        return {"err": type(e).__name__ + ":" + str(e)[:120]}

def cell(ip, port):
    r = {"kind": "c2", "ip": ip, "port": port}
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=4)
        r["conn"] = True
        s.settimeout(2)
        try:
            d = s.recv(512)
            r["banner"] = d[:200].decode("latin1", "replace")
        except Exception as e:
            r["berr"] = type(e).__name__
        try: s.close()
        except Exception: pass
    except Exception as e:
        r["conn"] = False
        r["cerr"] = type(e).__name__
    r["cms"] = int((time.time() - t0) * 1000)
    if r.get("conn"):
        if port in TLS_PORTS:
            r["tls"] = tls_probe(ip, port)
        if port == 3389:
            try:
                s2 = socket.create_connection((ip, port), timeout=4); s2.settimeout(4)
                s2.sendall(bytes.fromhex("030000130ee000000000000100080003000000"))
                d = s2.recv(512)
                r["rdp_resp"] = d[:200].hex()
                s2.close()
            except Exception as e:
                r["rdp_err"] = type(e).__name__ + ":" + str(e)[:100]
        if port not in (25, 22, 111, 135, 139, 445):
            hp = http_plain(ip, port)
            if hp.get("len", 0) > 0 or hp.get("err") is None or (hp.get("err") and "timed out" not in hp.get("err", "")):
                r["http_plain"] = hp
    return r

w({"kind": "vantage", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})

cells = [(ip, p) for ip in IPS for p in PORTS]
with ThreadPoolExecutor(max_workers=24) as ex:
    for r in ex.map(lambda a: cell(*a), cells):
        w(r)
        if r.get("conn"):
            print("CONN", json.dumps(r)[:400], flush=True)

for ip in IPS:
    for sni in [None, "e2etestsworker.localhost", "t1946107x54", "t1950791eus22", "t1946107x76", "localhost"]:
        res = tls_probe(ip, 443, sni=sni)
        w({"kind": "tlsvariant", "ip": ip, "port": 443, "sni": sni, **res})
        print("TLSV", ip, sni, json.dumps(res)[:200], flush=True)
    for label, mn, mx in [("tls12", ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2), ("tls13", ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3), ("tls10", ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)]:
        res = tls_probe(ip, 443, sni=None, tls_min=mn, tls_max=mx)
        w({"kind": "tlsver", "ip": ip, "port": 443, "ver": label, **res})

for i in range(3):
    w({"kind": "repeat", "ip": "20.125.42.21", "port": 443, "i": i, "res": tls_probe("20.125.42.21", 443, timeout=5)})
    time.sleep(1)

for sni in ["e2etestsworker.localhost", "20.125.42.21"]:
    try:
        p = subprocess.run(["openssl", "s_client", "-connect", "20.125.42.21:443", "-servername", sni, "-showcerts", "-CAfile", "/etc/ssl/certs/ca-certificates.crt"],
                           input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=15)
        out = (p.stdout + b"\n--STDERR--\n" + p.stderr).decode("latin1", "replace")
        w({"kind": "openssl", "ip": "20.125.42.21", "sni": sni, "rc": p.returncode, "out": out[:1500]})
    except Exception as e:
        w({"kind": "openssl", "ip": "20.125.42.21", "sni": sni, "err": repr(e)[:200]})

try:
    p = subprocess.run(["curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://raw.githubusercontent.com/dongsuju/ul-plant/main/az/hosts.tsv"], capture_output=True, timeout=20)
    w({"kind": "repo_state", "raw_hosts_http": p.stdout.decode()[:100]})
except Exception as e:
    w({"kind": "repo_state", "err": repr(e)[:100]})
print("DONE")
