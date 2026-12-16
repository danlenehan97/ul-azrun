import socket, ssl, json, time, os
from concurrent.futures import ThreadPoolExecutor

IPS = ["20.97.252.251", "20.125.42.21", "20.205.187.223"]
PORTS = [22, 2222, 25, 80, 443, 3389, 9400, 9100, 10250, 2375, 2376, 8265, 8888, 7048, 18086, 42333]
TLS_PORTS = {443, 9400, 9100, 8888, 7048, 18086}
PATHS = {
    "20.97.252.251": ["/", "/healthz", "/metrics", "/api/v1/instances", "/hub/negotiate", "/webssh", "/console"],
    "20.125.42.21": ["/", "/swagger", "/swagger/v1/swagger.json", "/api", "/healthz", "/hub/negotiate", "/webssh", "/config", "/docs"],
    "20.205.187.223": ["/", "/api", "/healthz"],
}
OUT = "i15180_out.jsonl"

def w(o):
    with open(OUT, "a") as f:
        f.write(json.dumps(o) + "\n")

def tls_conn(ip, port, timeout=8):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try: ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception: pass
    s = socket.create_connection((ip, port), timeout=timeout)
    s.settimeout(timeout)
    return ctx.wrap_socket(s, server_hostname=ip)

def certinfo(w):
    try:
        c = w.getpeercert()
        return {"subject": str(c.get("subject")), "issuer": str(c.get("issuer")),
                "san": str(c.get("subjectAltName"))[:500], "notAfter": c.get("notAfter"), "serial": c.get("serialNumber")}
    except Exception as e:
        return {"cert_err": repr(e)[:100]}

def http_get(ip, port, path, tls=True):
    try:
        if tls:
            w = tls_conn(ip, port)
        else:
            w = socket.create_connection((ip, port), timeout=8)
            w.settimeout(8)
        req = "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, ip)
        w.sendall(req.encode())
        data = b""
        t0 = time.time()
        while len(data) < 8192 and time.time() - t0 < 6:
            try:
                d = w.recv(4096)
            except socket.timeout:
                break
            if not d: break
            data += d
        try: w.close()
        except Exception: pass
        head, _, body = data.partition(b"\r\n\r\n")
        status = head.split(b"\r\n")[0].decode("latin1") if head else ""
        return {"status": status, "hlen": len(head), "blen": len(body),
                "body_preview": body[:400].decode("latin1", "replace"),
                "headers": head.decode("latin1", "replace")[:800]}
    except Exception as e:
        return {"err": type(e).__name__ + ":" + str(e)[:200]}

def tcp_cell(ip, port):
    r = {"kind": "tcp", "ip": ip, "port": port}
    t0 = time.time()
    s = None
    try:
        s = socket.create_connection((ip, port), timeout=5)
        r["conn"] = True
        s.settimeout(3)
        try:
            d = s.recv(1024)
            if d: r["banner"] = d[:200].decode("latin1", "replace")
        except Exception as e:
            r["banner_err"] = type(e).__name__
        if "banner" not in r and port not in TLS_PORTS:
            try:
                s.sendall(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n")
                d = s.recv(1024)
                if d: r["http_preview"] = d[:200].decode("latin1", "replace")
            except Exception as e:
                r["http_err"] = type(e).__name__
        try: s.close()
        except Exception: pass
        s = None
    except Exception as e:
        r["conn_err"] = type(e).__name__ + ":" + str(e)[:80]
        if s:
            try: s.close()
            except Exception: pass
    if port in TLS_PORTS:
        try:
            w = tls_conn(ip, port)
            r["tls"] = True
            r["cert"] = certinfo(w)
            w.close()
        except Exception as e:
            r["tls"] = False
            r["tls_err"] = type(e).__name__ + ":" + str(e)[:150]
    r["ms"] = int((time.time() - t0) * 1000)
    return r

eg = ""
for f in ("egress.txt",):
    if os.path.exists(f): eg = open(f).read()[:400]
w({"kind": "vantage", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "egress": eg})

cells = [(ip, p) for ip in IPS for p in PORTS]
with ThreadPoolExecutor(max_workers=24) as ex:
    for r in ex.map(lambda a: tcp_cell(*a), cells):
        w(r)
        print(json.dumps(r)[:500], flush=True)

for ip, paths in PATHS.items():
    for path in paths:
        res = http_get(ip, 443, path, True)
        res.update({"kind": "http", "ip": ip, "port": 443, "path": path, "tls": True})
        w(res); print(json.dumps(res)[:500], flush=True)

for ip in IPS:
    res = http_get(ip, 80, "/", False)
    res.update({"kind": "http-plain", "ip": ip, "port": 80, "path": "/", "tls": False})
    w(res); print(json.dumps(res)[:400], flush=True)
print("DONE")
