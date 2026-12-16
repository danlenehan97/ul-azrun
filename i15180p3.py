import asyncio, socket, ssl, json, time, subprocess

OUT = "i15180c.jsonl"

def w(o):
    with open(OUT, "a") as f:
        f.write(json.dumps(o) + "\n")

async def tcp_check(ip, port, timeout=1.2, sem=None):
    if sem is not None:
        await sem.acquire()
    try:
        r, wr = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        wr.close()
        try:
            await wr.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False
    finally:
        if sem is not None:
            sem.release()

async def full_scan(ip):
    sem = asyncio.Semaphore(800)
    openp = []
    t0 = time.time()
    async def one(p):
        ok = await tcp_check(ip, p, 1.2, sem)
        if ok:
            openp.append(p)
            print("OPEN", ip, p, flush=True)
    await asyncio.gather(*(one(p) for p in range(1, 65536)))
    w({"kind": "fullscan", "ip": ip, "open": sorted(openp), "secs": int(time.time() - t0)})
    print("FULLSCAN done", ip, sorted(openp), int(time.time() - t0), flush=True)

async def sweep24(cidr):
    hosts = [cidr.rsplit(".", 1)[0] + "." + str(i) for i in range(1, 255)]
    ports = [22, 80, 443, 3389, 8080, 8088, 25, 5985, 5986, 445, 111, 9400, 9100, 10250]
    sem = asyncio.Semaphore(500)
    hits = []
    async def one(ip, p):
        ok = await tcp_check(ip, p, 1.0, sem)
        if ok:
            hits.append((ip, p))
            print("HIT", ip, p, flush=True)
    await asyncio.gather(*(one(ip, p) for ip in hosts for p in ports))
    w({"kind": "sweep24", "cidr": cidr, "hits": hits})
    print("SWEEP24 done", cidr, len(hits), flush=True)

def tls_variant(ip, port, sni="DEFAULT", alpn=None, ciphers=None, mn=None, mx=None, timeout=6):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if ciphers:
        try: ctx.set_ciphers(ciphers)
        except Exception as e: pass
    if alpn:
        try: ctx.set_alpn_protocols(alpn)
        except Exception: pass
    if mn is not None: ctx.minimum_version = mn
    if mx is not None: ctx.maximum_version = mx
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        sh = None if sni == "DEFAULT" else sni
        wss = ctx.wrap_socket(s, server_hostname=sh)
        cert = None
        try: cert = str(wss.getpeercert())
        except Exception: pass
        wss.close()
        return {"ok": True, "cert": cert[:200]}
    except Exception as e:
        return {"ok": False, "err": type(e).__name__ + ":" + str(e)[:200]}

IP = "20.125.42.21"

async def main():
    w({"kind": "vantage3", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    await full_scan(IP)
    for cidr in ["20.125.42.0/24", "20.97.252.0/24", "20.205.187.0/24"]:
        await sweep24(cidr)

    # TLS variants
    variants = [
        ("no_sni", {"sni": None}),
        ("sni_ip", {"sni": IP}),
        ("no_sni_alpn_h2", {"sni": None, "alpn": ["h2"]}),
        ("no_sni_alpn_http11", {"sni": None, "alpn": ["http/1.1"]}),
        ("sni_worker_alpn_http11", {"sni": "e2etestsworker.localhost", "alpn": ["http/1.1"]}),
        ("tls12_single_cipher", {"sni": None, "ciphers": "ECDHE-RSA-AES128-GCM-SHA256", "mn": ssl.TLSVersion.TLSv1_2, "mx": ssl.TLSVersion.TLSv1_2}),
        ("tls12_aes256", {"sni": None, "ciphers": "ECDHE-RSA-AES256-GCM-SHA384", "mn": ssl.TLSVersion.TLSv1_2, "mx": ssl.TLSVersion.TLSv1_2}),
        ("tls12_rsa_aes128", {"sni": None, "ciphers": "AES128-GCM-SHA256", "mn": ssl.TLSVersion.TLSv1_2, "mx": ssl.TLSVersion.TLSv1_2}),
        ("tls13_only", {"sni": None, "mn": ssl.TLSVersion.TLSv1_3, "mx": ssl.TLSVersion.TLSv1_3}),
    ]
    for name, kw in variants:
        r = tls_variant(IP, 443, **kw)
        r.update({"kind": "tlsvar3", "name": name})
        w(r)
        print("VAR3", name, json.dumps(r)[:200], flush=True)

    # openssl legacy variants
    ocmds = [
        ("tls1_2_single", ["openssl", "s_client", "-connect", IP + ":443", "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256", "-showcerts"]),
        ("tls1_0", ["openssl", "s_client", "-connect", IP + ":443", "-tls1", "-cipher", "DEFAULT@SECLEVEL=0", "-showcerts"]),
        ("tls1_1", ["openssl", "s_client", "-connect", IP + ":443", "-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0", "-showcerts"]),
        ("no_sni", ["openssl", "s_client", "-connect", IP + ":443", "-noservername"]),
        ("sni_worker", ["openssl", "s_client", "-connect", IP + ":443", "-servername", "e2etestsworker.localhost"]),
    ]
    for name, cmd in ocmds:
        try:
            p = subprocess.run(cmd, input=b"", capture_output=True, timeout=15)
            out = (p.stdout + b"\n--ERR--\n" + p.stderr).decode("latin1", "replace")
            w({"kind": "osl3", "name": name, "rc": p.returncode, "out": out[:1800]})
            print("OSL3", name, out.replace("\n", " ")[:300], flush=True)
        except Exception as e:
            w({"kind": "osl3", "name": name, "err": repr(e)[:200]})

    # flapping recheck on the 3 known live cells, 3 rounds spaced 4s
    for i in range(3):
        res = {}
        for ip, port in [("20.97.252.251", 443), ("20.205.187.223", 3389), ("20.205.187.223", 443), (IP, 443)]:
            ok = await tcp_check(ip, port, 4.0)
            res["%s:%d" % (ip, port)] = ok
        w({"kind": "flap", "i": i, "res": res})
        print("FLAP", i, res, flush=True)
        await asyncio.sleep(4)

    w({"kind": "done3"})
    print("DONE3")

asyncio.run(main())
