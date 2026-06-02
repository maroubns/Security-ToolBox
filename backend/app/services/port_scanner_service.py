import asyncio, socket, time, uuid, csv, io, json
COMMON_PORTS={21:"FTP",22:"SSH",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",587:"SMTP",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB"}
SCAN_CANCEL: set[str]=set()

def parse_ports(spec: str, max_ports:int) -> list[int]:
    if spec == "common": return sorted(COMMON_PORTS)
    ports=set()
    for part in spec.split(','):
        part=part.strip()
        if not part: continue
        if '-' in part:
            a,b=part.split('-',1); start,end=int(a),int(b)
            if not (1<=start<=end<=65535): raise ValueError("Plage de ports invalide")
            ports.update(range(start,end+1))
        else:
            p=int(part)
            if not (1<=p<=65535): raise ValueError("Port invalide")
            ports.add(p)
        if len(ports)>max_ports: raise ValueError(f"Trop de ports: maximum {max_ports}")
    return sorted(ports)

def resolve_target(target:str)->str:
    return socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)[0][4][0]

async def check_port(ip:str, port:int, timeout:float, sem:asyncio.Semaphore) -> dict:
    async with sem:
        try:
            fut=asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(fut, timeout=timeout)
            writer.close(); await writer.wait_closed()
            return {"port":port,"state":"open","service":COMMON_PORTS.get(port,"unknown")}
        except Exception:
            return {"port":port,"state":"closed","service":COMMON_PORTS.get(port,"unknown")}

async def scan_ports(target:str, port_spec:str, timeout:float, workers:int, max_ports:int) -> dict:
    scan_id=str(uuid.uuid4()); started=time.perf_counter(); ports=parse_ports(port_spec,max_ports); ip=resolve_target(target)
    sem=asyncio.Semaphore(workers)
    tasks=[check_port(ip,p,timeout,sem) for p in ports]
    results=await asyncio.gather(*tasks)
    open_ports=[r for r in results if r["state"]=="open"]
    return {"scan_id":scan_id,"target":target,"resolved_ip":ip,"scanned":len(ports),"open_ports":open_ports,"duration_ms":int((time.perf_counter()-started)*1000)}

def export_results(results:list[dict], fmt:str)->tuple[str,str]:
    if fmt=="json": return "scan-results.json", json.dumps(results, indent=2)
    out=io.StringIO(); writer=csv.DictWriter(out, fieldnames=["port","state","service"]); writer.writeheader(); writer.writerows(results)
    return "scan-results.csv", out.getvalue()
