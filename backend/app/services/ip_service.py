import ipaddress

def analyze_ip(value: str, sample_size:int=5) -> dict:
    try:
        if "/" in value:
            net=ipaddress.ip_network(value, strict=False)
            hosts_iter=net.hosts()
            sample=[str(next(hosts_iter)) for _ in range(min(sample_size, max(0, net.num_addresses)))]
            return {"input":value,"valid":True,"type":"network","version":net.version,"details":{"network":str(net),"network_address":str(net.network_address),"broadcast_address":str(net.broadcast_address) if net.version==4 else "N/A","prefix_length":net.prefixlen,"num_addresses":net.num_addresses,"sample_hosts":sample}}
        ip=ipaddress.ip_address(value)
        flags=[name for name, ok in {"private":ip.is_private,"loopback":ip.is_loopback,"multicast":ip.is_multicast,"reserved":ip.is_reserved,"link_local":ip.is_link_local,"global":ip.is_global}.items() if ok]
        return {"input":value,"valid":True,"type":"address","version":ip.version,"details":{"compressed":ip.compressed,"exploded":ip.exploded,"classification":flags}}
    except ValueError as e:
        return {"input":value,"valid":False,"type":"invalid","version":None,"details":{"error":str(e)}}
