import socket
import asyncio
from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE
from dns_engine import SecureDNSResolver, ThreatIntelManager

# Initialize Threat Intel & Engine
threat_mgr = ThreatIntelManager()
threat_mgr.load_static_blacklist(["malicious-c2.com", "phishing-site.org"])
resolver = SecureDNSResolver(threat_intel=threat_mgr)

class UDPDNSServerProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        print("[+] DNS Server Listening on UDP port 5353...")

    def datagram_received(self, data, addr):
        asyncio.create_task(self.handle_query(data, addr))

    async def handle_query(self, data, addr):
        try:
            request = DNSRecord.parse(data)
            qname = str(request.q.qname)
            qtype = QTYPE[request.q.qtype]

            # Run through Security Pipeline
            result = await resolver.resolve_query(qname, qtype=qtype, transport="UDP")
            
            # Construct Wire-Format Response
            reply = DNSRecord(
                DNSHeader(id=request.header.id, qr=1, aa=1, ra=1),
                q=request.q
            )

            if result["action"] == "ALLOW":
                reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.A, rdata=A(result["resolved_ip"]), ttl=60))
            else:
                # Sinkhole / Blocked
                reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.A, rdata=A("0.0.0.0"), ttl=10))

            self.transport.sendto(reply.pack(), addr)
        except Exception as e:
            print(f"[-] Error processing packet: {e}")

async def start_dns_listener():
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: UDPDNSServerProtocol(),
        local_addr=('0.0.0.0', 5353)
    )

if __name__ == "__main__":
    loop = asyncio.get_event_loop()
    loop.run_until_complete(start_dns_listener())
    loop.run_forever()