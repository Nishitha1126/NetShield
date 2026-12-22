from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import asyncio
from dns_engine import SecureDNSResolver, ThreatIntelManager

app = FastAPI(title="NetShield DNS Engine API", version="1.0.0")

# Enable CORS for React Dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global State Management
threat_manager = ThreatIntelManager()
dns_resolver = SecureDNSResolver(threat_intel=threat_manager)
query_logs: List[dict] = []

class STIXIngestRequest(BaseModel):
    stix_bundle: dict

class QueryRequest(BaseModel):
    domain: str
    qtype: Optional[str] = "A"
    transport: Optional[str] = "UDP"

@app.on_event("startup")
async def startup_event():
    # Pre-load initial threat intel
    threat_manager.load_static_blacklist([
        "malicious-c2-server.com",
        "phishing-fake-bank.net"
    ])

@app.get("/api/v1/stats")
async def get_system_stats():
    total_queries = len(query_logs)
    blocked_queries = sum(1 for q in query_logs if q["action"] == "BLOCK")
    return {
        "total_queries": total_queries,
        "blocked_queries": blocked_queries,
        "allowed_queries": total_queries - blocked_queries,
        "active_threat_rules": len(threat_manager.blacklisted_domains) + len(threat_manager.stix_taxii_iocs),
        "status": "OPERATIONAL",
        "avg_latency_ms": round(sum(q["latency_ms"] for q in query_logs) / max(1, total_queries), 2)
    }

@app.post("/api/v1/dns/resolve")
async def resolve_dns_endpoint(query: QueryRequest):
    result = await dns_resolver.resolve_query(query.domain, qtype=query.qtype, transport=query.transport)
    query_logs.insert(0, result)
    if len(query_logs) > 500:
        query_logs.pop()
    return result

@app.get("/api/v1/dns/logs")
async def get_dns_logs():
    return query_logs[:50]

@app.post("/api/v1/threats/stix-ingest")
async def ingest_stix_feed(payload: STIXIngestRequest):
    threat_manager.ingest_stix_taxii_feed(payload.stix_bundle)
    return {"status": "SUCCESS", "message": "STIX 2.1 Threat Intel Ingested Successfully"}