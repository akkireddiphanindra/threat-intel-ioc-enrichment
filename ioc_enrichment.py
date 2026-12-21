"""Threat Intel IOC Enrichment (demo, synthetic local feed, no network).
Enriches IOCs with confidence, campaign, MITRE mapping and expiry."""
FEED = {
    "203.0.113.45": ("IP", 92, "Credential phishing kit", "T1566.002", "2027-01-15"),
    "micros0ft-secure-login.example": ("Domain", 88, "Brand impersonation", "T1583.001", "2027-01-10"),
    "a1b2c3d4e5f6demo-hash": ("SHA256", 75, "Loader sample (demo)", "T1204.002", "2026-12-31"),
    "198.51.100.10": ("IP", 20, "Shared hosting, low confidence", "-", "2026-12-25"),
}
OBSERVED = ["203.0.113.45", "micros0ft-secure-login.example", "a1b2c3d4e5f6demo-hash", "198.51.100.10", "unknown.example"]

if __name__ == "__main__":
    print("=== Threat Intel IOC Enrichment ===")
    block = []
    for ioc in OBSERVED:
        if ioc not in FEED:
            print(f"{ioc}: NO MATCH - monitor, do not block on absence of intel")
            continue
        kind, conf, campaign, mitre, expiry = FEED[ioc]
        verdict = "BLOCK" if conf >= 70 else "MONITOR"
        if verdict == "BLOCK": block.append(ioc)
        print(f"{ioc} [{kind}] confidence {conf}% campaign='{campaign}' MITRE {mitre} expires {expiry} -> {verdict}")
    print(f"Blocklist candidates ({len(block)}): {', '.join(block)}")
    print("Action: Push to firewall/proxy/EDR only after analyst approval; auto-expire on expiry date.")
