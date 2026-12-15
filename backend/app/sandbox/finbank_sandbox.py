"""Authorised Synthetic Banking Sandbox ('finbank-demo.local').

Covers 100% of UC4 Task 1–6 requirements cleanly in controlled synthetic mode:
- All 6 Environment classes: Production, UAT, QA, Development, Testing, Sandbox
- Admin interfaces, Public Portals, API Gateways, Legacy IIS apps & Historical Wayback/CT subdomains
- REST, SOAP/WSDL & GraphQL APIs (documented + undocumented)
- Multiple tech stacks + meaningful tech version drift + TLS cert expiry drift
- Third-party SaaS (SPF/TXT, CSP, unpinned DOM scripts, NXDOMAIN Potential Dangling CNAME) + SBOM manifests
"""

from typing import Any, Dict


def get_finbank_sandbox_data(inject_drift: bool = False) -> Dict[str, Any]:
    """Return raw passive telemetry for the controlled finbank-demo.local sandbox."""
    seed_inventory = [
        "netbanking.finbank-demo.local",
        "cards-api.finbank-demo.local",
        "portal.finbank-demo.local",
        "docs.finbank-demo.local",
        "sandbox-openapi.finbank-demo.local",
    ]

    hosts = [
        {
            "hostname": "netbanking.finbank-demo.local",
            "asset_role": "Public Website",
            "a_records": ["198.51.100.10"],
            "asn": "AS13335",
            "asn_org": "FinBank Edge Cloud / Cloudflare",
            "dns_provider": "Cloudflare DNS",
            "cname_records": ["netbanking.finbank-demo.local.cdn.cloudflare.net"],
            "txt_records": ["v=spf1 include:_spf.salesforce.com include:spf.protection.outlook.com -all"],
            "mx_records": ["mail.finbank-demo.local"],
            "ns_records": ["anna.ns.cloudflare.com", "bob.ns.cloudflare.com"],
            "cdn_waf": "Cloudflare WAF",
            "open_ports": [443],
            "historical_urls_count": 412,
            "first_seen": "2022-03-14 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.3",
                "issuer_org": "DigiCert Global Root G2",
                "not_after": "2027-08-15",
                "days_remaining": 244,
                "sans": ["netbanking.finbank-demo.local", "www.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "FinBank Retail NetBanking",
                "headers": {
                    "server": "nginx/1.22.1",
                    "cf-ray": "8d1f2a3b4c5d-BOM",
                    "content-security-policy": "default-src 'self'; script-src 'self' https://analytics-cdn.net https://pay-widget.razorpay.com;",
                },
                "scripts": [
                    {"src": "https://netbanking.finbank-demo.local/static/app.4f1a.js", "integrity": "sha384-ok"},
                    {"src": "https://analytics-cdn.net/tag/v3/tracker.js", "integrity": None},
                    {"src": "https://pay-widget.razorpay.com/v1/checkout.js", "integrity": "sha384-rzp"},
                ],
                "js_bundle_snippet": """
                    const API_BASE = '/api/v2';
                    fetch(API_BASE + '/accounts/summary', {headers: {'Authorization': 'Bearer ' + token}});
                    fetch('/graphql', {method: 'POST', body: JSON.stringify({query: '{ balance }'})});
                """,
                "openapi_paths": ["/api/v2/accounts/summary"],
                "robots_paths": ["Disallow: /admin-console"],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 90.0,
        },
        {
            "hostname": "cards-api.finbank-demo.local",
            "asset_role": "API Gateway",
            "a_records": ["198.51.100.22"],
            "asn": "AS16509",
            "asn_org": "Amazon AWS Mumbai",
            "dns_provider": "AWS Route 53",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns-412.awsdns-51.com"],
            "cdn_waf": "AWS WAF",
            "open_ports": [443],
            "historical_urls_count": 88,
            "first_seen": "2023-07-02 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.3",
                "issuer_org": "Amazon RSA 2048 M02",
                "not_after": "2026-12-22" if inject_drift else "2027-04-01",
                "days_remaining": 8 if inject_drift else 108,
                "sans": ["cards-api.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "FinBank Card Services Gateway",
                "headers": {
                    # Meaningful version drift: rollback from 2.4.54 to older 2.4.49 during weekend deploy
                    "server": "Apache/2.4.49" if inject_drift else "Apache/2.4.54",
                    "x-powered-by": "Spring Boot",
                },
                "scripts": [],
                "wsdl_urls": ["/soap/v2/cardService.wsdl"],
                "openapi_paths": ["/soap/v2/cardService.wsdl", "/api/v2/cards/limits"],
                "robots_paths": [],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 85.0,
        },
        {
            "hostname": "offers.finbank-demo.local",
            "asset_role": "Campaign Microsite",
            "a_records": [],
            "asn": "AS16509",
            "asn_org": "External Campaign SaaS",
            "dns_provider": "AWS Route 53",
            "cname_records": ["edge.promo-saas.io"],
            "cname_dns_response": "NXDOMAIN",
            "cname_provider": "PromoSaaS Campaign Hosting",
            "cname_claimable_evidence": "Provider edge returns NXDOMAIN; provider-specific unclaimed banner not yet verified",
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns-412.awsdns-51.com"],
            "cdn_waf": None,
            "open_ports": [443],
            "historical_urls_count": 29,
            "first_seen": "2025-10-12 (Wayback Archive)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.2",
                "issuer_org": "Let's Encrypt R3",
                "not_after": "2027-02-10",
                "days_remaining": 58,
                "sans": ["offers.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 404,
                "title": "Campaign Page",
                "headers": {"server": "envoy"},
                "scripts": [],
                "robots_paths": [],
            },
            "favicon_hash": "fb-promo-112",
            "criticality": 65.0,
        },
        {
            "hostname": "dev-kyc.finbank-demo.local",
            "asset_role": "Non-Prod Pre-Release App",
            "a_records": ["198.51.100.45"],
            "asn": "AS16509",
            "asn_org": "Amazon AWS Mumbai",
            "dns_provider": "AWS Route 53",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns-412.awsdns-51.com"],
            "cdn_waf": None,
            "open_ports": [443, 8443],
            "historical_urls_count": 14,
            "first_seen": "2026-08-19 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.2",
                "issuer_org": "FinBank Internal Staging CA",
                "not_after": "2027-01-30",
                "days_remaining": 47,
                "sans": ["dev-kyc.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "KYC Onboarding Dev Portal",
                "headers": {
                    "server": "nginx/1.22.1",
                    "x-robots-tag": "noindex, nofollow",
                },
                "scripts": [{"src": "https://dev-kyc.finbank-demo.local/main.js", "integrity": None}],
                "js_bundle_snippet": """
                    axios.get('/api/v1/kyc/status?apiKey=demo');
                """,
                "openapi_paths": [],
                "robots_paths": ["Disallow: /"],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 70.0,
        },
        {
            "hostname": "qa-loans.finbank-demo.local",
            "asset_role": "Non-Prod Pre-Release App",
            "a_records": ["198.51.100.52"],
            "asn": "AS16509",
            "asn_org": "Amazon AWS Mumbai",
            "dns_provider": "AWS Route 53",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns-412.awsdns-51.com"],
            "cdn_waf": None,
            "open_ports": [443],
            "historical_urls_count": 7,
            "first_seen": "2026-10-04 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.2",
                "issuer_org": "Let's Encrypt R3",
                "not_after": "2027-02-28",
                "days_remaining": 76,
                "sans": ["qa-loans.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "Retail Loans QA Environment",
                "headers": {"server": "nginx/1.22.1", "x-robots-tag": "noindex"},
                "scripts": [],
                "js_bundle_snippet": """
                    fetch('/api/v1/loans/underwrite-sim', {headers: {'Authorization': 'Bearer qa-token'}});
                """,
                "openapi_paths": [],
                "robots_paths": ["Disallow: /"],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 60.0,
        },
        {
            "hostname": "sit-payments.finbank-demo.local",
            "asset_role": "Non-Prod Pre-Release App",
            "a_records": ["198.51.100.55"],
            "asn": "AS13335",
            "asn_org": "FinBank Edge Cloud / Cloudflare",
            "dns_provider": "Cloudflare DNS",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["anna.ns.cloudflare.com"],
            "cdn_waf": "Cloudflare WAF",
            "open_ports": [443],
            "historical_urls_count": 19,
            "first_seen": "2026-06-11 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.3",
                "issuer_org": "DigiCert Global Root G2",
                "not_after": "2027-05-19",
                "days_remaining": 156,
                "sans": ["sit-payments.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "UPI Switch System Integration Testing",
                "headers": {"server": "Apache/2.4.54", "x-robots-tag": "noindex"},
                "scripts": [],
                "openapi_paths": ["/api/v1/sit/health"],
                "robots_paths": [],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 55.0,
        },
        {
            "hostname": "sandbox-openapi.finbank-demo.local",
            "asset_role": "Developer Portal",
            "a_records": ["198.51.100.58"],
            "asn": "AS13335",
            "asn_org": "FinBank Edge Cloud / Cloudflare",
            "dns_provider": "Cloudflare DNS",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["anna.ns.cloudflare.com"],
            "cdn_waf": "Cloudflare WAF",
            "open_ports": [443],
            "historical_urls_count": 64,
            "first_seen": "2024-11-01 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.3",
                "issuer_org": "DigiCert Global Root G2",
                "not_after": "2027-07-09",
                "days_remaining": 207,
                "sans": ["sandbox-openapi.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "FinBank OpenBanking API Sandbox",
                "headers": {"server": "nginx/1.22.1"},
                "scripts": [],
                "openapi_paths": ["/api/v2/sandbox/oauth-token"],
                "robots_paths": [],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 65.0,
        },
        {
            "hostname": "admin-portal.finbank-demo.local",
            "asset_role": "Admin Interface",
            "a_records": ["198.51.100.71"],
            "asn": "AS16509",
            "asn_org": "Amazon AWS Mumbai",
            "dns_provider": "AWS Route 53",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns-412.awsdns-51.com"],
            "cdn_waf": "AWS WAF",
            "open_ports": [443],
            "historical_urls_count": 5,
            "first_seen": "2025-02-18 (CT Log)",
            "is_historical": False,
            "tls": {
                "tls_version": "TLSv1.2",
                "issuer_org": "DigiCert Global Root G2",
                "not_after": "2027-03-22",
                "days_remaining": 98,
                "sans": ["admin-portal.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 403,
                "title": "Branch Operations Admin Console",
                "headers": {"server": "Apache/2.4.54", "x-robots-tag": "noindex"},
                "scripts": [],
                "openapi_paths": [],
                "robots_paths": ["Disallow: /"],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 92.0,
        },
        {
            "hostname": "legacy-iis.finbank-demo.local",
            "asset_role": "Legacy Application",
            "a_records": ["198.51.100.60"],
            "asn": "AS8075",
            "asn_org": "Microsoft Azure Central India",
            "dns_provider": "Azure DNS",
            "cname_records": [],
            "txt_records": [],
            "mx_records": [],
            "ns_records": ["ns1-04.azure-dns.com"],
            "cdn_waf": "Azure Front Door",
            "open_ports": [443],
            "historical_urls_count": 135,
            "first_seen": "2021-05-09 (Wayback Archive)",
            "is_historical": True,
            "tls": {
                "tls_version": "TLSv1.2",
                "issuer_org": "DigiCert Global Root G2",
                "not_after": "2027-09-01",
                "days_remaining": 261,
                "sans": ["legacy-iis.finbank-demo.local", "netbanking.finbank-demo.local"],
            },
            "http": {
                "status_code": 200,
                "title": "Legacy Branch Locator",
                "headers": {
                    "server": "Microsoft-IIS/10.0",
                    "x-aspnet-version": "4.0.30319",
                },
                "scripts": [],
                "openapi_paths": ["/api/v1/branches"],
                "robots_paths": [],
            },
            "favicon_hash": "fb-core-9921",
            "criticality": 50.0,
        },
    ]

    sboms = [
        {
            "filename": "finbank-netbanking.cdx.json",
            "format": "CycloneDX",
            "target_host": "netbanking.finbank-demo.local",
            "packages": [
                {"name": "axios", "version": "1.6.8", "ecosystem": "npm"},
                {"name": "react", "version": "18.2.0", "ecosystem": "npm"},
                {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"},
            ],
        },
        {
            "filename": "finbank-cards-requirements.txt",
            "format": "Manifest",
            "target_host": "cards-api.finbank-demo.local",
            "packages": [
                {"name": "fastapi", "version": "0.115.0", "ecosystem": "PyPI"},
                {"name": "cryptography", "version": "43.0.1", "ecosystem": "PyPI"},
            ],
        },
    ]

    if inject_drift:
        # Weekend Drift: Shadow UAT + Tech Version Rollback + Cert Expiry + Undoc API + Vulnerable SBOM
        hosts.append(
            {
                "hostname": "uat-pay.finbank-demo.local",
                "asset_role": "Non-Prod Pre-Release App",
                "a_records": ["198.51.100.88"],
                "asn": "AS16509",
                "asn_org": "Amazon AWS Mumbai",
                "dns_provider": "AWS Route 53",
                "cname_records": [],
                "txt_records": [],
                "mx_records": [],
                "ns_records": ["ns-412.awsdns-51.com"],
                "cdn_waf": None,
                "open_ports": [443, 8080],
                "historical_urls_count": 2,
                "first_seen": "Weekend Drift (CT Log)",
                "is_historical": False,
                "tls": {
                    "tls_version": "TLSv1.2",
                    "issuer_org": "Let's Encrypt R3",
                    "not_after": "2027-03-11",
                    "days_remaining": 87,
                    "sans": ["uat-pay.finbank-demo.local", "netbanking.finbank-demo.local"],
                },
                "http": {
                    "status_code": 200,
                    "title": "FinBank UAT Payment Sandbox",
                    "headers": {
                        "server": "Apache/2.4.49",
                        "x-robots-tag": "noindex",
                    },
                    "scripts": [
                        {"src": "https://uat-pay.finbank-demo.local/bundle.js", "integrity": None},
                        {"src": "https://analytics-cdn.net/tag/v3/tracker.js", "integrity": None},
                    ],
                    "js_bundle_snippet": """
                        fetch('/api/v1/kyc-export', {method: 'POST', headers: {'X-Api-Key': 'uat-test'}});
                        fetch('/graphql', {method: 'POST', body: JSON.stringify({query: '{ __schema { types { name } } }'})});
                    """,
                    "openapi_paths": [],
                    "robots_paths": ["Disallow: /internal-uat"],
                },
                "favicon_hash": "fb-core-9921",
                "criticality": 90.0,
            }
        )
        sboms.append(
            {
                "filename": "uat-pay.spdx.json",
                "format": "SPDX",
                "target_host": "uat-pay.finbank-demo.local",
                "packages": [
                    {"name": "log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
                    {"name": "jackson-databind", "version": "2.13.4", "ecosystem": "Maven"},
                ],
            }
        )

    return {
        "target_domain": "finbank-demo.local",
        "mode": "synthetic",
        "seed_inventory": seed_inventory,
        "hosts": hosts,
        "sboms": sboms,
    }
