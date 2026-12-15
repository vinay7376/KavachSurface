"""Passive CMS & JavaScript Framework Fingerprinting Engine.

Strictly non-destructive and evidence-backed:
- Never executes downloaded JavaScript.
- Strips visible prose body text before matching framework signatures so mentioning
  'React' or 'WordPress' in article text does not trigger false detections.
- Assigns Verified states cleanly: Confirmed (>=2 corroborated structural signals),
  Probable (1 strong technical header/meta/bootstrap marker), Unknown / Requires Validation
  (single weak heuristic).
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup

from ..models import VerificationStatus


def _pick_status(signals: List[Tuple[str, str, bool]]) -> Tuple[VerificationStatus, float]:
    """Derive VerificationStatus & confidence from list of (evidence_type, value, is_strong)."""
    strong_count = sum(1 for _, _, strong in signals if strong)
    unique_types = len({etype for etype, _, _ in signals})
    if unique_types >= 2 and strong_count >= 1:
        return VerificationStatus.CONFIRMED, 0.94
    if strong_count >= 1:
        return VerificationStatus.PROBABLE, 0.78
    return VerificationStatus.UNKNOWN, 0.48


def detect_cms_fingerprints(
    host: str,
    headers: Dict[str, str],
    html_raw: str,
    source_url: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Detect WordPress, Drupal, Joomla, Magento, and Shopify from passive HTTP/HTML telemetry."""
    hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
    hdrs_low = {k: v.lower() for k, v in hdrs.items()}
    soup = BeautifulSoup((html_raw or "")[:150_000], "html.parser")
    url = source_url or f"https://{host}/"

    meta_generators = [
        str(m.get("content", "")).strip()
        for m in soup.find_all("meta", attrs={"name": re.compile(r"^generator$", re.I)})
        if m.get("content")
    ]
    asset_urls = [str(s.get("src", "")) for s in soup.find_all("script", src=True)] + [
        str(l.get("href", "")) for l in soup.find_all("link", href=True)
    ]
    asset_blob = "\n".join(asset_urls).lower()
    inline_scripts = "\n".join(s.get_text() or "" for s in soup.find_all("script") if not s.get("src"))
    script_types = [str(s.get("type", "")).lower() for s in soup.find_all("script") if s.get("type")]

    findings: List[Dict[str, Any]] = []

    def _add(product: str, vendor: str, version: Optional[str], sigs: List[Tuple[str, str, bool]]):
        if not sigs:
            return
        status, conf = _pick_status(sigs)
        cpe_ver = version or "*"
        prod_slug = product.lower().replace(".", "").replace(" ", "_")
        proof_parts = [f"{t}={v}" for t, v, _ in sigs]
        findings.append(
            {
                "product": product.lower(),
                "vendor": vendor,
                "version": version,
                "cpe": f"cpe:2.3:a:{vendor.lower()}:{prod_slug}:{cpe_ver}:*:*:*:*:*:*:*",
                "category": "CMS / E-Commerce",
                "verification_status": status,
                "confidence": conf,
                "evidence_type": "+".join(sorted({t for t, _, _ in sigs})),
                "source_url": url,
                "raw_evidence": f"{product} passive telemetry ({status.value}): " + " | ".join(proof_parts),
            }
        )

    # 1. WordPress
    wp_sigs: List[Tuple[str, str, bool]] = []
    wp_ver: Optional[str] = None
    for mg in meta_generators:
        if "wordpress" in mg.lower():
            m = re.search(r"wordpress\s+([0-9]+(?:\.[0-9]+)*)", mg, re.I)
            if m:
                wp_ver = m.group(1)
            wp_sigs.append(("MetaGenerator", mg, True))
    if any(tok in asset_blob for tok in ("/wp-content/", "/wp-includes/")):
        wp_sigs.append(("AssetPath", "References /wp-content/ or /wp-includes/ static assets", True))
    if "x-pingback" in hdrs_low or "api.w.org" in hdrs_low.get("link", ""):
        wp_sigs.append(("HTTPHeader", hdrs_low.get("link") or hdrs_low.get("x-pingback", ""), True))
    _add("WordPress", "WordPress", wp_ver, wp_sigs)

    # 2. Drupal
    dp_sigs: List[Tuple[str, str, bool]] = []
    dp_ver: Optional[str] = None
    for mg in meta_generators:
        if "drupal" in mg.lower():
            m = re.search(r"drupal\s+([0-9]+(?:\.[0-9]+)*)", mg, re.I)
            if m:
                dp_ver = m.group(1)
            dp_sigs.append(("MetaGenerator", mg, True))
    if any(k in hdrs_low for k in ("x-drupal-cache", "x-drupal-dynamic-cache")) or "drupal" in hdrs_low.get("x-generator", ""):
        dp_sigs.append(("HTTPHeader", hdrs_low.get("x-generator") or "X-Drupal-Cache", True))
    if any(tok in asset_blob for tok in ("/sites/default/files/", "/core/misc/drupal.js")):
        dp_sigs.append(("AssetPath", "References Drupal /sites/default/files/ or core/misc/drupal.js", True))
    _add("Drupal", "Drupal", dp_ver, dp_sigs)

    # 3. Joomla
    jm_sigs: List[Tuple[str, str, bool]] = []
    jm_ver: Optional[str] = None
    for mg in meta_generators:
        if "joomla" in mg.lower():
            m = re.search(r"joomla!?\s*([0-9]+(?:\.[0-9]+)*)", mg, re.I)
            if m:
                jm_ver = m.group(1)
            jm_sigs.append(("MetaGenerator", mg, True))
    if "joomla" in hdrs_low.get("x-content-encoded-by", ""):
        jm_sigs.append(("HTTPHeader", hdrs.get("x-content-encoded-by", ""), True))
    if any(tok in asset_blob for tok in ("/media/system/js/", "/media/jui/", "/components/com_")):
        jm_sigs.append(("AssetPath", "References Joomla /media/system/js/ or /components/com_", True))
    _add("Joomla", "Joomla", jm_ver, jm_sigs)

    # 4. Magento
    mg_sigs: List[Tuple[str, str, bool]] = []
    if any(k in hdrs_low for k in ("x-magento-tags", "x-magento-cache-debug", "x-magento-vary")):
        mg_sigs.append(("HTTPHeader", "X-Magento-* response header present", True))
    if "/static/version" in asset_blob and "/frontend/" in asset_blob:
        mg_sigs.append(("AssetPath", "Magento versioned /static/version*/frontend/ assets", True))
    if "text/x-magento-init" in script_types or "mage/cookies" in inline_scripts.lower():
        mg_sigs.append(("DOMScriptTag", "text/x-magento-init / mage/cookies module", True))
    _add("Magento", "Adobe", None, mg_sigs)

    # 5. Shopify
    sh_sigs: List[Tuple[str, str, bool]] = []
    if any(k in hdrs_low for k in ("x-shopify-stage", "x-shopid")) or "shopify" in hdrs_low.get("powered-by", ""):
        sh_sigs.append(("HTTPHeader", "X-Shopify-Stage / X-ShopId header", True))
    if "cdn.shopify.com" in asset_blob:
        sh_sigs.append(("AssetPath", "cdn.shopify.com static asset host", True))
    if "shopify.theme" in inline_scripts.lower():
        sh_sigs.append(("InlineBootstrap", "Shopify.theme bootstrap object", False))
    _add("Shopify", "Shopify", None, sh_sigs)

    return findings


def detect_js_framework_fingerprints(
    host: str,
    headers: Dict[str, str],
    html_raw: str,
    js_bundle_snippet: str = "",
    source_url: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Passively detect React, Next.js, Vue, Nuxt, Angular, and Svelte without executing JS.

    Distinguishes technical framework telemetry (DOM attributes, bootstrap script IDs, asset URLs,
    bundle symbols) from plain prose words in HTML body text.
    """
    hdrs = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    soup = BeautifulSoup((html_raw or "")[:150_000], "html.parser")
    url = source_url or f"https://{host}/"

    script_srcs = [str(s.get("src", "")) for s in soup.find_all("script", src=True)]
    link_hrefs = [str(l.get("href", "")) for l in soup.find_all("link", href=True)]
    asset_blob = "\n".join(script_srcs + link_hrefs).lower()
    inline_scripts = "\n".join(s.get_text() or "" for s in soup.find_all("script") if not s.get("src"))
    bundle_and_inline = f"{inline_scripts}\n{js_bundle_snippet or ''}"
    element_attrs = [el.attrs for el in soup.find_all(True) if el.attrs]

    findings: List[Dict[str, Any]] = []

    def _add_js(product: str, vendor: str, version: Optional[str], sigs: List[Tuple[str, str, bool]]):
        if not sigs:
            return
        status, conf = _pick_status(sigs)
        cpe_ver = version or "*"
        prod_slug = product.lower().replace(".", "").replace(" ", "_")
        proof_parts = [f"{t}={v}" for t, v, _ in sigs]
        findings.append(
            {
                "product": product.lower(),
                "vendor": vendor,
                "version": version,
                "cpe": f"cpe:2.3:a:{vendor.lower()}:{prod_slug}:{cpe_ver}:*:*:*:*:*:*:*",
                "category": "JavaScript Framework",
                "verification_status": status,
                "confidence": conf,
                "evidence_type": "+".join(sorted({t for t, _, _ in sigs})),
                "source_url": url,
                "raw_evidence": f"{product} passive telemetry ({status.value}): " + " | ".join(proof_parts),
            }
        )

    # 1. Next.js
    next_sigs: List[Tuple[str, str, bool]] = []
    if soup.find("script", attrs={"id": "__NEXT_DATA__"}):
        next_sigs.append(("DOMBootstrapId", '<script id="__NEXT_DATA__">', True))
    if "/_next/static/" in asset_blob:
        next_sigs.append(("AssetPath", "/_next/static/ build chunk", True))
    if "next.js" in hdrs.get("x-powered-by", ""):
        next_sigs.append(("HTTPHeader", "X-Powered-By: Next.js", True))
    _add_js("Next.js", "Vercel", None, next_sigs)

    # 2. Nuxt
    nuxt_sigs: List[Tuple[str, str, bool]] = []
    if soup.find(attrs={"id": "__nuxt"}) or "window.__NUXT__" in bundle_and_inline:
        nuxt_sigs.append(("DOMBootstrapId", "__nuxt root / window.__NUXT__ hydration", True))
    if "/_nuxt/" in asset_blob:
        nuxt_sigs.append(("AssetPath", "/_nuxt/ build chunk", True))
    _add_js("Nuxt", "Nuxt", None, nuxt_sigs)

    # 3. React (require technical DOM/script/bundle markers — never body prose)
    react_sigs: List[Tuple[str, str, bool]] = []
    react_ver: Optional[str] = None
    if any("data-reactroot" in attrs or "data-reactid" in attrs for attrs in element_attrs):
        react_sigs.append(("DOMAttribute", "data-reactroot / data-reactid hydration marker", True))
    m_react_url = re.search(r"react(?:-dom)?(?:\.production|\.development)?(?:[@/\-])([0-9]+\.[0-9]+\.[0-9]+)", asset_blob)
    if m_react_url or "react-dom" in asset_blob or "react.production.min.js" in asset_blob:
        if m_react_url:
            react_ver = m_react_url.group(1)
        react_sigs.append(("AssetPath", "react-dom / versioned react script asset", True))
    if re.search(r"__REACT_DEVTOOLS_GLOBAL_HOOK__|ReactDOM\.createRoot|\$\$typeof:\s*Symbol\.for\(['\"]react\.element", bundle_and_inline):
        react_sigs.append(("BundleSymbol", "React runtime / ReactDOM symbol inside JS bundle", False))
    _add_js("React", "Meta", react_ver, react_sigs)

    # 4. Vue
    vue_sigs: List[Tuple[str, str, bool]] = []
    vue_ver: Optional[str] = None
    has_data_v = any(any(re.match(r"^data-v-[a-f0-9]{6,8}$", k) for k in attrs.keys()) for attrs in element_attrs)
    if has_data_v:
        vue_sigs.append(("DOMAttribute", "Vue scoped style attribute data-v-*", True))
    m_vue_url = re.search(r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:[@/\-])([0-9]+\.[0-9]+\.[0-9]+)", asset_blob)
    if m_vue_url or "vue.runtime" in asset_blob or "vue.global" in asset_blob:
        if m_vue_url:
            vue_ver = m_vue_url.group(1)
        vue_sigs.append(("AssetPath", "vue runtime script asset", True))
    if "__VUE__" in bundle_and_inline:
        vue_sigs.append(("BundleSymbol", "window.__VUE__ runtime flag", False))
    _add_js("Vue", "Vue.js", vue_ver, vue_sigs)

    # 5. Angular
    ng_sigs: List[Tuple[str, str, bool]] = []
    ng_ver: Optional[str] = None
    for attrs in element_attrs:
        if "ng-version" in attrs:
            ng_ver = str(attrs["ng-version"]).strip()
            ng_sigs.append(("DOMAttribute", f'ng-version="{ng_ver}"', True))
            break
    if "@angular/core" in bundle_and_inline or "platformBrowserDynamic" in bundle_and_inline:
        ng_sigs.append(("BundleSymbol", "@angular/core runtime symbol", False))
    if soup.find("app-root") and ng_sigs:
        # Same DOM surface as ng-version; requires an independent bundle or asset signal for Confirmed
        ng_sigs.append(("DOMAttribute", "<app-root> host element", False))
    _add_js("Angular", "Google", ng_ver, ng_sigs)

    # 6. Svelte
    sv_sigs: List[Tuple[str, str, bool]] = []
    has_svelte_class = any(
        any(tok.startswith("svelte-") for tok in (attrs.get("class") if isinstance(attrs.get("class"), list) else str(attrs.get("class", "")).split()))
        for attrs in element_attrs
    )
    if has_svelte_class:
        sv_sigs.append(("DOMAttribute", "svelte-* scoped CSS class tokens", False))
    if "/_app/immutable/" in asset_blob:
        sv_sigs.append(("AssetPath", "/_app/immutable/ SvelteKit build asset", True))
    if "SvelteComponent" in bundle_and_inline:
        sv_sigs.append(("BundleSymbol", "SvelteComponent symbol in JS", False))
    _add_js("Svelte", "Svelte", None, sv_sigs)

    return findings
