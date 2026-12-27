#!/usr/bin/env python3
"""Resolve the country (and any finer location) of every account seen in a
MitmCat HAR capture of TikTok.

It decodes gzip, brotli, deflate, and zstd response bodies, then:
  * resolves the device owner's country + province/city from request signals,
  * lists every other account with its country (and ip_location when present),
  * lists every tagged location (POI) found on posts, and
  * summarises post-upload regions.

TikTok's core API can be served as "ttzip" (zstd with a PRIVATE dictionary).
Those bodies are unreadable unless the capture was made with a MitmCat build
that forces Accept-Encoding: gzip; this tool reports how many were skipped.

Usage:
    python3 Scripts/resolve_countries.py path/to/capture.har
    python3 Scripts/resolve_countries.py capture.har --json      # machine output
    python3 Scripts/resolve_countries.py capture.har --verbose   # extra detail
"""
import argparse, base64, collections, gzip, json, sys, urllib.parse as up, zlib

# Optional decompressors — only needed for pre-gzip-build captures.
try:
    import brotli
except Exception:
    brotli = None

try:
    import zstandard as zstd
except Exception:
    zstd = None


# ---------------------------------------------------------------------------
# ISO 3166-1 alpha-2 ➜ country name  (compact; unknown codes fall back to UC)
# ---------------------------------------------------------------------------
ISO = {
    "ad":"Andorra","ae":"United Arab Emirates","af":"Afghanistan","ag":"Antigua & Barbuda",
    "al":"Albania","am":"Armenia","ao":"Angola","ar":"Argentina","at":"Austria","au":"Australia",
    "az":"Azerbaijan","ba":"Bosnia & Herzegovina","bb":"Barbados","bd":"Bangladesh","be":"Belgium",
    "bf":"Burkina Faso","bg":"Bulgaria","bh":"Bahrain","bi":"Burundi","bj":"Benin","bn":"Brunei",
    "bo":"Bolivia","br":"Brazil","bs":"Bahamas","bt":"Bhutan","bw":"Botswana","by":"Belarus",
    "bz":"Belize","ca":"Canada","cd":"DR Congo","cf":"Central African Republic","cg":"Congo",
    "ch":"Switzerland","ci":"Côte d'Ivoire","cl":"Chile","cm":"Cameroon","cn":"China",
    "co":"Colombia","cr":"Costa Rica","cu":"Cuba","cv":"Cape Verde","cy":"Cyprus","cz":"Czechia",
    "de":"Germany","dj":"Djibouti","dk":"Denmark","dm":"Dominica","do":"Dominican Republic",
    "dz":"Algeria","ec":"Ecuador","ee":"Estonia","eg":"Egypt","er":"Eritrea","es":"Spain",
    "et":"Ethiopia","fi":"Finland","fj":"Fiji","fr":"France","ga":"Gabon","gb":"United Kingdom",
    "gd":"Grenada","ge":"Georgia","gh":"Ghana","gm":"Gambia","gn":"Guinea","gq":"Equatorial Guinea",
    "gr":"Greece","gt":"Guatemala","gw":"Guinea-Bissau","gy":"Guyana","hk":"Hong Kong",
    "hn":"Honduras","hr":"Croatia","ht":"Haiti","hu":"Hungary","id":"Indonesia","ie":"Ireland",
    "il":"Israel","in":"India","iq":"Iraq","ir":"Iran","is":"Iceland","it":"Italy","jm":"Jamaica",
    "jo":"Jordan","jp":"Japan","ke":"Kenya","kg":"Kyrgyzstan","kh":"Cambodia","km":"Comoros",
    "kn":"Saint Kitts & Nevis","kp":"North Korea","kr":"South Korea","kw":"Kuwait","kz":"Kazakhstan",
    "la":"Laos","lb":"Lebanon","lc":"Saint Lucia","li":"Liechtenstein","lk":"Sri Lanka",
    "lr":"Liberia","ls":"Lesotho","lt":"Lithuania","lu":"Luxembourg","lv":"Latvia","ly":"Libya",
    "ma":"Morocco","mc":"Monaco","md":"Moldova","me":"Montenegro","mg":"Madagascar","mk":"North Macedonia",
    "ml":"Mali","mm":"Myanmar","mn":"Mongolia","mo":"Macao","mr":"Mauritania","mt":"Malta",
    "mu":"Mauritius","mv":"Maldives","mw":"Malawi","mx":"Mexico","my":"Malaysia","mz":"Mozambique",
    "na":"Namibia","ne":"Niger","ng":"Nigeria","ni":"Nicaragua","nl":"Netherlands","no":"Norway",
    "np":"Nepal","nr":"Nauru","nz":"New Zealand","om":"Oman","pa":"Panama","pe":"Peru",
    "pg":"Papua New Guinea","ph":"Philippines","pk":"Pakistan","pl":"Poland","pr":"Puerto Rico",
    "ps":"Palestine","pt":"Portugal","py":"Paraguay","qa":"Qatar","ro":"Romania","rs":"Serbia",
    "ru":"Russia","rw":"Rwanda","sa":"Saudi Arabia","sb":"Solomon Islands","sc":"Seychelles",
    "sd":"Sudan","se":"Sweden","sg":"Singapore","si":"Slovenia","sk":"Slovakia","sl":"Sierra Leone",
    "sn":"Senegal","so":"Somalia","sr":"Suriname","ss":"South Sudan","sv":"El Salvador",
    "sy":"Syria","sz":"Eswatini","td":"Chad","tg":"Togo","th":"Thailand","tj":"Tajikistan",
    "tl":"Timor-Leste","tm":"Turkmenistan","tn":"Tunisia","to":"Tonga","tr":"Türkiye","tt":"Trinidad & Tobago",
    "tw":"Taiwan","tz":"Tanzania","ua":"Ukraine","ug":"Uganda","us":"United States","uy":"Uruguay",
    "uz":"Uzbekistan","vc":"Saint Vincent","ve":"Venezuela","vn":"Vietnam","vu":"Vanuatu",
    "ws":"Samoa","ye":"Yemen","za":"South Africa","zm":"Zambia","zw":"Zimbabwe",
}


def name(code):
    """ISO alpha-2 code ➜ human-readable country name."""
    c = (code or "").strip()
    return ISO.get(c.lower(), c.upper()) if c else ""


# ---------------------------------------------------------------------------
# Body decoding
# ---------------------------------------------------------------------------
def decode_body(resp):
    """Return (bytes|None, encoding_label).

    Tries every available decompressor.  When MitmCat's proxy has already
    transparently decoded the body the _contentEncoding is "identity" and we
    just pass raw bytes through.
    """
    c = resp.get("content", {})
    t = c.get("text")
    if not t:
        return None, (c.get("_contentEncoding") or "identity")

    raw = base64.b64decode(t) if c.get("encoding") == "base64" else t.encode("utf-8", "replace")

    # MitmCat sets _contentEncoding on HAR entries.  Standard HARs use the
    # Content-Encoding from the response headers.
    enc = (c.get("_contentEncoding") or "").lower()
    if not enc:
        for h in resp.get("headers", []):
            if h.get("name", "").lower() == "content-encoding":
                enc = h.get("value", "").lower()
                break
    enc = enc or "identity"

    try:
        if enc == "gzip":
            try:
                return gzip.decompress(raw), enc
            except Exception:
                return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw), enc
        if enc == "br":
            if brotli:
                return brotli.decompress(raw), enc
            return None, "br(no brotli module)"
        if enc == "deflate":
            try:
                return zlib.decompress(raw), enc
            except Exception:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw), enc
        if enc == "zstd":
            if zstd:
                return zstd.ZstdDecompressor().decompress(raw), enc
            return None, "zstd(no zstandard module)"
        if enc == "ttzip":
            # Zstd with TikTok's private dictionary — cannot decompress here.
            return None, "ttzip(needs gzip build)"
        # identity / unknown
        return raw, enc
    except Exception as ex:
        return None, f"{enc}(decode-fail:{type(ex).__name__})"


# ---------------------------------------------------------------------------
# Walker helpers
# ---------------------------------------------------------------------------
def _s(v):
    """Coerce a value to a stripped string; empty on failure."""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, (int, float)):
        return str(v)
    return ""


# Keys that identify a TikTok user struct.
USER_MARK = ("unique_id", "sec_uid", "nickname")
# User-level fields we extract.
USER_FIELDS = (
    "unique_id", "nickname", "account_region", "region", "language",
    "ip_location", "enterprise_verify_reason", "signature",
    # self-declared profile location (AWEUserModel: country/province/city/countryCode/addressName)
    "country", "country_code", "province", "city", "address_name",
)
# Finer-grained (sub-country) location fields, reported separately when present.
SUBREGION_FIELDS = ("country", "country_code", "province", "city", "address_name")


def walk_users(obj, hits):
    """Recursively collect user structs keyed by uid."""
    if isinstance(obj, dict):
        uid = obj.get("uid") or obj.get("uid_str")
        if uid and str(uid).isdigit() and any(k in obj for k in USER_MARK + ("account_region", "region")):
            u = hits[str(uid)]
            for k in USER_FIELDS:
                v = obj.get(k)
                if v and not u.get(k):       # first non-empty wins
                    u[k] = _s(v) if isinstance(v, (str, int, float)) else v
            # TikTok may send ip_location as a dict or string in future
            for k in ("ip_location", "ip_attribution", "show_region", "display_region"):
                v = obj.get(k)
                if v and not u.get(k):
                    u[k] = _s(v) if isinstance(v, (str, int, float)) else str(v)[:200]
        for v in obj.values():
            walk_users(v, hits)
    elif isinstance(obj, list):
        for v in obj:
            walk_users(v, hits)


def make_poi(node, author):
    """Build a POI dict from a node that looks like a tagged location."""
    addr = node.get("address_info") if isinstance(node.get("address_info"), dict) else {}

    def pick(*keys):
        for k in keys:
            for src in (node, addr):
                if isinstance(src, dict) and _s(src.get(k)):
                    return _s(src.get(k))
        return ""

    return {
        "name": pick("poi_name", "name", "keyword"),
        "city": pick("city", "city_name"),
        "province": pick("province", "region_name", "state", "district"),
        "country": pick("country", "nation"),
        "address": pick("address", "simple_addr", "formatted_address"),
        "lat": pick("lat", "latitude"),
        "lng": pick("lng", "lon", "longitude"),
        "poi_id": pick("poi_id", "id"),
        "author_uid": author.get("uid", ""),
        "author_unique_id": author.get("unique_id", ""),
        "author_region": author.get("region", ""),
    }


def walk_pois(node, author, out):
    """Walk the JSON tree collecting tagged locations (POIs) on posts."""
    if isinstance(node, dict):
        a = author
        au = node.get("author")
        if node.get("aweme_id") and isinstance(au, dict):
            a = {
                "uid": _s(au.get("uid")),
                "unique_id": _s(au.get("unique_id")),
                "region": _s(au.get("account_region")) or _s(au.get("region")),
            }
        # Detect POI: direct poi_info, poi_data, or anchors with address_info
        addr = node.get("address_info")
        is_poi = (
            ("poi_name" in node) or ("poi_id" in node)
            or (isinstance(addr, dict) and any(addr.get(k) for k in ("city", "province", "country", "address")))
        )
        if is_poi:
            p = make_poi(node, a)
            if p["name"] or p["city"] or p["address"]:
                out.append(p)
        # Also check poi_data wrapper (aweme-level)
        pd = node.get("poi_data")
        if isinstance(pd, dict) and pd not in (node,):
            walk_pois(pd, a, out)
        for v in node.values():
            if v is not pd:  # don't double-walk poi_data
                walk_pois(v, a, out)
    elif isinstance(obj := node, list):
        for v in obj:
            walk_pois(v, author, out)


def walk_aweme_regions(obj, regions):
    """Collect aweme.region (post upload country) counts."""
    if isinstance(obj, dict):
        if obj.get("aweme_id") and obj.get("region"):
            regions[_s(obj["region"]).upper()] += 1
        for v in obj.values():
            walk_aweme_regions(v, regions)
    elif isinstance(obj, list):
        for v in obj:
            walk_aweme_regions(v, regions)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="Resolve account countries from a MitmCat HAR capture of TikTok."
    )
    ap.add_argument("har", help="Path to the HAR file")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    ap.add_argument("--verbose", "-v", action="store_true", help="Show extra detail")
    args = ap.parse_args()

    with open(args.har, encoding="utf-8") as f:
        har = json.load(f)
    entries = har.get("log", {}).get("entries", [])

    owner_q = collections.Counter()         # account_region from requests
    owner_uid = collections.Counter()       # device uid from requests
    owner_sig = {}                           # extra owner signals
    users = collections.defaultdict(dict)    # uid ➜ fields (from responses)
    pois_raw = []                            # tagged locations found in posts
    aweme_regions = collections.Counter()    # post upload regions
    skipped = collections.Counter()          # encoding we could not decode
    enc_stats = collections.Counter()        # encoding distribution
    decode_ok = 0
    json_ok = 0

    for e in entries:
        req = e.get("request", {})
        qs = dict(up.parse_qsl(up.urlparse(req.get("url", "")).query))

        # --- Owner signals from request params ---
        for k in ("account_region", "sys_region", "current_region", "residence"):
            if qs.get(k):
                owner_q[qs[k].lower()] += 1
        for k in ("uid", "user_id"):
            if qs.get(k, "").isdigit():
                owner_uid[qs[k]] += 1
        for k in ("tz_name", "locale", "language", "carrier_region", "app_language",
                   "timezone_name", "timezone_offset"):
            if qs.get(k) and k not in owner_sig:
                owner_sig[k] = qs[k]

        # --- POST body for uid ---
        pd = req.get("postData", {}).get("text", "")
        if pd.strip().startswith("{"):
            try:
                j = json.loads(pd)
                if str(j.get("uid", "")).isdigit():
                    owner_uid[str(j["uid"])] += 1
            except Exception:
                pass

        # --- Owner signals from request headers ---
        for h in req.get("headers", []):
            nm = h.get("name", "").lower()
            if nm == "x-tt-store-region" and "X-Tt-Store-Region" not in owner_sig:
                owner_sig["X-Tt-Store-Region"] = h.get("value", "")
            if nm.startswith("rpc-persist-pns-region") and "Pns-Region" not in owner_sig:
                owner_sig["Pns-Region"] = h.get("value", "")

        # --- Owner signals from response headers ---
        for h in e.get("response", {}).get("headers", []):
            hn = h.get("name", "").lower()
            if hn == "x-request-ip" and "egress_ip" not in owner_sig:
                owner_sig["egress_ip"] = h.get("value", "")
            if hn == "x-mitmcat-decoded-from" and "decoded_from" not in owner_sig:
                owner_sig["decoded_from"] = h.get("value", "")

        # --- Decode the response body ---
        body, enc = decode_body(e.get("response", {}))
        enc_stats[enc] += 1
        if body is None:
            if "needs gzip" in enc or "no " in enc or "decode-fail" in enc:
                skipped[enc] += 1
            continue
        decode_ok += 1

        try:
            root = json.loads(body)
        except Exception:
            continue  # not JSON (images, protobuf, etc.)
        json_ok += 1

        walk_users(root, users)
        walk_pois(root, {}, pois_raw)
        walk_aweme_regions(root, aweme_regions)

    # --- Assemble results ---
    owner = owner_uid.most_common(1)[0][0] if owner_uid else None
    owner_country = owner_q.most_common(1)[0][0] if owner_q else None

    result = {
        "owner": {
            "uid": owner,
            "country_code": owner_country,
            "country": name(owner_country),
            "signals": owner_sig,
        },
        "profiles": [],
        "pois": [],
        "aweme_regions": dict(aweme_regions.most_common()),
        "stats": {
            "entries": len(entries),
            "decoded": decode_ok,
            "json_bodies": json_ok,
            "skipped": dict(skipped),
            "encodings": dict(enc_stats.most_common()),
        },
    }

    # Deduplicate POIs
    seen_poi = set()
    for p in pois_raw:
        key = (p["author_uid"], p["poi_id"] or p["name"], p["city"])
        if key in seen_poi:
            continue
        seen_poi.add(key)
        result["pois"].append(p)

    # Build profile list
    for uid, u in sorted(users.items()):
        if uid == owner:
            continue
        code = u.get("account_region") or u.get("region") or ""
        entry = {
            "uid": uid,
            "unique_id": u.get("unique_id", ""),
            "nickname": u.get("nickname", ""),
            "account_region": u.get("account_region", ""),
            "region": u.get("region", ""),
            "country_code": code,
            "country": name(code) or "unknown",
        }
        # Include ip_location if present (TikTok's "IP属地" feature)
        for k in ("ip_location", "ip_attribution", "show_region", "display_region"):
            if u.get(k):
                entry[k] = u[k]
        # Self-declared sub-country profile location (AWEUserModel country/province/city).
        # Reported separately from the resolved country_code above.
        sub = {k: u[k] for k in SUBREGION_FIELDS if u.get(k)}
        if sub:
            entry["subregion"] = sub
        if args.verbose:
            entry["language"] = u.get("language", "")
        result["profiles"].append(entry)

    # Count how many profiles carried any sub-country location
    result["stats"]["profiles_with_subregion"] = sum(
        1 for p in result["profiles"] if p.get("subregion")
    )

    # --- Output ---
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return

    s = result["stats"]
    o = result["owner"]

    print(f"HAR: {args.har}")
    print(f"     {s['entries']} entries, {s['decoded']} decoded, {s['json_bodies']} JSON bodies\n")

    print("== Device owner ==")
    print(f"  uid            {o['uid']}")
    print(f"  country        {o['country_code'] or '?'}  ({o['country'] or 'unknown'})")
    for k, v in o["signals"].items():
        print(f"  {k:<14} {v}")

    # Aweme upload regions
    if aweme_regions:
        print(f"\n== Post upload regions ({sum(aweme_regions.values())} posts) ==")
        for code, n in aweme_regions.most_common():
            print(f"  {code:<4} {name(code):<20} {n} posts")

    # Profiles
    with_code = sum(1 for p in result["profiles"] if p["country_code"])
    total = len(result["profiles"])
    print(f"\n== Other profiles ({total} total, {with_code} with country, {total - with_code} unknown) ==")
    if result["profiles"]:
        hdr = f"  {'uid':<20} {'unique_id':<22} {'country':<18}"
        if args.verbose:
            hdr += f" {'lang':<4}"
        hdr += " nickname"
        print(hdr)
        for p in result["profiles"]:
            cstr = (p["country_code"] or "?") + " " + p["country"]
            line = f"  {p['uid']:<20} {p['unique_id'][:21]:<22} {cstr:<18}"
            if args.verbose:
                line += f" {p.get('language', ''):<4}"
            line += f" {p['nickname']}"
            # Show ip_location if present
            for k in ("ip_location", "ip_attribution", "show_region", "display_region"):
                if p.get(k):
                    line += f"  [{k}={p[k]}]"
            # Show self-declared sub-country location if present
            if p.get("subregion"):
                sr = p["subregion"]
                place = " / ".join(
                    str(sr[k]) for k in ("city", "province", "country", "country_code", "address_name")
                    if sr.get(k)
                )
                line += f"  [profile location: {place}]"
            print(line)
        n_sub = result["stats"].get("profiles_with_subregion", 0)
        print(f"\n  {n_sub} of {total} profiles carried any self-declared sub-country location "
              f"(city/province/country).")
    else:
        print("  (none decoded — see stats below)")

    # POIs
    if result["pois"]:
        print(f"\n== Tagged locations in posts ({len(result['pois'])}) ==")
        print("  (a POI is where the author tagged a post — not necessarily where they live)")
        for p in result["pois"]:
            who = ("@" + p["author_unique_id"]) if p["author_unique_id"] else (p["author_uid"] or "?")
            place = " / ".join(x for x in (p["name"], p["city"], p["province"], p["country"]) if x)
            coord = f"  ({p['lat']},{p['lng']})" if p["lat"] and p["lng"] else ""
            addr_line = f"  {p['address']}" if p["address"] and p["address"] != place else ""
            region_tag = f"  [author region: {p['author_region']}]" if p["author_region"] else ""
            print(f"  {who:<22} {place}{coord}{addr_line}{region_tag}")

    # Skipped
    if skipped:
        print("\n== Skipped bodies (not decodable here) ==")
        for enc, n in skipped.items():
            print(f"  {n:>4}  {enc}")
        if any("ttzip" in k for k in skipped):
            print("  → recapture with the gzip-forcing MitmCat build to read these.")
        if any("brotli" in k for k in skipped):
            print("  → install brotli: pip3 install brotli")
        if any("zstandard" in k for k in skipped):
            print("  → install zstandard: pip3 install zstandard")

    # Verbose encoding stats
    if args.verbose:
        print(f"\n== Encoding stats ==")
        for enc, n in enc_stats.most_common():
            print(f"  {n:>4}  {enc}")


if __name__ == "__main__":
    main()
