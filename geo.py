"""IP geolocation + anonymiser detection.
Uses a local GeoLite2 database if data/GeoLite2-City.mmdb exists, otherwise the free ip-api.com service."""
import ipaddress, math, os, functools, requests

DIR = os.path.dirname(__file__)


def _load_tor():
    try:
        with open(os.path.join(DIR, "data", "tor_exit_nodes.txt")) as f:
            return {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except OSError:
        return set()


TOR = _load_tor()
UNKNOWN = dict(country="Unknown", city="", lat=None, lon=None, anon=False, tor=False, ip="")


@functools.lru_cache(maxsize=512)
def _lookup(ip):
    try:
        a = ipaddress.ip_address(ip)
        private = a.is_private or a.is_loopback
    except ValueError:
        private = True
    out = dict(UNKNOWN, ip=ip, tor=ip in TOR)
    mmdb = os.path.join(DIR, "data", "GeoLite2-City.mmdb")
    try:
        if os.path.exists(mmdb) and not private:
            import geoip2.database
            with geoip2.database.Reader(mmdb) as r:
                c = r.city(ip)
                out.update(country=c.country.name or "Unknown", city=c.city.name or "",
                           lat=c.location.latitude, lon=c.location.longitude)
        else:
            # private/localhost IPs: empty query makes ip-api use your public IP (your real location)
            d = requests.get("http://ip-api.com/json/" + ("" if private else ip),
                             params={"fields": "status,country,city,lat,lon,proxy,hosting"}, timeout=3).json()
            if d.get("status") == "success":
                out.update(country=d["country"], city=d["city"], lat=d["lat"], lon=d["lon"],
                           anon=bool(d.get("proxy") or d.get("hosting")))
    except Exception:
        pass
    out["anon"] = out["anon"] or out["tor"]
    return out


def lookup(ip):
    return dict(_lookup(ip))


def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(a))
