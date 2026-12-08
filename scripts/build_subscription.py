"""Build Happ JSON subscriptions from the ordered list in servers.txt."""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


def lines(path):
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def link_profile(line):
    url = urlsplit(line)
    if not url.hostname or not url.username or not url.fragment:
        raise ValueError("Missing address, credentials or profile name")
    params = dict(parse_qsl(url.query, keep_blank_values=True))
    name = unquote(url.fragment)
    network = params.pop("type", "tcp")
    security = params.pop("security", "tls" if url.scheme in ("hy2", "hysteria2") else "none")
    stream = {"network": network, "security": security}

    if security in ("tls", "reality"):
        settings = {}
        for key, field in (("sni", "serverName"), ("fp", "fingerprint"), ("pbk", "publicKey"),
                           ("sid", "shortId"), ("spx", "spiderX")):
            if key in params:
                settings[field] = params.pop(key)
        if "alpn" in params:
            settings["alpn"] = params.pop("alpn").split(",")
        for key in ("insecure", "allowInsecure"):
            if key in params:
                value = params.pop(key).lower()
                if value not in ("0", "false", "1", "true"):
                    raise ValueError(f"Invalid certificate setting for {name}")
                settings["allowInsecure"] = value in ("1", "true")
        stream[security + "Settings"] = settings
    elif security != "none":
        raise ValueError(f"Unsupported security for {name}")

    if url.scheme == "vless":
        user = {"id": unquote(url.username), "encryption": params.pop("encryption", "none")}
        if "flow" in params:
            user["flow"] = params.pop("flow")
        target = {"address": url.hostname, "port": url.port, "users": [user]}
        if not target["port"]:
            raise ValueError(f"Missing VLESS port for {name}")
        outbound = {"protocol": "vless", "settings": {"vnext": [target]}}
        if network in ("tcp", "raw"):
            if params.pop("headerType", "none") != "none":
                raise ValueError(f"Use full JSON for TCP headers on {name}")
        elif network == "ws":
            stream["wsSettings"] = {k: params.pop(k) for k in ("path", "host") if k in params}
        elif network == "grpc":
            mode = params.pop("mode", "gun")
            if mode not in ("gun", "multi"):
                raise ValueError(f"Unsupported gRPC mode for {name}")
            stream["grpcSettings"] = {"multiMode": mode == "multi",
                                      **{k: params.pop(k) for k in ("serviceName", "authority") if k in params}}
        elif network == "xhttp":
            xhttp = {k: params.pop(k) for k in ("path", "mode", "host") if k in params}
            if "extra" in params:
                xhttp["extra"] = json.loads(params.pop("extra"))
            stream["xhttpSettings"] = xhttp
        else:
            raise ValueError(f"Use full JSON for {network} transport on {name}")
    elif url.scheme in ("hy2", "hysteria2"):
        outbound = {"protocol": "hysteria", "settings": {"version": 2, "address": url.hostname,
                                                          "port": url.port or 443}}
        stream["network"] = "hysteria"
        stream["hysteriaSettings"] = {"version": 2, "auth": unquote(url.netloc.rsplit("@", 1)[0])}
        stream["tlsSettings"].setdefault("alpn", ["h3"])
    else:
        raise ValueError(f"Use full Xray JSON for {url.scheme} on {name}")
    if params:
        raise ValueError(f"Use full JSON to preserve these parameters on {name}: {', '.join(params)}")
    return {
        "remarks": name,
        "inbounds": [
            {"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True}},
            {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http"},
        ],
        "outbounds": [{"tag": "proxy", **outbound, "streamSettings": stream}],
    }


def load_profile(root, entry):
    if entry.startswith("configs/happ/") and entry.endswith(".json"):
        path = (root / entry).resolve()
        path.relative_to((root / "configs/happ").resolve())
        profile = json.loads(path.read_text(encoding="utf-8"))
        if not profile.get("remarks") or not profile.get("outbounds"):
            raise ValueError(f"Incomplete Xray profile: {entry}")
        return profile
    return link_profile(entry)


def render(profiles, mark=""):
    tagged = [dict(p, remarks=p["remarks"] + mark) for p in profiles]
    return json.dumps(tagged, ensure_ascii=False, separators=(",", ":")) + "\n"


def watermark(label):
    return "".join("\u200c" if byte & (1 << bit) else "\u200b"
                   for byte in label.encode("utf-8") for bit in range(7, -1, -1))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--users", type=Path, default=Path("users.txt"))
    parser.add_argument("--output", type=Path, default=Path("."))
    args = parser.parse_args()
    profiles = [load_profile(args.root, entry) for entry in lines(args.root / "servers.txt")]
    if not profiles:
        raise ValueError("Empty profile list")
    shared = render(profiles)
    personal = args.output / "out"
    personal.mkdir(parents=True, exist_ok=True)
    if any(personal.iterdir()):
        raise ValueError("Build requires an empty personal output directory")
    for row in lines(args.users):
        token, label, *_ = row.split()
        if not re.fullmatch(r"[a-zA-Z0-9._-]+", token) or token in (".", ".."):
            raise ValueError("Invalid user filename")
        with (personal / token).open("x", encoding="utf-8", newline="\n") as file:
            file.write(render(profiles, watermark(label)))
    for name in ("sub", "A-Link"):
        (args.output / name).write_text(shared, encoding="utf-8", newline="\n")
    print(f"Built {len(profiles)} profiles for {len(list(personal.iterdir()))} personal subscriptions")


if __name__ == "__main__":
    main()
