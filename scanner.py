from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from time import perf_counter
from urllib.parse import urlparse

import requests


def normalize_url(api_url):
    """Validate and normalize the user-provided API URL."""
    parsed = urlparse(api_url)

    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Please enter a complete URL such as https://example.com/api")

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    return api_url


def is_local_host(hostname):
    """Check if the target hostname resolves to a local/private IP address."""
    clean_host = hostname.split(":")[0]
    if clean_host.lower() in {"localhost", "127.0.0.1", "::1"}:
        return True

    try:
        ip_list = socket.getaddrinfo(clean_host, None)
        for item in ip_list:
            ip_str = item[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return True
    except socket.gaierror:
        pass
    return False


def inspect_tls(hostname, port=443):
    """Inspect the SSL/TLS certificate and protocol version of an HTTPS endpoint."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()

                not_after_str = cert.get("notAfter")
                days_left = None
                if not_after_str:
                    try:
                        expire_date = datetime.strptime(
                            not_after_str, "%b %d %H:%M:%S %Y %Z"
                        ).replace(tzinfo=timezone.utc)
                        days_left = (expire_date - datetime.now(timezone.utc)).days
                    except ValueError:
                        days_left = None

                issuer_components = cert.get("issuer", ())
                issuer_name = "Unknown Issuer"
                for item in issuer_components:
                    for key, val in item:
                        if key == "organizationName":
                            issuer_name = val
                            break
                        elif key == "commonName" and issuer_name == "Unknown Issuer":
                            issuer_name = val

                return {
                    "valid": True,
                    "tls_version": tls_version,
                    "issuer": issuer_name,
                    "days_remaining": days_left,
                    "expire_date": not_after_str,
                    "error": None,
                }
    except Exception as exc:
        return {
            "valid": False,
            "tls_version": None,
            "issuer": None,
            "days_remaining": None,
            "expire_date": None,
            "error": str(exc),
        }


def probe_graphql(url, headers=None):
    """Probe for GraphQL endpoint characteristics and introspection availability."""
    result = {"is_graphql": False, "introspection_enabled": False}
    if "graphql" in url.lower():
        result["is_graphql"] = True

    try:
        # Test GraphQL Introspection payload over POST
        payload = {"query": "{ __schema { queryType { name } } }"}
        post_headers = dict(headers or {})
        post_headers["Content-Type"] = "application/json"

        resp = requests.post(url, json=payload, headers=post_headers, timeout=5)
        if resp.status_code == 200:
            result["is_graphql"] = True
            try:
                data = resp.json()
                if "data" in data and "__schema" in data["data"]:
                    result["introspection_enabled"] = True
            except ValueError:
                pass
    except requests.exceptions.RequestException:
        pass

    return result


def probe_soap_wsdl(url, headers=None):
    """Probe for SOAP / WSDL service availability."""
    result = {"is_soap": False, "wsdl_found": False}
    if "wsdl" in url.lower():
        result["is_soap"] = True
        result["wsdl_found"] = True
        return result

    try:
        wsdl_url = url + ("&wsdl" if "?" in url else "?wsdl")
        resp = requests.get(wsdl_url, headers=headers, timeout=5)
        if resp.status_code == 200 and ("xml" in resp.headers.get("Content-Type", "").lower() or "<wsdl:definitions" in resp.text.lower()):
            result["is_soap"] = True
            result["wsdl_found"] = True
    except requests.exceptions.RequestException:
        pass

    return result


COMMON_DISCOVERY_PATHS = [
    "/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/api-docs",
    "/health",
    "/status",
    "/docs",
]


def discover_endpoints(api_url, headers=None):
    """Concurrently probe for OpenAPI documentation schemas and health endpoints."""
    discovered = []
    parsed = urlparse(api_url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    def check_path(path):
        target = base + path
        try:
            resp = requests.get(target, headers=headers, timeout=3)
            if resp.status_code in (200, 301, 302):
                return {"path": path, "url": target, "status": resp.status_code}
        except requests.exceptions.RequestException:
            pass
        return None

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(check_path, path) for path in COMMON_DISCOVERY_PATHS]
        for future in futures:
            res = future.result()
            if res:
                discovered.append(res)

    return discovered


def scan_api(api_url, custom_headers=None, http_method=None):
    """Send safe concurrent requests and collect comprehensive API security metadata."""
    result = {
        "api_url": api_url,
        "status_code": None,
        "response_time": None,
        "is_json": False,
        "reachable": False,
        "headers": {},
        "server_header": None,
        "allow_methods": None,
        "cors_origin": None,
        "cors_credentials": None,
        "set_cookie_headers": [],
        "rate_limit_limit": None,
        "rate_limit_remaining": None,
        "rate_limit_retry_after": None,
        "is_local_host": False,
        "tls_info": None,
        "graphql_info": {"is_graphql": False, "introspection_enabled": False},
        "soap_info": {"is_soap": False, "wsdl_found": False},
        "discovered_endpoints": [],
        "response_sample": None,
        "method_used": http_method or "GET",
        "error": None,
    }

    req_headers = dict(custom_headers or {})

    try:
        normalized_url = normalize_url(api_url)
        parsed = urlparse(normalized_url)
        hostname = parsed.hostname or parsed.netloc.split(":")[0]
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        result["is_local_host"] = is_local_host(hostname)

        # Execute network probes concurrently for high efficiency
        with ThreadPoolExecutor(max_workers=5) as executor:
            tls_future = (
                executor.submit(inspect_tls, hostname, port)
                if parsed.scheme == "https"
                else None
            )
            gql_future = executor.submit(probe_graphql, normalized_url, req_headers)
            soap_future = executor.submit(probe_soap_wsdl, normalized_url, req_headers)
            disc_future = executor.submit(discover_endpoints, normalized_url, req_headers)

            start_time = perf_counter()
            method_to_use = (http_method or "GET").upper()
            if method_to_use == "POST":
                response = requests.post(normalized_url, headers=req_headers, timeout=10)
            elif method_to_use == "HEAD":
                response = requests.head(normalized_url, headers=req_headers, timeout=10)
            else:
                response = requests.get(normalized_url, headers=req_headers, timeout=10)

                # Fallback to POST if GET returns Method Not Allowed (405)
                if response.status_code == 405:
                    try:
                        post_resp = requests.post(normalized_url, headers=req_headers, timeout=5)
                        if post_resp.status_code != 405:
                            response = post_resp
                            result["method_used"] = "POST (Fallback)"
                    except requests.exceptions.RequestException:
                        pass

            end_time = perf_counter()

            if tls_future:
                result["tls_info"] = tls_future.result()
            result["graphql_info"] = gql_future.result()
            result["soap_info"] = soap_future.result()
            result["discovered_endpoints"] = disc_future.result()

        result["status_code"] = response.status_code
        result["response_time"] = round(end_time - start_time, 3)
        result["reachable"] = True
        result["headers"] = dict(response.headers)
        result["server_header"] = response.headers.get("Server")
        result["allow_methods"] = response.headers.get("Allow")
        result["cors_origin"] = response.headers.get("Access-Control-Allow-Origin")
        result["cors_credentials"] = response.headers.get(
            "Access-Control-Allow-Credentials"
        )
        result["rate_limit_limit"] = response.headers.get("X-RateLimit-Limit")
        result["rate_limit_remaining"] = response.headers.get("X-RateLimit-Remaining")
        result["rate_limit_retry_after"] = response.headers.get("Retry-After")
        result["response_sample"] = response.text[:4096] if hasattr(response, "text") else ""

        try:
            set_cookie_headers = response.raw.headers.get_all("Set-Cookie")
            result["set_cookie_headers"] = set_cookie_headers or []
        except AttributeError:
            set_cookie_header = response.headers.get("Set-Cookie")
            if set_cookie_header:
                result["set_cookie_headers"] = [set_cookie_header]

        content_type = response.headers.get("Content-Type", "").lower()
        if "application/json" in content_type:
            result["is_json"] = True
        else:
            try:
                response.json()
                result["is_json"] = True
            except ValueError:
                result["is_json"] = False

        try:
            options_response = requests.options(normalized_url, headers=req_headers, timeout=5)
            allow_header = options_response.headers.get("Allow")
            if allow_header:
                result["allow_methods"] = allow_header
        except requests.exceptions.RequestException:
            pass

    except requests.exceptions.Timeout:
        result["error"] = "Connection timeout. The API did not respond in time."
    except requests.exceptions.SSLError:
        result["error"] = "SSL error. The HTTPS certificate could not be verified."
    except requests.exceptions.ConnectionError:
        result["error"] = "Connection refused or API not reachable."
    except requests.exceptions.RequestException as exc:
        result["error"] = f"Request failed: {exc}"
    except ValueError as exc:
        result["error"] = str(exc)

    return result



