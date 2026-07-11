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


def scan_api(api_url):
    """Send a safe GET request and collect basic response details."""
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
        "error": None,
    }

    try:
        normalized_url = normalize_url(api_url)
        start_time = perf_counter()
        response = requests.get(normalized_url, timeout=10)
        end_time = perf_counter()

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
            options_response = requests.options(normalized_url, timeout=10)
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
