"""Render selected provider routes and the service-only PostgreSQL socket."""

from __future__ import annotations

from pathlib import Path

from heming.support_installation import ADMIN, PG_ROUTE, WORKER_ROUTES

from .cccc import ORIGIN, ROUTE
from .services import PORTS

_ROUTES = {
    "forgejo": (
        3000,
        r"^/(api/healthz|api/v1/(user|repos/[^/]+/[^/]+(/(branches|git|commits|contents)(/.*)?)?)|[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+\.git/(info/refs|git-upload-pack|git-receive-pack))$",
    ),
    "stalwart": (8080, r"^/(\.well-known/jmap|jmap(/session)?/?)$"),
    "observer": (8002, r"^/(health|v1/(models|responses|chat/completions))$"),
}


def render(
    enabled: list[str], *, destination: Path = Path("/run/heming-nginx.conf")
) -> None:
    """Write a private nginx configuration for exactly the selected services.

    Parameters
    ----------
    enabled
        Bundled service identifiers.
    destination
        Private configuration file for this proxy.
    """
    config = (
        """
load_module /usr/lib/nginx/modules/ngx_stream_module.so;
pid /run/heming-nginx.pid;
worker_processes 1;
error_log stderr warn;
events {}
"""
        + f"""
stream {{
  server {{
    listen unix:{PG_ROUTE}/.s.PGSQL.5432;
    proxy_pass 127.0.0.1:5432;
  }}
}}
"""
        + """
http {
  access_log off;
  client_max_body_size 64m;
  client_body_temp_path /tmp/client;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  proxy_http_version 1.1;
  proxy_buffering off;
  proxy_request_buffering off;
  proxy_read_timeout 1h;
"""
    )
    if "cccc" in enabled:
        # Match the original request target, preserving the signed bytes. A
        # normalized location alone would also match encoded or traversed paths.
        config += f"""
  log_format cccc_route '$server_addr $request_method $uri $upstream_status';
  map "$request_method:$request_uri" $cccc_client {{
    default 0;
    ~^GET:/v1/cccc/(identity|stream)([?].*)?$ 1;
    ~^POST:/v1/cccc/(challenge|rpc)([?].*)?$ 1;
  }}
  server {{
    listen 8849 ssl;
    set $observe_chat 0;
    error_log stderr emerg;
    ssl_certificate {ADMIN}/cccc-cert.pem;
    ssl_certificate_key {ADMIN}/cccc-key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    if (!-f {ROUTE}) {{ return 503; }}
    if (!-f {WORKER_ROUTES}/$server_addr/cccc) {{ return 403; }}
    if ($cccc_client = 0) {{ return 403; }}
    if (-f /run/heming-cccc-observe) {{ set $observe_chat 1; }}
    access_log /run/heming-cccc-routes.log cccc_route if=$observe_chat;
    client_max_body_size 1m;
    client_body_timeout 10s;
    send_timeout 30s;
    location / {{
      proxy_connect_timeout 3s;
      proxy_read_timeout 30s;
      proxy_send_timeout 10s;
      proxy_intercept_errors on;
      error_page 301 302 303 307 308 = @reject_redirect;
      proxy_set_header Connection "";
      proxy_pass {ORIGIN};
    }}
    location @reject_redirect {{ return 502; }}
  }}
"""
    for name in enabled:
        if name not in _ROUTES:
            continue
        worker, pattern = _ROUTES[name]
        port = 10081 if name == "stalwart" else PORTS[name]
        origin = f"http://127.0.0.1:{port}"
        config += f"""
  server {{
    listen {worker};
    if (!-f {WORKER_ROUTES}/$server_addr/{name}) {{ return 403; }}
    location ~ {pattern} {{
      proxy_set_header Origin {origin};
      proxy_set_header Referer {origin}/;
      proxy_set_header Host 127.0.0.1:{port};
      proxy_pass {origin};
    }}
    location / {{ return 403; }}
  }}
"""
    destination.write_text(config + "}\n")
