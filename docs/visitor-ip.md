# Visitor IP addresses

INI Protector tells visitors apart by IP address: failed-login limits, the site
password, IP blocks and the traffic monitor all depend on it. It uses the
address your web server gives PHP (`REMOTE_ADDR`).

If a proxy, load balancer or CDN such as Cloudflare sits in front of the site
and the server does not account for it, every visitor has the *proxy's* address.
Then one person's failed logins lock out everybody, and blocking one visitor
blocks all of them.

## Check whether you need this

1. Open **INI Protector → Utilities → Visitor IP Configuration** and note "Your
   address as recorded here".
2. Compare it with your public address, for example by searching the web for
   "what is my IP".
3. Repeat from a second connection, such as a phone with Wi-Fi off. The recorded
   address should change with the connection.

If both match, nothing needs to be done. Offices, mobile networks and VPNs can
still give several people the same public address. That is normal, and no
setting changes it.

## Option 1: restore the address on the server (recommended)

This fixes the address for WordPress, every plugin and your server's own logs.
On managed hosting, ask your host. The settings screen has a message you can
copy.

Two rules apply everywhere:

- **Only accept the forwarded address from proxies you use.** Accepting it from
  anyone lets visitors choose their own address.
- **Configure the server that receives the proxy's connection.** With two
  servers in a row, such as Nginx in front of Apache, both may need it.

Keep a copy of the file you change. To undo, restore it and reload the server.

### Nginx

```nginx
# One line for each address or range your proxy connects from
set_real_ip_from 203.0.113.10;
real_ip_header X-Forwarded-For;
real_ip_recursive on;
```

Test with `nginx -t`, then reload.
[Official guide](https://nginx.org/en/docs/http/ngx_http_realip_module.html)

### Apache 2.4

```apache
# Needs mod_remoteip
RemoteIPHeader X-Forwarded-For
RemoteIPTrustedProxy 203.0.113.10
```

Use `RemoteIPInternalProxy` instead if the proxy is on your own private network.
Test with `apachectl configtest`, then reload.
[Official guide](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html)

### LiteSpeed and OpenLiteSpeed

In the WebAdmin console, add the proxy's addresses to the allowed list as
trusted, then set **Use Client IP in Header** to **Trusted IP Only**. Do not
choose *Yes*: visitors could then choose their own address.
Official guides:
[LiteSpeed](https://docs.litespeedtech.com/lsws/cp/cpanel/cloudflare/),
[OpenLiteSpeed](https://docs.openlitespeed.org/config/logs/visitorip/)

### Cloudflare

Follow the section for your server, using
[Cloudflare's published ranges](https://www.cloudflare.com/ips/).
[Official guide](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/)

All Cloudflare customers share those ranges. To make sure visits really come
through *your* Cloudflare account, also
[protect your origin](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/).

## Option 2: list the proxy in INI Protector

Use this if the server cannot be changed. It corrects the address for INI
Protector only.

In **Visitor IP Configuration**, enter the addresses or ranges the proxy
connects from, one per line, or use the button that adds Cloudflare's. The
preview shows how your own address would be recorded before anything is saved.

`X-Forwarded-For` is then read only on connections from those addresses, and
from the end nearest your server, so an address the visitor added is ignored.
Public ranges wider than `/10` (IPv4) or `/20` (IPv6) are refused, because
anyone inside a trusted range can claim to be somebody else.

The list can also be set in `wp-config.php`. That line wins over the screen:

```php
define( 'INIPR_TRUSTED_PROXIES', '203.0.113.10, 2001:db8::/32' );
```

After changing where the address comes from, failed-login counts start again and
existing IP blocks may no longer match the same visitors. Review the block list.

## Locked out?

- A login lockout ends by itself, after 15 minutes unless you chose another time.
- If a wrong proxy list causes it, add this line to `wp-config.php` to switch the
  list off, then correct the list in the settings:

  ```php
  define( 'INIPR_TRUSTED_PROXIES', '' );
  ```

- If you cannot edit files, ask your host to add that line, or to rename the
  folder `wp-content/plugins/ini-protector` for a moment. Your settings are kept.

## Old settings

| In `wp-config.php` | What to do |
| --- | --- |
| `SECWP_TRUST_PROXY` | Accepts an address from anyone, so visitors can avoid limits or get someone else blocked. Use option 1 or 2 **before 1.15.0**, which removes it, then delete the line. |
| `SECWP_TRUST_CF_CONNECTING_IP` | Delete the line. Cloudflare works through the proxy list without it. Removed in 1.15.0. |
| `SECWP_TRUSTED_PROXIES` | Rename to `INIPR_TRUSTED_PROXIES`. The old name works until 2.0. |
