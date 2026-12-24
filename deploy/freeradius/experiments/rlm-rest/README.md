# Isolated FreeRADIUS REST accounting prototype

Use FreeRADIUS 3.2.5 with `rlm_rest` and JSON support. The API route is disabled by default. In the isolated API launcher, pass `radius_rest_accounting=True` to `create_app` and bind port 8080 to loopback. Keep the existing single embedded accounting site as the reference arm.

For the REST arm, load `module.conf` from `mods-enabled` in a copied FreeRADIUS configuration. Replace only the `accounting` section of the copied AccountingPlus virtual server with `accounting.conf`. Reuse `ng_embedded_packet`, the existing authentication/EAP sections and the lab NAS client definitions. Use disposable secrets in the lab.

Create `/etc/vpnplus-nextgen/radius-rest-header.conf` in the isolated environment with root ownership, the FreeRADIUS service group and mode `0640`. Its contents are an `update control` section setting `&REST-HTTP-Header := "X-NG-Radius-Token: …"` to the isolated API's token. Keep the file outside the repository and keep debug logging off when using credentials. Keep HTTP bound to loopback and exclude loopback from libcurl proxy environment variables.

Validate with `freeradius -C` against the copied configuration. The REST arm accepts only HTTP 204 after the accounting transaction has committed. A failed transfer, API refusal or any other HTTP status must leave the NAS without an Accounting-Response. Retry at the NAS uses the existing accounting deduplication. No fallback transport runs within the same request.

To switch back, restart the isolated FreeRADIUS process with the unmodified copy of the original site and unload the REST module. The legacy API route is independent of the experiment. No schema change is required.
