# woodhouse-sign

Signing primitives, the client catalogue index format, and the build-host CLI
for the Woodhouse client store (see `CLIENT-STORE-PLAN.md`, sections 5, 6, 12a).

- `sign` - ML-DSA-65 (FIPS 204) keys and detached signatures, with a
  caller-supplied FIPS 204 context string per use. Byte-compatible with the
  woodhouse-os update manifest code (context `woodhouse-os manifest v1`).
- `catalogue` - `ClientManifest`, `Index`, `SignIndex`/`VerifyIndex`,
  `PermissionGrowth`, semver helpers.
- `cmd/whcatalogue` - maintains and signs a catalogue repo on the build host.

## Key format

- Public key file (`catalogue.pub`): base64 of the FIPS 204 public key
  encoding, plus a newline.
- Private key file (`catalogue.key`, mode 0600): base64 of the 32-byte seed,
  plus a newline.
- Signature (`index.json.sig`): detached, base64 text, randomized signing.
- Index signatures use context `woodhouse-catalogue index v1`. The catalogue
  key is separate from the OS manifest key.
- Core embeds up to two public keys (current and next) for rotation; a
  signature from either verifies.

## Index format

`channels/<channel>/index.json` plus `index.json.sig`:

```json
{
  "schema": 1,
  "channel": "beta",
  "serial": 42,
  "issued": "2027-01-01T00:00:00Z",
  "expires": "2027-01-31T00:00:00Z",
  "clients": [
    {
      "id": "woodhouse-sonos",
      "versions": [
        {
          "version": "1.2.0",
          "image": "ghcr.io/example/woodhouse-sonos@sha256:<64 hex>",
          "published": "2027-01-01T00:00:00Z",
          "manifest": {
            "id": "woodhouse-sonos",
            "name": "Sonos",
            "kind": "bridge",
            "description": "Sonos speakers",
            "core_api": ">=2.0 <3",
            "permissions": { "network": "host", "devices": [] },
            "config_schema": { "type": "object", "properties": {} },
            "companions": [],
            "discover": { "usb": [], "mdns": [], "ssdp": ["urn:schemas-upnp-org:device:ZonePlayer:1"] }
          }
        }
      ]
    }
  ],
  "revoked": [
    { "image": "ghcr.io/example/woodhouse-sonos@sha256:<64 hex>", "reason": "known bad" }
  ]
}
```

Rules enforced by `Index.Validate`: schema 1; unique client ids; unique
versions per client; versions are `X.Y.Z` or `X.Y.Z-rc.N`; images are
digest-pinned; manifest id equals client id; `expires` after `issued`.
`VerifyIndex` additionally rejects a bad signature (`ErrBadSignature`), an
index for another channel than the one asked for (`ErrWrongChannel`), an
expired index (`ErrExpired`) and a serial below the minimum seen
(`ErrRollback`); all are matchable with `errors.Is`.

The per-client manifest is `woodhouse-client.json` in each client repo, baked
into the image as the compact-JSON OCI label `io.woodhouse.client`. Ids are
lowercase `[a-z0-9-]`; `woodhouse-*` is reserved for official clients.

## CLI

Runs on the build host; the key never leaves it. The tool never commits or
pushes: a script publishes the repo directory afterwards.

```
whcatalogue keygen  -dir DIR
whcatalogue add     -repo DIR -channel C -image REF:VERSION [-allow-permission-growth] [-key KEY] [-expires 30d]
whcatalogue sign    -repo DIR -channel C -key KEY [-expires 30d]
whcatalogue promote -repo DIR -from C1 -to C2 -client ID -version V -key KEY [-allow-permission-growth] [-expires 30d]
whcatalogue resign  -repo DIR -key KEY [-channel all] [-expires 30d]
whcatalogue revoke  -repo DIR -channel C -image REF@sha256:... -reason TEXT -key KEY [-expires 30d]
whcatalogue layers  -repo DIR -channel C -key KEY [-expires 30d]
whcatalogue verify  -pub PUB[,PUB2] [-min-serial N] FILE.json
whcatalogue show    -repo DIR -channel C
```

`add` resolves the tag to the multi-arch index digest (anonymous for public
images, docker login credentials for private), requires linux/amd64 and
linux/arm64, requires an identical, valid `io.woodhouse.client` label on both,
checks the tag is the version, refuses an existing version, and refuses
permission growth over the client's latest version in that channel unless
`-allow-permission-growth` is given. Without `-key` the index is written
unsigned (any old `.sig` is removed); `sign` or `add -key` signs it.

`add` also records each version's compressed image layers (digest and size,
manifest order) per platform under `layers`, so core can show pull progress
against a known total and count layers the engine already has. `layers`
backfills versions that lack them: it fetches each pinned index digest, fills
`layers` for linux/amd64 and linux/arm64, leaves versions that already have
layers alone, then signs. If nothing needs filling it says so and does not bump
the serial.

## Release flow (plan section 6.1)

1. A client repo tags `vX.Y.Z`; its CI pushes
   `ghcr.io/<org>/woodhouse-<name>:X.Y.Z` (amd64 + arm64) with the manifest
   baked in as a label.
2. The build host runs `whcatalogue add -channel beta -image ...:X.Y.Z -key ...`
   (by hand or from a timer). Gates: both arches, label valid, version
   matches tag, permission growth needs a person.
3. The repo directory is committed and published (script, not this tool).
4. `whcatalogue promote -from beta -to stable ...` re-signs stable with the
   same digest and manifest.
5. A scheduled `whcatalogue resign` (e.g. weekly, 30 day expiry) keeps every
   channel fresh; a host reporting "expired" means the build host is down.
6. `whcatalogue revoke` lists a bad digest; it takes effect when hosts fetch
   the new index.

Moving a tag later changes nothing: the index pins the digest read at add time.

## License

Licensed under the Apache License, Version 2.0; see LICENSE.
