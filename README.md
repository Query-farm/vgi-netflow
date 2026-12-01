<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Decode NetFlow v5/v9, IPFIX & sFlow Datagrams in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-netflow/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-netflow/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-netflow/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-netflow?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/netflow/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-netflow</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that decodes raw network **flow-export
datagrams** — NetFlow **v5** (fixed), NetFlow **v9** (RFC 3954, template-based),
**IPFIX** (RFC 7011, template-based, enterprise + variable-length IEs), and
**sFlow v5** — from a `BLOB` column of captured exporter datagrams (or UDP
payloads carved out of pcap) into typed, **normalized** flow rows: src/dst IP+port,
protocol, bytes, packets, TCP flags, flow start/end, interfaces, AS numbers, next
hop, ToS, sampling, and exporter-specific Information Elements.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/netflow/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'netflow' AS netflow (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-netflow'
);

-- Route a mixed set of captured datagrams (sample NetFlow v5/v9, IPFIX, and
-- sFlow captures fetched by URL): label each by its flow-export version
-- before decoding.
SELECT netflow.main.flow_version(content) AS version, count(*)
FROM read_blob(
  ['https://raw.githubusercontent.com/Query-farm/vgi-netflow/v0.4.0/test/data/v5.dat',
  'https://raw.githubusercontent.com/Query-farm/vgi-netflow/v0.4.0/test/data/v9.dat',
  'https://raw.githubusercontent.com/Query-farm/vgi-netflow/v0.4.0/test/data/ipfix.dat',
  'https://raw.githubusercontent.com/Query-farm/vgi-netflow/v0.4.0/test/data/sflow.dat']
)
GROUP BY version
ORDER BY version;

-- After decoding, inspect which v9/IPFIX templates the worker learned in
-- this session, per exporter.
SELECT exporter, template_id, kind, field_count
FROM netflow.main.templates()
ORDER BY exporter, template_id;

-- List the template-stateful formats (the ones whose decode needs a learned
-- template) and which function decodes each.
SELECT format, version, decoder
FROM netflow.main.supported_formats
WHERE template_stateful
ORDER BY version;
```

## Documentation

- **[Orchard: Decode NetFlow v5/v9, IPFIX & sFlow Datagrams](https://query.farm/products/orchard/connectors/netflow/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/netflow/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
