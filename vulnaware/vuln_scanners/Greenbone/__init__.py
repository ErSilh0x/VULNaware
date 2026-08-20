"""Greenbone / OpenVAS scanner ingestion.

Self-contained by design: this package imports only the source-agnostic
helpers (``base_importer``, ``core.normalize``, ``core.vuln_id``,
``core.identity``, ``prioritisation.scope``, the DB models) and nothing from
``MaxpatrolVM``, ``custom_csv`` or ``Nessus``. See ``docs/source_greenbone.md``.
"""
