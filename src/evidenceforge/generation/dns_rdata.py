# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Shared DNS wire-character strings and native answer projections."""

from ipaddress import IPv6Address
from string import ascii_lowercase, ascii_uppercase

_DNS_ASCII_LOWER = str.maketrans(ascii_uppercase, ascii_lowercase)


def zeek_dns_question(query: str) -> str:
    """Return Zeek's ASCII-normalized DNS question name."""
    return query.translate(_DNS_ASCII_LOWER)


def dns_txt_character_strings(answer: str) -> tuple[str, ...]:
    """Partition modeled UTF-8 TXT content into at-most-255-byte strings.

    Preserve character boundaries so both wire sizing and native text projection
    describe the same strings. Empty content is one zero-length string.
    """
    strings: list[str] = []
    current: list[str] = []
    size = 0
    for character in answer:
        width = len(character.encode("utf-8"))
        if size + width > 255:
            strings.append("".join(current))
            current = []
            size = 0
        current.append(character)
        size += width
    strings.append("".join(current))
    return tuple(strings)


def zeek_dns_answer(query_type: str, answer: str, *, native_addresses: bool = True) -> str:
    """Project canonical RDATA into Zeek's native per-type answer summary."""
    if query_type == "AAAA" and native_addresses:
        try:
            address = IPv6Address(answer)
        except ValueError:
            return answer
        mapped = address.ipv4_mapped
        return str(mapped) if mapped is not None else address.compressed
    parts = answer.split()
    if query_type == "SRV" and len(parts) == 4 and all(p.isdecimal() for p in parts[:3]):
        return parts[3]
    if query_type == "MX" and len(parts) == 2 and parts[0].isdecimal():
        return parts[1]
    if query_type == "SOA" and len(parts) == 7:
        return parts[0]
    if query_type in {"TXT", "SPF"}:
        return " ".join(
            f"{query_type} {len(part.encode('utf-8'))} {part}"
            for part in dns_txt_character_strings(answer)
        )
    return answer
