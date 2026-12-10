# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: MIT

"""Shared contracts for generated artifact manifests."""

from pydantic import BaseModel, ConfigDict, Field

ARTIFACTS_MANIFEST_FILENAME = "ARTIFACTS_MANIFEST.json"
ARTIFACTS_MANIFEST_SCHEMA_VERSION = "1.0"


class EmailAttachmentDigest(BaseModel):
    """Expected identity of an attachment with known payload bytes."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    part_index: int = Field(ge=0)
    filename: str = Field(min_length=1)
    media_type: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
